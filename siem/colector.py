"""
Colector SIEM propio (Modulo C, requisitos 2 y 3).

  * Recibe eventos Syslog RFC 5424 por UDP y TCP (octet counting o linea por linea).
  * Sanitiza con expresiones regulares (tarjetas, CURP, NSS, contrasenas, tokens, correos) ANTES de
    persistir: el mensaje original nunca se guarda.
  * Guarda los eventos en SQLite y evalua las reglas de correlacion (reglas.json) en cada ingesta.
  * Panel web de solo lectura en http://127.0.0.1:5601

Uso:   python siem/colector.py            (desde la carpeta del proyecto)
"""
import argparse
import json
import os
import re
import socketserver
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from siem.correlacion import Motor          # noqa: E402
from siem.sanitizador import sanitizar      # noqa: E402

MAX_MSG = 8192
_RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ver>\d{1,2}) (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<procid>\S+) "
    r"(?P<msgid>\S+) (?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (?P<msg>.*))?$", re.S)
_SD_ELEM = re.compile(r"\[(?P<id>[^\s\]=]+)(?P<params>(?:\s+[^\s=\]]+=\"(?:[^\"\\]|\\.)*\")*)\]")
_SD_PARAM = re.compile(r'([^\s=\]]+)="((?:[^"\\]|\\.)*)"')
SEVERIDADES = ["EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG"]
VERDE, ROJO, AMARILLO, FIN = "\033[92m", "\033[91m", "\033[93m", "\033[0m"


def parsear(raw):
    """RFC 5424 -> dict, o None si el mensaje esta mal formado."""
    try:
        texto = raw.decode("utf-8", errors="replace").strip("\r\n\x00")
    except Exception:
        return None
    m = _RFC5424.match(texto[:MAX_MSG])
    if not m or int(m["pri"]) > 191 or m["ver"] != "1":
        return None
    pri = int(m["pri"])
    sd = {}
    if m["sd"] != "-":
        for el in _SD_ELEM.finditer(m["sd"]):
            sd.setdefault(el["id"], {}).update(
                {k: re.sub(r"\\([\\\"\]])", r"\1", v) for k, v in _SD_PARAM.findall(el["params"])})
    try:
        ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00")).timestamp()
    except ValueError:
        ts = None
    return {"facility": pri // 8, "severidad": pri % 8, "host": m["host"], "app": m["app"],
            "procid": m["procid"], "msgid": m["msgid"], "ts": ts, "sd": sd, "msg": m["msg"] or ""}


class Almacen:
    def __init__(self, ruta):
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        self.db = sqlite3.connect(ruta, check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript("""
              CREATE TABLE IF NOT EXISTS eventos(id INTEGER PRIMARY KEY AUTOINCREMENT, recibido REAL, ts REAL,
                host TEXT, app TEXT, msgid TEXT, severidad TEXT, campos TEXT, mensaje TEXT, origen TEXT);
              CREATE TABLE IF NOT EXISTS alertas(id INTEGER PRIMARY KEY AUTOINCREMENT, creada REAL, regla TEXT,
                nombre TEXT, severidad TEXT, clave TEXT, conteo INTEGER, detalle TEXT, json TEXT);
              CREATE INDEX IF NOT EXISTS ix_ev_ts ON eventos(ts);""")

    def evento(self, recibido, ts, h, campos, sev, origen):
        with self.lock:
            self.db.execute(
                "INSERT INTO eventos(recibido,ts,host,app,msgid,severidad,campos,mensaje,origen) VALUES(?,?,?,?,?,?,?,?,?)",
                (recibido, ts, h["host"], h["app"], h["msgid"], sev, json.dumps(campos, ensure_ascii=False),
                 h["msg"], origen))
            self.db.commit()

    def alerta(self, a):
        with self.lock:
            self.db.execute("INSERT INTO alertas(creada,regla,nombre,severidad,clave,conteo,detalle,json) VALUES(?,?,?,?,?,?,?,?)",
                            (time.time(), a["regla"], a["nombre"], a["severidad"], a["clave"], a["conteo"],
                             a["detalle"], json.dumps(a, ensure_ascii=False)))
            self.db.commit()

    def consulta(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]


class Colector:
    def __init__(self, datos="siem/datos", reglas=None, silencioso=False):
        reglas = reglas or os.path.join(os.path.dirname(os.path.abspath(__file__)), "reglas.json")
        self.almacen = Almacen(os.path.join(datos, "siem.db"))
        self.motor = Motor.desde_archivo(reglas)
        self.alertas_log = os.path.join(datos, "alertas.jsonl")
        self.silencioso = silencioso
        self.stats = {"recibidos": 0, "malformados": 0, "alertas": 0, "sanitizaciones": {}}
        self._lock = threading.Lock()
        self._servidores = []

    # ---------------------------------------------------------------- ingesta
    def ingestar(self, raw, origen="?"):
        if len(raw) > MAX_MSG:
            raw = raw[:MAX_MSG]
        h = parsear(raw)
        ahora = time.time()
        with self._lock:
            self.stats["recibidos"] += 1
            if h is None:
                self.stats["malformados"] += 1
                h = {"host": "-", "app": "-", "msgid": "MALFORMADO", "ts": None, "severidad": 5, "sd": {},
                     "msg": raw.decode("utf-8", errors="replace")[:500]}
            cuentas = {}
            # SANITIZACION ANTES DE PERSISTIR: solo el texto sanitizado llega al almacen
            h["msg"] = sanitizar(re.sub(r"[\x00-\x08\x0b-\x1f]", " ", h["msg"]), cuentas)
            campos = {}
            for params in h["sd"].values():
                for k, v in params.items():
                    campos[k] = sanitizar(f"{k}={v}", cuentas).split("=", 1)[1]
            for k, n in cuentas.items():
                self.stats["sanitizaciones"][k] = self.stats["sanitizaciones"].get(k, 0) + n
            ts = h["ts"] if h["ts"] and abs(h["ts"] - ahora) < 86400 else ahora
            sev = SEVERIDADES[h["severidad"]]
            self.almacen.evento(ahora, ts, h, campos, sev, origen)
            ev = {"ts": ts, "msgid": h["msgid"], "campos": campos}
            for a in self.motor.procesar(ev):
                self._emitir_alerta(a)
        return h["msgid"]

    def _emitir_alerta(self, a):
        self.stats["alertas"] += 1
        self.almacen.alerta(a)
        with open(self.alertas_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
        if not self.silencioso:
            color = ROJO if a["severidad"] == "CRITICA" else AMARILLO
            hora = datetime.now().strftime("%H:%M:%S")
            print(f"{color}[ALERTA {a['severidad']}] {hora} {a['regla']} - {a['nombre']}\n"
                  f"    {a['detalle']}\n    Recomendacion: {a['recomendacion']}{FIN}", flush=True)

    # ---------------------------------------------------------------- servidores
    def iniciar(self, host="127.0.0.1", udp=5514, tcp=5514, web=5601):
        col = self

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                col.ingestar(self.request[0], f"udp:{self.client_address[0]}")

        class TCP(socketserver.StreamRequestHandler):
            def handle(self):
                """Tramas RFC 6587: 'LONGITUD mensaje' (octet counting) o un mensaje por linea."""
                self.request.settimeout(30)
                origen = f"tcp:{self.client_address[0]}"
                try:
                    while True:
                        c = self.rfile.read(1)
                        if not c:
                            break
                        if c in b"\r\n":
                            continue
                        if c.isdigit():
                            num = c
                            while True:
                                d = self.rfile.read(1)
                                if not d:
                                    return
                                if d == b" ":
                                    break
                                if not d.isdigit() or len(num) > 5:       # no era una longitud: es una linea
                                    col.ingestar(num + d + self.rfile.readline(MAX_MSG), origen)
                                    num = None
                                    break
                                num += d
                            if num is not None:
                                largo = int(num)
                                if largo > MAX_MSG:
                                    return
                                col.ingestar(self.rfile.read(largo), origen)
                        else:
                            col.ingestar(c + self.rfile.readline(MAX_MSG), origen)
                except (OSError, ValueError):
                    pass

        class Web(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _enviar(self, codigo, cuerpo, tipo):
                datos = cuerpo.encode()
                self.send_response(codigo)
                self.send_header("Content-Type", tipo)
                self.send_header("Content-Length", str(len(datos)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
                self.end_headers()
                self.wfile.write(datos)

            def do_GET(self):
                u = urlparse(self.path)
                q = parse_qs(u.query)
                try:
                    limite = max(1, min(int(q.get("limite", ["50"])[0]), 500))
                except ValueError:
                    limite = 50
                if u.path == "/":
                    self._enviar(200, PAGINA, "text/html; charset=utf-8")
                elif u.path == "/api/alertas":
                    self._enviar(200, json.dumps(col.almacen.consulta(
                        "SELECT id,creada,regla,nombre,severidad,clave,conteo,detalle FROM alertas ORDER BY id DESC LIMIT ?",
                        (limite,))), "application/json")
                elif u.path == "/api/eventos":
                    self._enviar(200, json.dumps(col.almacen.consulta(
                        "SELECT id,ts,host,msgid,severidad,campos,mensaje,origen FROM eventos ORDER BY id DESC LIMIT ?",
                        (limite,))), "application/json")
                elif u.path == "/api/stats":
                    self._enviar(200, json.dumps(col.stats), "application/json")
                else:
                    self._enviar(404, "no encontrado", "text/plain")

        socketserver.ThreadingUDPServer.allow_reuse_address = True
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        ServidorHTTP = ThreadingHTTPServer
        for clase, h in ((socketserver.ThreadingUDPServer, UDP), (socketserver.ThreadingTCPServer, TCP)):
            puerto = udp if clase is socketserver.ThreadingUDPServer else tcp
            if puerto is not None:
                s = clase((host, puerto), h); s.daemon_threads = True
                self._servidores.append(s)
        if web is not None:
            s = ServidorHTTP((host, web), Web); s.daemon_threads = True
            self._servidores.append(s)
        for s in self._servidores:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        return [s.server_address for s in self._servidores]

    def detener(self):
        for s in self._servidores:
            s.shutdown(); s.server_close()


PAGINA = """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>SIEM ClinicaSecure</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:system-ui,sans-serif;margin:0;background:#f4f6fb;color:#1f2a44}
header{background:#1f2a44;color:#fff;padding:14px 24px;display:flex;justify-content:space-between}
main{max-width:1150px;margin:20px auto;padding:0 16px;display:grid;gap:18px}
section{background:#fff;border:1px solid #e2e6f0;border-radius:12px;padding:16px 20px}
h2{margin:0 0 10px;font-size:16px}table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e9ecf5;vertical-align:top}th{color:#6b7794;font-weight:500}
.CRITICA{background:#fdecea;color:#b3261e;font-weight:600}.ALTA{background:#fff4e0;color:#a15c00;font-weight:600}
.k{display:inline-block;margin-right:18px}.k b{font-size:20px}code{font-size:12px}</style></head><body>
<header><strong>SIEM ClinicaSecure &middot; colector propio</strong><span id="hora"></span></header>
<main><section><h2>Resumen</h2><div id="stats"></div></section>
<section><h2>Alertas de correlaci&oacute;n</h2><table id="alertas"></table></section>
<section><h2>&Uacute;ltimos eventos (ya sanitizados)</h2><table id="eventos"></table></section></main>
<script>
const $=id=>document.getElementById(id);
function celda(t,c){const td=document.createElement('td');td.textContent=t??'';if(c)td.className=c;return td}
function tabla(el,cols,filas,clase){el.replaceChildren();const h=document.createElement('tr');
cols.forEach(c=>{const th=document.createElement('th');th.textContent=c;h.appendChild(th)});el.appendChild(h);
filas.forEach(f=>{const tr=document.createElement('tr');f.forEach((v,i)=>tr.appendChild(celda(v,clase&&clase(i,f))));el.appendChild(tr)})}
const fecha=t=>new Date(t*1000).toLocaleTimeString();
async function cargar(){
 const [a,e,s]=await Promise.all([fetch('/api/alertas').then(r=>r.json()),fetch('/api/eventos').then(r=>r.json()),fetch('/api/stats').then(r=>r.json())]);
 $('hora').textContent=new Date().toLocaleTimeString();
 const st=$('stats');st.replaceChildren();
 [['Eventos',s.recibidos],['Malformados',s.malformados],['Alertas',s.alertas],['Datos ofuscados',Object.values(s.sanitizaciones).reduce((x,y)=>x+y,0)]].forEach(([k,v])=>{
  const sp=document.createElement('span');sp.className='k';const b=document.createElement('b');b.textContent=v;sp.append(b,' '+k);st.appendChild(sp)});
 tabla($('alertas'),['Hora','Severidad','Regla','Clave','Detalle'],a.map(x=>[fecha(x.creada),x.severidad,x.regla,x.clave,x.detalle]),(i,f)=>i==1?f[1]:'');
 tabla($('eventos'),['Hora','Evento','Sev.','Campos','Mensaje'],e.map(x=>[fecha(x.ts),x.msgid,x.severidad,x.campos,x.mensaje]));}
cargar();setInterval(cargar,2000);
</script></body></html>"""


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default=os.environ.get("SIEM_HOST", "127.0.0.1"))
    ap.add_argument("--udp", type=int, default=5514)
    ap.add_argument("--tcp", type=int, default=5514)
    ap.add_argument("--web", type=int, default=5601)
    ap.add_argument("--datos", default=os.environ.get("SIEM_DATOS", "siem/datos"))
    ap.add_argument("--reglas", default=None)
    a = ap.parse_args()
    c = Colector(a.datos, a.reglas)
    dirs = c.iniciar(a.host, a.udp, a.tcp, a.web)
    print(f"{VERDE}[SIEM] escuchando Syslog RFC 5424 en udp/{a.udp} y tcp/{a.tcp}; panel en http://{a.host}:{a.web}{FIN}")
    print(f"[SIEM] reglas activas: {', '.join(r['id'] for r in c.motor.reglas)}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        c.detener()


if __name__ == "__main__":
    main()
