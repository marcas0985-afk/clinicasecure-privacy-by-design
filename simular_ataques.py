"""
Simulador de ataques para demostrar el SIEM (Modulo C). Usa solo la biblioteca estandar.

  python simular_ataques.py fuerza-bruta   --url http://127.0.0.1:5000 --usuario mario --intentos 8
  python simular_ataques.py consulta-masiva --url http://127.0.0.1:5000 --usuario mario --password '...' --codigo 123456
  python simular_ataques.py inyectar        --puerto 5514          # eventos directos al colector (sin la app)

`fuerza-bruta` y `consulta-masiva` atacan la app REAL; la app envia sus eventos al SIEM por Syslog.
`inyectar` manda al colector eventos sinteticos, incluidos datos sensibles, para probar la sanitizacion.
Usalo SOLO contra tu propia instalacion de pruebas.
"""
import argparse
import http.cookiejar
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def _post(op, url, datos):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(datos).encode(), method="POST")
    try:
        with op.open(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def fuerza_bruta(a):
    op = _opener()
    print(f"Fuerza bruta contra {a.url}/login usuario={a.usuario} ({a.intentos} intentos)")
    for i in range(1, a.intentos + 1):
        codigo, cuerpo = _post(op, a.url + "/login", {"username": a.usuario, "password": f"intento-{i}", "otp_code": "000000"})
        print(f"  intento {i:2d}: HTTP {codigo}")
        time.sleep(a.pausa)


def consulta_masiva(a):
    op = _opener()
    codigo, cuerpo = _post(op, a.url + "/login", {"username": a.usuario, "password": a.password, "otp_code": a.codigo})
    if codigo != 200 or "success" not in cuerpo:
        raise SystemExit(f"No se pudo iniciar sesion (HTTP {codigo}). Revisa usuario, contrasena y el codigo 2FA vigente.")
    print(f"Sesion iniciada. Barrido de expedientes {a.desde}..{a.hasta} (enumeracion de IDs)")
    for i in range(a.desde, a.hasta + 1):
        try:
            with op.open(f"{a.url}/ver_detalle/{i}", timeout=10) as r:
                estado = r.status
        except urllib.error.HTTPError as e:
            estado = e.code
        print(f"  /ver_detalle/{i}: HTTP {estado}")
        time.sleep(a.pausa)


def _msg(pri, evento, sd, msg=""):
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    params = " ".join(f'{k}="{v}"' for k, v in sd.items())
    return f"<{pri}>1 {ts} simulador clinicasecure 1 {evento} [audit@32473 {params}] {msg}".encode()


def inyectar(a):
    dest = (a.host, a.puerto)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    enviados = 0

    def enviar(b):
        nonlocal enviados
        s.sendto(b, dest); enviados += 1; time.sleep(0.05)

    print("1) Datos sensibles (deben aparecer OFUSCADOS en el SIEM)")
    enviar(_msg(84, "prueba_sanitizacion", {"usuario": "ana", "ip": "10.0.0.7", "password": "ContrasenaSecreta1"},
                "pago con tarjeta 4111 1111 1111 1111, CURP BADD110313HCMLNS09, NSS 15125111111, "
                "correo paciente@ejemplo.com, password=OtraClave99"))
    print("2) Fuerza bruta: 7 fallos desde 203.0.113.50")
    for i in range(7):
        enviar(_msg(84, "login_fallido", {"usuario": "admin", "ip": "203.0.113.50"}))
    print("3) Inicio de sesion exitoso desde la misma IP (posible compromiso)")
    enviar(_msg(86, "login_ok", {"usuario": "admin", "rol": "Admin_de_Sistemas", "ip": "203.0.113.50"}))
    print("4) Consulta masiva: usuario 12 consulta 12 expedientes distintos")
    for i in range(1, 13):
        enviar(_msg(84, "consulta_expediente", {"usuario": "12", "ip": "10.0.0.20", "expediente": str(i), "resultado": "denegado"}))
    print(f"Enviados {enviados} eventos a {a.host}:{a.puerto}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="modo", required=True)
    f = sub.add_parser("fuerza-bruta"); f.add_argument("--url", default="http://127.0.0.1:5000")
    f.add_argument("--usuario", required=True); f.add_argument("--intentos", type=int, default=8)
    f.add_argument("--pausa", type=float, default=0.3); f.set_defaults(fn=fuerza_bruta)
    c = sub.add_parser("consulta-masiva"); c.add_argument("--url", default="http://127.0.0.1:5000")
    c.add_argument("--usuario", required=True); c.add_argument("--password", required=True)
    c.add_argument("--codigo", required=True, help="codigo 2FA vigente"); c.add_argument("--desde", type=int, default=1)
    c.add_argument("--hasta", type=int, default=15); c.add_argument("--pausa", type=float, default=0.2)
    c.set_defaults(fn=consulta_masiva)
    i = sub.add_parser("inyectar"); i.add_argument("--host", default="127.0.0.1")
    i.add_argument("--puerto", type=int, default=5514); i.set_defaults(fn=inyectar)
    a = ap.parse_args(); a.fn(a)
