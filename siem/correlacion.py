"""
Motor de correlacion temporal. Reglas en reglas.json; se evalua cada evento al llegar.

Tipos de regla:
  umbral    : >= `umbral` eventos (o valores distintos de `distintos`) del mismo `agrupar_por`
              dentro de `ventana_s` segundos.
  secuencia : >= `fallos` eventos `fallo` seguidos de un evento `exito` del mismo `agrupar_por`
              dentro de `ventana_s` (cuenta posiblemente comprometida).
Tras disparar, la misma clave no vuelve a alertar durante `cooldown_s`.
"""
import json
from collections import defaultdict, deque


class Motor:
    def __init__(self, reglas):
        self.reglas = reglas
        self._ventanas = defaultdict(deque)     # (regla, clave) -> deque[(ts, valor)]
        self._ultima_alerta = {}                # (regla, clave) -> ts

    @classmethod
    def desde_archivo(cls, ruta):
        with open(ruta, encoding="utf-8") as f:
            return cls(json.load(f))

    def procesar(self, ev):
        """ev: dict con ts (epoch), msgid y campos. Devuelve la lista de alertas disparadas."""
        alertas = []
        for r in self.reglas:
            a = self._umbral(r, ev) if r["tipo"] == "umbral" else self._secuencia(r, ev)
            if a:
                alertas.append(a)
        return alertas

    def _clave(self, r, ev):
        return ev["campos"].get(r["agrupar_por"]) or None

    def _cooldown(self, r, clave, ts):
        ult = self._ultima_alerta.get((r["id"], clave))
        return ult is not None and ts - ult < r.get("cooldown_s", 0)

    def _alerta(self, r, clave, ts, detalle, conteo, desde):
        self._ultima_alerta[(r["id"], clave)] = ts
        return {"regla": r["id"], "nombre": r["nombre"], "severidad": r["severidad"], "clave": clave,
                "agrupada_por": r["agrupar_por"], "conteo": conteo, "ventana_s": r["ventana_s"],
                "primer_evento": desde, "ultimo_evento": ts, "detalle": detalle,
                "recomendacion": r.get("recomendacion", "")}

    def _umbral(self, r, ev):
        if ev["msgid"] not in r["eventos"]:
            return None
        clave = self._clave(r, ev)
        if clave is None:
            return None
        dq = self._ventanas[(r["id"], clave)]
        dq.append((ev["ts"], ev["campos"].get(r.get("distintos", ""), "")))
        while dq and ev["ts"] - dq[0][0] > r["ventana_s"]:
            dq.popleft()
        conteo = len({v for _, v in dq}) if r.get("distintos") else len(dq)
        if conteo >= r["umbral"] and not self._cooldown(r, clave, ev["ts"]):
            que = f"{conteo} valores distintos de '{r['distintos']}'" if r.get("distintos") else f"{conteo} eventos"
            return self._alerta(r, clave, ev["ts"],
                                f"{que} ({', '.join(r['eventos'])}) de {r['agrupar_por']}={clave} en "
                                f"{r['ventana_s']} s", conteo, dq[0][0])
        return None

    def _secuencia(self, r, ev):
        clave = self._clave(r, ev)
        if clave is None:
            return None
        if ev["msgid"] in r["fallo"]:
            dq = self._ventanas[(r["id"], clave)]
            dq.append((ev["ts"], ""))
            while dq and ev["ts"] - dq[0][0] > r["ventana_s"]:
                dq.popleft()
            return None
        if ev["msgid"] in r["exito"]:
            dq = self._ventanas[(r["id"], clave)]
            while dq and ev["ts"] - dq[0][0] > r["ventana_s"]:
                dq.popleft()
            if len(dq) >= r["fallos"] and not self._cooldown(r, clave, ev["ts"]):
                n, desde = len(dq), dq[0][0]
                dq.clear()
                return self._alerta(r, clave, ev["ts"],
                                    f"{n} fallos seguidos de un inicio de sesion exitoso de {r['agrupar_por']}={clave}",
                                    n, desde)
        return None
