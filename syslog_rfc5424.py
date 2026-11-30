r"""
Transporte Syslog RFC 5424 para los eventos de auditoria ("AUDIT <evento> clave=valor ...").

Formato:  <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
  - PRI = facility(authpriv=10)*8 + severidad
  - MSGID = nombre del evento (login_fallido, ver_expediente, ...)
  - SD = [audit@32473 clave="valor" ...]  (los valores se escapan: \\ \" \])
Los datos viajan por UDP (por defecto) o TCP con "octet counting" (RFC 6587).
La sanitizacion de datos sensibles la hace el colector SIEM en la ingesta.
"""
import logging
import os
import re
import socket
from datetime import datetime, timezone

FACILITY_AUTHPRIV = 10
SD_ID = "audit@32473"            # 32473 = numero de empresa reservado para documentacion (RFC 5612)
_AUDIT = re.compile(r"^AUDIT\s+(\S+)\s*(.*)$", re.S)
_KV = re.compile(r'(\w+)=("[^"]*"|\S*)')
_SEVERIDAD = {logging.DEBUG: 7, logging.INFO: 6, logging.WARNING: 4, logging.ERROR: 3, logging.CRITICAL: 2}


def _escapar_sd(valor):
    return str(valor).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _limpio(texto):
    """Sin saltos de linea ni caracteres de control: evita inyeccion de eventos falsos."""
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(texto))


def formatear(record, hostname=None):
    """Convierte un LogRecord AUDIT en un mensaje RFC 5424 (bytes). Devuelve None si no es AUDIT."""
    m = _AUDIT.match(record.getMessage())
    if not m:
        return None
    evento, resto = m.group(1), _limpio(m.group(2))
    pares = _KV.findall(resto)
    sd = "".join(f' {k}="{_escapar_sd(v.strip(chr(34)))}"' for k, v in pares)
    pri = FACILITY_AUTHPRIV * 8 + _SEVERIDAD.get(record.levelno, 6)
    ts = datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    host = (hostname or socket.gethostname() or "-").replace(" ", "_")
    msg = f"{evento} {resto}".strip()
    return f"<{pri}>1 {ts} {host} clinicasecure {os.getpid()} {evento[:32]} [{SD_ID}{sd}] {msg}".encode("utf-8")


class Rfc5424Handler(logging.Handler):
    """Envia los eventos AUDIT al colector. Nunca interrumpe la aplicacion si el colector no responde."""

    def __init__(self, host, port=5514, proto="udp"):
        super().__init__(level=logging.INFO)
        self.destino = (host, int(port))
        self.proto = proto.lower()
        self._sock = None

    def _conectar(self):
        if self.proto == "tcp":
            self._sock = socket.create_connection(self.destino, timeout=2)
        else:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def emit(self, record):
        try:
            datos = formatear(record)
            if datos is None:
                return
            if self._sock is None:
                self._conectar()
            if self.proto == "tcp":
                self._sock.sendall(str(len(datos)).encode() + b" " + datos)      # octet counting
            else:
                self._sock.sendto(datos, self.destino)
        except Exception:
            self._sock = None            # reintenta en el siguiente evento; el fallo no rompe la app
