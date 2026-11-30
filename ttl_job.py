"""
Tarea automatizada de retencion (TTL). Elimina con sobrescritura segura:
  - expedientes cuyo plazo de retencion (retener_hasta) ya vencio,
  - identidades de la boveda sin expediente (tokens caducados),
  - archivos de exportacion caducados.
Genera un Certificado de Sanitizacion por ejecucion.

Uso:
  python ttl_job.py --simular          # solo muestra lo que se borraria
  python ttl_job.py --una-vez          # ejecuta una vez (para cron)
  python ttl_job.py --cada 3600        # bucle: ejecuta cada N segundos
Ejemplo de cron (diario 03:00):
  0 3 * * *  cd /ruta/proyecto && venv/bin/python ttl_job.py --una-vez >> ttl.log 2>&1
"""
import argparse
import json
import time

from dotenv import load_dotenv

load_dotenv()
import ciclo_vida  # noqa: E402  (requiere el .env cargado)

ap = argparse.ArgumentParser()
g = ap.add_mutually_exclusive_group(required=True)
g.add_argument("--simular", action="store_true")
g.add_argument("--una-vez", action="store_true")
g.add_argument("--cada", type=int, metavar="SEGUNDOS")
a = ap.parse_args()

while True:
    res = ciclo_vida.ejecutar_ttl(operador="ttl_job", simular=a.simular)
    print(time.strftime("%Y-%m-%d %H:%M:%S"), json.dumps(res, ensure_ascii=False))
    if not a.cada:
        break
    time.sleep(a.cada)
