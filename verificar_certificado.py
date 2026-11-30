"""
Verifica un Certificado de Sanitizacion: recalcula SHA-256 y la firma HMAC del JSON y,
si existe el .sha256 vecino, el hash de los archivos JSON y PDF.
Uso:  python verificar_certificado.py certificados/certificado_<id>.json
"""
import hashlib
import os
import sys

from dotenv import load_dotenv

load_dotenv()
import sanitizacion  # noqa: E402

if len(sys.argv) != 2:
    sys.exit(__doc__)
ruta = sys.argv[1]
ok, det = sanitizacion.verificar_certificado(ruta)
print("SHA-256 del contenido :", "COINCIDE" if det["sha256_coincide"] else "NO COINCIDE", det["sha256"])
print("Firma HMAC-SHA256     :", "COINCIDE" if det["firma_coincide"] else "NO COINCIDE")
lista = ruta.rsplit(".", 1)[0] + ".sha256"
if os.path.exists(lista):
    base = os.path.dirname(ruta)
    for linea in open(lista, encoding="utf-8"):
        h, nombre = linea.split()
        with open(os.path.join(base, nombre), "rb") as f:
            c = hashlib.sha256(f.read()).hexdigest() == h
        print(f"Archivo {nombre}:", "INTEGRO" if c else "ALTERADO")
        ok = ok and c
print("RESULTADO:", "CERTIFICADO VALIDO" if ok else "CERTIFICADO INVALIDO")
sys.exit(0 if ok else 1)
