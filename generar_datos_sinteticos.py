"""
Genera pacientes SINTETICOS (ficticios) para demostrar la exportacion desidentificada.
Los marca con actualizado_por='SINTETICO' y NSS que empiezan con '00'. Nada es real.

Uso:  python generar_datos_sinteticos.py            # crea 60
      python generar_datos_sinteticos.py --n 80
      python generar_datos_sinteticos.py --vencer 5 # deja 5 sinteticos con retencion vencida (demo TTL)
      python generar_datos_sinteticos.py --borrar   # elimina los sinteticos (con sobrescritura)
"""
import argparse
import random

from dotenv import load_dotenv

load_dotenv()
import boveda  # noqa: E402
import ciclo_vida  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402
import os  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--n", type=int, default=60)
ap.add_argument("--vencer", type=int, default=0)
ap.add_argument("--borrar", action="store_true")
ap.add_argument("--semilla", type=int, default=2026)
a = ap.parse_args()
random.seed(a.semilla)

NOMBRES = ["Ana", "Luis", "Maria", "Jose", "Carmen", "Pedro", "Laura", "Jorge", "Sofia", "Diego", "Elena", "Raul",
           "Paola", "Hector", "Irene", "Oscar", "Teresa", "Ivan", "Rosa", "Tomas"]
APELLIDOS = ["Garcia", "Lopez", "Martinez", "Hernandez", "Ramirez", "Torres", "Flores", "Rivera", "Gomez", "Diaz",
             "Reyes", "Cruz", "Morales", "Ortiz", "Silva", "Mendoza"]
DX = {
    "Cardiovascular": ["Hipertension arterial", "Arritmia cardiaca", "Angina de pecho"],
    "Endocrino": ["Diabetes mellitus tipo 2", "Hipotiroidismo", "Obesidad grado II"],
    "Respiratorio": ["Asma bronquial", "Neumonia adquirida", "EPOC"],
    "Digestivo": ["Gastritis cronica", "Colitis", "Apendicitis"],
    "Musculoesqueletico": ["Lumbalgia", "Fractura de radio", "Artritis"],
    "Infeccioso": ["Infeccion urinaria", "Influenza", "Dengue"],
    "Neurologico": ["Migrana cronica", "Epilepsia"],
}
SANGRE = ["O+"] * 9 + ["A+"] * 6 + ["B+"] * 3 + ["O-"] * 2 + ["A-"] * 2 + ["B-"]

conn = ciclo_vida.get_db()
cur = conn.cursor(dictionary=True)

if a.borrar:
    cur.execute("SELECT id FROM expedientes WHERE actualizado_por = 'SINTETICO'")
    ids = [r["id"] for r in cur.fetchall()]
    cur.execute("SELECT DISTINCT token_paciente FROM expedientes WHERE actualizado_por = 'SINTETICO'")
    tokens = [r["token_paciente"] for r in cur.fetchall()]
    for t in tokens:                                     # mismo borrado seguro, sin un certificado por paciente
        ciclo_vida._suprimir_token(conn, t)
    print(f"Pacientes sinteticos eliminados con sobrescritura: {len(tokens)}")
    raise SystemExit

cur.execute("SELECT id, nombre, ap_paterno FROM empleados WHERE esta_aprobado=1 AND rol IN "
            "('Medico Especialista','Medico General') ORDER BY id LIMIT 1")
doc = cur.fetchone()
cur.execute("SELECT id, nombre, ap_paterno FROM empleados WHERE esta_aprobado=1 AND rol='Enfermería' "
            "ORDER BY id LIMIT 1")
enf = cur.fetchone()
if not doc or not enf:
    raise SystemExit("Necesitas al menos un medico y una enfermera aprobados.")

f = Fernet(os.environ["FERNET_KEY"].encode())
cats = list(DX)
crea = 0
for i in range(a.n):
    edad = int(min(95, max(1, random.gauss(46, 20))))
    cat = random.choice(cats[:5]) if random.random() < 0.8 else random.choice(cats)
    dx = random.choice(DX[cat])
    nombre = f"{random.choice(NOMBRES)} {random.choice(APELLIDOS)} {random.choice(APELLIDOS)}"
    nss = "00" + "".join(random.choice("0123456789") for _ in range(9))
    token = boveda.tokenizar(nombre, nss)
    vence = "2020-01-01" if i < a.vencer else ciclo_vida.fecha_retencion()
    cur.execute(
        "INSERT INTO expedientes (token_paciente, edad, tipo_sangre, diagnostico, doctor_id, nombre_doctor, "
        "enfermera_id, nombre_enfermera, actualizado_por, retener_hasta) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (token, edad, random.choice(SANGRE), f.encrypt(dx.encode()).decode(), doc["id"],
         f"{doc['nombre']} {doc['ap_paterno']}", enf["id"], f"{enf['nombre']} {enf['ap_paterno']}",
         "SINTETICO", vence))
    crea += 1
conn.commit()
cur.close(); conn.close()
print(f"Pacientes sinteticos creados: {crea} (vencidos para TTL: {a.vencer})")
