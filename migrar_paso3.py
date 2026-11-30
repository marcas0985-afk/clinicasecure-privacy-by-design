"""
Paso 3 (Modulo B): columnas y tablas del ciclo de vida, permisos minimos y llaves nuevas.
Seguro de repetir. Uso (venv activo, dentro del proyecto):  python migrar_paso3.py
"""
import os
import secrets
import subprocess

from dotenv import dotenv_values

ENV = ".env"
vals = dotenv_values(ENV)
nuevos = {}
if not vals.get("CERT_KEY"):
    nuevos["CERT_KEY"] = secrets.token_hex(32)
for k, v in {"RETENCION_ANIOS": "5", "EXPORT_TTL_HORAS": "24", "CERT_DIR": "certificados",
             "EXPORT_DIR": "exportaciones"}.items():
    if not vals.get(k):
        nuevos[k] = v
if nuevos:
    with open(ENV, "a", encoding="utf-8") as f:
        f.write("\n# --- Paso 3: ciclo de vida (Modulo B) ---\n")
        for k, v in nuevos.items():
            f.write(f"{k}={v}\n")
    print("Variables nuevas agregadas a .env:", ", ".join(nuevos))

for d in ("certificados", "exportaciones"):
    os.makedirs(d, mode=0o700, exist_ok=True)

sql = """
ALTER TABLE sistema_clinico.expedientes ADD COLUMN IF NOT EXISTS retener_hasta DATE NULL;
UPDATE sistema_clinico.expedientes
   SET retener_hasta = DATE_ADD(DATE(fecha_registro), INTERVAL 5 YEAR) WHERE retener_hasta IS NULL;

CREATE TABLE IF NOT EXISTS sistema_clinico.exportaciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  archivo VARCHAR(200) NOT NULL,
  sha256 CHAR(64) NOT NULL,
  k INT NOT NULL, l INT NOT NULL,
  filas INT NOT NULL, suprimidos INT NOT NULL,
  generado_por INT NOT NULL,
  creado_en TIMESTAMP NOT NULL DEFAULT current_timestamp(),
  expira_en DATETIME NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS sistema_clinico.certificados_sanitizacion (
  id CHAR(36) NOT NULL PRIMARY KEY,
  origen ENUM('ARCO','TTL') NOT NULL,
  folio_arco VARCHAR(60) NULL,
  emitido_en TIMESTAMP NOT NULL DEFAULT current_timestamp(),
  sha256 CHAR(64) NOT NULL,
  archivo_json VARCHAR(200) NOT NULL,
  archivo_pdf VARCHAR(200) NOT NULL,
  registros INT NOT NULL,
  operador_id INT NULL
) ENGINE=InnoDB;

GRANT SELECT, INSERT, UPDATE, DELETE ON sistema_clinico.expedientes TO 'clinica_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON sistema_clinico.exportaciones TO 'clinica_app'@'localhost';
GRANT SELECT, INSERT ON sistema_clinico.certificados_sanitizacion TO 'clinica_app'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON clinica_bobeda.identidades TO 'clinica_vault'@'localhost';
FLUSH PRIVILEGES;
"""
subprocess.run(["sudo", "mariadb"], input=sql.encode(), check=True)
print("Listo: retencion (retener_hasta), exportaciones y certificados creados.")
