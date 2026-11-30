"""
Paso 2: crea la boveda de identidad y migra los expedientes existentes.
Seguro de repetir. Uso (con el venv activo, dentro del proyecto):  python migrar_paso2.py
"""
import secrets
import subprocess
import sys

import mysql.connector
from cryptography.fernet import Fernet
from dotenv import dotenv_values, load_dotenv

ENV = ".env"


def asegurar_env():
    vals = dotenv_values(ENV)
    nuevos = {}
    if not vals.get("VAULT_KEY"):
        nuevos["VAULT_KEY"] = Fernet.generate_key().decode()
    if not vals.get("TOKEN_KEY"):
        nuevos["TOKEN_KEY"] = secrets.token_hex(32)
    if not vals.get("VAULT_DB_PASSWORD"):
        nuevos["VAULT_DB_PASSWORD"] = secrets.token_urlsafe(18)
    for k, v in {"VAULT_DB_HOST": "localhost", "VAULT_DB_USER": "clinica_vault",
                 "VAULT_DB_NAME": "clinica_bobeda"}.items():
        if not vals.get(k):
            nuevos[k] = v
    if nuevos:
        with open(ENV, "a", encoding="utf-8") as f:
            f.write("\n# --- Paso 2: boveda de identidad ---\n")
            for k, v in nuevos.items():
                f.write(f"{k}={v}\n")
        print("Variables nuevas agregadas a .env:", ", ".join(nuevos))


def sql_root(sql):
    subprocess.run(["sudo", "mariadb"], input=sql.encode(), check=True)


asegurar_env()
cfg = dotenv_values(ENV)
p = cfg["VAULT_DB_PASSWORD"].replace("\\", "\\\\").replace("'", "''")

# 1) boveda, usuario de la boveda y columna token en expedientes
sql_root(f"""
CREATE DATABASE IF NOT EXISTS clinica_bobeda CHARACTER SET utf8mb4;
CREATE TABLE IF NOT EXISTS clinica_bobeda.identidades (
  token CHAR(32) NOT NULL PRIMARY KEY,
  nss_hmac CHAR(64) NOT NULL UNIQUE,
  nombre_cifrado TEXT NOT NULL,
  nss_cifrado TEXT NOT NULL,
  creado_en TIMESTAMP NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB;
CREATE USER IF NOT EXISTS 'clinica_vault'@'localhost' IDENTIFIED BY '{p}';
ALTER USER 'clinica_vault'@'localhost' IDENTIFIED BY '{p}';
GRANT SELECT, INSERT, DELETE ON clinica_bobeda.* TO 'clinica_vault'@'localhost';
FLUSH PRIVILEGES;
ALTER TABLE sistema_clinico.expedientes ADD COLUMN IF NOT EXISTS token_paciente CHAR(32) NULL AFTER id;
""")

# 2) mover nombre y NSS de cada expediente a la boveda
load_dotenv(override=True)
import boveda  # noqa: E402  (necesita las variables ya cargadas)

conn = mysql.connector.connect(host=cfg.get("DB_HOST", "localhost"), user=cfg.get("DB_USER", "clinica_app"),
                               password=cfg["DB_PASSWORD"], database=cfg.get("DB_NAME", "sistema_clinico"))
cur = conn.cursor(dictionary=True)
cur.execute("SELECT COUNT(*) AS n FROM information_schema.columns WHERE table_schema = DATABASE() "
            "AND table_name = 'expedientes' AND column_name IN ('nombre_paciente','nss')")
if cur.fetchone()["n"] == 2:
    cur.execute("SELECT id, nombre_paciente, nss FROM expedientes WHERE token_paciente IS NULL")
    filas = cur.fetchall()
    for f in filas:
        token = boveda.tokenizar(f["nombre_paciente"], f["nss"])
        cur.execute("UPDATE expedientes SET token_paciente = %s WHERE id = %s", (token, f["id"]))
    conn.commit()
    print(f"Expedientes migrados a la boveda: {len(filas)}")
cur.close()
conn.close()

# 3) quitar los datos personales de la tabla clinica
sql_root("""
ALTER TABLE sistema_clinico.expedientes
  MODIFY token_paciente CHAR(32) NOT NULL,
  DROP COLUMN IF EXISTS nombre_paciente,
  DROP COLUMN IF EXISTS nss,
  ADD INDEX IF NOT EXISTS idx_token (token_paciente);
""")
print("Listo: la tabla expedientes ya no contiene nombre ni NSS.")
