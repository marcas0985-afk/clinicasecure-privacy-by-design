"""Crea (una sola vez) la cuenta de administrador. Uso:  python crear_admin.py"""
import getpass
import pyotp
from app import get_db, hash_password, ROL_ADMIN

usuario = input("Usuario admin: ").strip()
correo = input("Correo: ").strip()
password = getpass.getpass("Contraseña (min. 10 caracteres): ")
assert len(password) >= 10, "Contraseña demasiado corta"
secreto = pyotp.random_base32()

conn = get_db()
cur = conn.cursor()
cur.execute("""INSERT INTO empleados (nombre, ap_paterno, ap_materno, correo, usuario, rol,
               password_hash, otp_secret, esta_aprobado) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,1)""",
            ("Administrador", "Sistema", "", correo, usuario, ROL_ADMIN, hash_password(password), secreto))
conn.commit()
print("\nAdmin creado. Agrega este secreto a Google Authenticator:", secreto)
