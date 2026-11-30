import getpass, pyotp
from app import get_db, hash_password

u = input("Usuario a reiniciar: ").strip()
pw = getpass.getpass("Nueva contraseña (mínimo 10 caracteres): ")
assert len(pw) >= 10, "Contraseña demasiado corta"
secreto = pyotp.random_base32()

conn = get_db(); cur = conn.cursor()
cur.execute("UPDATE empleados SET password_hash=%s, otp_secret=%s WHERE usuario=%s",
            (hash_password(pw), secreto, u))
conn.commit()
print("Filas actualizadas:", cur.rowcount)
if cur.rowcount:
    print("Nuevo secreto 2FA (agrégalo al autenticador, no lo pegues aquí):", secreto)
