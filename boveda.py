"""
Boveda de identidad (tokenizacion).

Los identificadores directos (nombre, NSS) viven SOLO aqui, en una base de datos
distinta (clinica_bobeda), con otro usuario de BD y otra llave de cifrado (VAULT_KEY).
La base clinica guarda unicamente un token opaco aleatorio.
"""
import os
import hmac
import hashlib
import secrets

import mysql.connector
from cryptography.fernet import Fernet


def _env(nombre):
    v = os.environ.get(nombre)
    if not v:
        raise RuntimeError(f"Falta la variable de entorno {nombre} (ejecuta migrar_paso2.py).")
    return v


_cipher = Fernet(_env("VAULT_KEY").encode())
_TOKEN_KEY = _env("TOKEN_KEY").encode()

vault_config = {
    "host": os.environ.get("VAULT_DB_HOST", "localhost"),
    "user": os.environ.get("VAULT_DB_USER", "clinica_vault"),
    "password": _env("VAULT_DB_PASSWORD"),
    "database": os.environ.get("VAULT_DB_NAME", "clinica_bobeda"),
}


def get_vault_db():
    return mysql.connector.connect(**vault_config)


def _enc(txt):
    return _cipher.encrypt(txt.encode()).decode()


def _dec(txt):
    return _cipher.decrypt(txt.encode()).decode()


def _hmac_nss(nss):
    """HMAC del NSS: permite detectar al mismo paciente sin guardar el NSS en claro."""
    return hmac.new(_TOKEN_KEY, nss.encode(), hashlib.sha256).hexdigest()


def tokenizar(nombre, nss):
    """Devuelve el token del paciente; si ya existe (mismo NSS) reutiliza el mismo."""
    h = _hmac_nss(nss)
    conn = get_vault_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT token FROM identidades WHERE nss_hmac = %s", (h,))
        fila = cur.fetchone()
        if fila:
            return fila[0]
        token = secrets.token_hex(16)                   # opaco: no se deriva de ningun dato
        cur.execute(
            "INSERT INTO identidades (token, nss_hmac, nombre_cifrado, nss_cifrado) VALUES (%s,%s,%s,%s)",
            (token, h, _enc(nombre), _enc(nss)))
        conn.commit()
        return token
    finally:
        cur.close()
        conn.close()


def resolver(tokens):
    """token -> {'nombre':..., 'nss':...} para los tokens pedidos."""
    tokens = list({t for t in tokens if t})
    if not tokens:
        return {}
    conn = get_vault_db()
    cur = conn.cursor(dictionary=True)
    try:
        marcas = ",".join(["%s"] * len(tokens))
        cur.execute(f"SELECT token, nombre_cifrado, nss_cifrado FROM identidades WHERE token IN ({marcas})", tokens)
        return {r["token"]: {"nombre": _dec(r["nombre_cifrado"]), "nss": _dec(r["nss_cifrado"])}
                for r in cur.fetchall()}
    finally:
        cur.close()
        conn.close()
