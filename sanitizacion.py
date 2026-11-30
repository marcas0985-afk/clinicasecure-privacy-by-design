"""
Borrado seguro y Certificado de Sanitizacion (Modulo B, requisito 3).

Referencia: NIST SP 800-88 Rev. 1, tecnica "Clear" (sobrescritura logica).
  - Cada campo se sobrescribe en 3 pasadas (ceros, unos, aleatorio) ANTES de eliminar la fila.
  - Se verifica que el registro ya no exista y se intenta compactar la tabla (OPTIMIZE).
  - Los buffers en memoria que contuvieron datos se sobrescriben con ceros.
  - Se emite un certificado JSON + PDF con hash SHA-256 y firma HMAC-SHA256.
El certificado NUNCA contiene datos personales: solo el SHA-256 del token y conteos.
"""
import gc
import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import datetime, timezone

METODO = "NIST SP 800-88 Rev.1 - Clear (sobrescritura logica de 3 pasadas + verificacion)"
PASADAS = 3


def cert_dir():
    d = os.environ.get("CERT_DIR", "certificados")
    os.makedirs(d, exist_ok=True)
    return d


# ------------------------------------------------------------------ memoria
def limpiar_buffer(buf):
    """Sobrescribe un bytearray con ceros (pasada aleatoria y luego ceros)."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = secrets.randbelow(256)
        for i in range(len(buf)):
            buf[i] = 0
    return buf


# ------------------------------------------------------------------ patrones de pasada
def _patron_texto(pasada, n):
    if n <= 0:
        return ""
    if pasada == 0:
        return "0" * n
    if pasada == 1:
        return "1" * n
    return secrets.token_hex(n)[:n]


def _patron_entero(pasada):
    return 0 if pasada < 2 else secrets.randbelow(100)


# ------------------------------------------------------------------ sobrescritura de filas
def sobrescribir_y_eliminar(conn, tabla, pk, valor_pk, columnas_texto=(), columnas_enteras=()):
    """
    Sobrescribe en 3 pasadas las columnas indicadas de UNA fila y luego la elimina.
    Devuelve True si tras el borrado la fila ya no existe.
    `tabla`, `pk` y columnas son constantes del codigo (nunca vienen del usuario).
    """
    cur = conn.cursor(dictionary=True)
    try:
        if columnas_texto:
            cur.execute(f"SELECT {', '.join(columnas_texto)} FROM {tabla} WHERE {pk} = %s", (valor_pk,))
            fila = cur.fetchone()
            if not fila:
                return True
            # la longitud original se conserva en un buffer que luego se limpia
            buffers = {c: bytearray(str(fila[c] or "").encode()) for c in columnas_texto}
            largos = {c: len(b) for c, b in buffers.items()}
            for b in buffers.values():
                limpiar_buffer(b)
            del fila
        else:
            largos = {}
        for p in range(PASADAS):
            sets, vals = [], []
            for c in columnas_texto:
                sets.append(f"{c} = %s"); vals.append(_patron_texto(p, largos[c]))
            for c in columnas_enteras:
                sets.append(f"{c} = %s"); vals.append(_patron_entero(p))
            if sets:
                cur.execute(f"UPDATE {tabla} SET {', '.join(sets)} WHERE {pk} = %s", (*vals, valor_pk))
                conn.commit()
        cur.execute(f"DELETE FROM {tabla} WHERE {pk} = %s", (valor_pk,))
        conn.commit()
        cur.execute(f"SELECT COUNT(*) AS n FROM {tabla} WHERE {pk} = %s", (valor_pk,))
        return cur.fetchone()["n"] == 0
    finally:
        cur.close()


def compactar(conn, tabla):
    """Reconstruye la tabla para liberar paginas con filas borradas. Devuelve 'ok' o 'no_disponible'."""
    cur = conn.cursor()
    try:
        cur.execute(f"OPTIMIZE TABLE {tabla}")
        try:
            cur.fetchall()
        except Exception:
            pass
        return "ok"
    except Exception:
        return "no_disponible"
    finally:
        cur.close()


# ------------------------------------------------------------------ archivos
def sobrescribir_archivo(ruta):
    """Clear sobre un archivo: 3 pasadas con fsync, truncado y eliminacion."""
    if not os.path.isfile(ruta):
        return False
    tam = os.path.getsize(ruta)
    with open(ruta, "r+b", buffering=0) as f:
        for p in range(PASADAS):
            f.seek(0)
            patron = b"\x00" if p == 0 else b"\xff" if p == 1 else None
            restante = tam
            while restante > 0:
                n = min(restante, 65536)
                f.write(patron * n if patron else secrets.token_bytes(n))
                restante -= n
            f.flush()
            os.fsync(f.fileno())
        f.truncate(0)
        os.fsync(f.fileno())
    os.remove(ruta)
    return not os.path.exists(ruta)


# ------------------------------------------------------------------ certificado
def sha256_texto(texto):
    return hashlib.sha256(texto.encode()).hexdigest()


def _canonico(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _clave_firma():
    k = os.environ.get("CERT_KEY")
    if not k:
        raise RuntimeError("Falta CERT_KEY en .env (ejecuta migrar_paso3.py).")
    return k.encode()


def emitir_certificado(datos):
    """
    Genera certificado JSON + PDF + archivo .sha256. `datos` describe QUE se sanitizo (sin PII).
    Devuelve dict con id, rutas y hash.
    """
    cid = str(uuid.uuid4())
    cert = {
        "tipo": "Certificado de Sanitizacion",
        "version": "1.0",
        "id": cid,
        "emitido_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "norma": "NIST SP 800-88 Rev.1",
        "metodo": METODO,
        "pasadas": PASADAS,
        **datos,
    }
    canon = _canonico(cert)
    sha = hashlib.sha256(canon).hexdigest()
    firma = hmac.new(_clave_firma(), canon, hashlib.sha256).hexdigest()
    doc = {"certificado": cert,
           "integridad": {"algoritmo_hash": "SHA-256", "sha256": sha,
                          "firma_hmac_sha256": firma,
                          "canonicalizacion": "JSON con llaves ordenadas, UTF-8, separadores compactos"}}

    base = os.path.join(cert_dir(), f"certificado_{cid}")
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
    _escribir_pdf(base + ".pdf", cert, sha, firma)

    with open(base + ".sha256", "w", encoding="utf-8") as f:       # compatible con `sha256sum -c`
        for ext in (".json", ".pdf"):
            with open(base + ext, "rb") as g:
                f.write(f"{hashlib.sha256(g.read()).hexdigest()}  {os.path.basename(base)}{ext}\n")
    return {"id": cid, "json": base + ".json", "pdf": base + ".pdf", "sha256": sha, "firma": firma}


def verificar_certificado(ruta_json):
    """Recalcula SHA-256 y firma HMAC. Devuelve (ok, detalle)."""
    with open(ruta_json, encoding="utf-8") as f:
        doc = json.load(f)
    canon = _canonico(doc["certificado"])
    sha = hashlib.sha256(canon).hexdigest()
    firma = hmac.new(_clave_firma(), canon, hashlib.sha256).hexdigest()
    ok_sha = hmac.compare_digest(sha, doc["integridad"]["sha256"])
    ok_firma = hmac.compare_digest(firma, doc["integridad"]["firma_hmac_sha256"])
    return ok_sha and ok_firma, {"sha256_coincide": ok_sha, "firma_coincide": ok_firma, "sha256": sha}


def _escribir_pdf(ruta, cert, sha, firma):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    st = getSampleStyleSheet()
    mono = st["Code"]; mono.fontSize = 7.5; mono.leading = 9
    d = SimpleDocTemplate(ruta, pagesize=letter, leftMargin=2 * cm, rightMargin=2 * cm,
                          topMargin=2 * cm, bottomMargin=2 * cm, title="Certificado de Sanitizacion")
    filas = [["Campo", "Valor"]]
    omitir = {"tipo", "version", "detalle"}
    for k, v in cert.items():
        if k in omitir:
            continue
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        filas.append([Paragraph(str(k), st["BodyText"]), Paragraph(str(v), st["BodyText"])])
    tabla = Table(filas, colWidths=[4.5 * cm, 12.5 * cm], repeatRows=1)
    tabla.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2d3a5a")),
                               ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    historia = [Paragraph("Certificado de Sanitización", st["Title"]),
                Paragraph("ClinicaSecure — supresión segura de datos personales", st["Heading3"]),
                Spacer(1, 10), tabla, Spacer(1, 14),
                Paragraph("<b>Integridad</b>", st["Heading4"]),
                Paragraph("Algoritmo: SHA-256 sobre el JSON canónico del certificado.", st["BodyText"]),
                Paragraph(f"SHA-256: {sha}", mono),
                Paragraph(f"Firma HMAC-SHA256: {firma}", mono), Spacer(1, 8),
                Paragraph("Este certificado no contiene datos personales: el paciente se identifica solo por "
                          "el SHA-256 de su token. Verifíquelo con <i>verificar_certificado.py</i>.",
                          st["BodyText"])]
    d.build(historia)
    gc.collect()
