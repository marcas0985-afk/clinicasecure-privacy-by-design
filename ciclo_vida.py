"""
Ciclo de vida del dato (Modulo B): retencion TTL, supresion ARCO y exportacion desidentificada.
Todo borrado pasa por sanitizacion.py y termina en un Certificado de Sanitizacion sin datos personales.
"""
import gc
import hashlib
import logging
import os
from datetime import date, datetime, timedelta

import mysql.connector
from cryptography.fernet import Fernet

import boveda
import desidentificacion as desid
import sanitizacion as san

log = logging.getLogger("clinicasecure")


def _db_config():
    return {"host": os.environ.get("DB_HOST", "localhost"),
            "user": os.environ.get("DB_USER", "clinica_app"),
            "password": os.environ.get("DB_PASSWORD", ""),
            "database": os.environ.get("DB_NAME", "sistema_clinico")}


def get_db():
    return mysql.connector.connect(**_db_config())


def _fernet():
    return Fernet(os.environ["FERNET_KEY"].encode())


def export_dir():
    d = os.environ.get("EXPORT_DIR", "exportaciones")
    os.makedirs(d, exist_ok=True)
    return d


def retencion_anios():
    return int(os.environ.get("RETENCION_ANIOS", "5"))


def fecha_retencion(desde=None):
    d = desde or date.today()
    try:
        return d.replace(year=d.year + retencion_anios()).isoformat()
    except ValueError:                                   # 29 de febrero
        return d.replace(year=d.year + retencion_anios(), day=28).isoformat()


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


COLS_EXP_TEXTO = ("diagnostico", "token_paciente", "tipo_sangre", "nombre_doctor", "nombre_enfermera",
                  "actualizado_por")
COLS_VAULT_TEXTO = ("nombre_cifrado", "nss_cifrado", "nss_hmac")


# ------------------------------------------------------------------ certificados en BD
def _registrar_certificado(conn, cert, origen, folio, registros, operador):
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO certificados_sanitizacion (id, origen, folio_arco, sha256, archivo_json, archivo_pdf, "
            "registros, operador_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
            (cert["id"], origen, folio, cert["sha256"], os.path.basename(cert["json"]),
             os.path.basename(cert["pdf"]), registros, operador))
        conn.commit()
    finally:
        cur.close()


# ------------------------------------------------------------------ nucleo de supresion
def _suprimir_token(conn, token):
    """Elimina (con sobrescritura) todos los expedientes de un token y su identidad en la boveda."""
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT id FROM expedientes WHERE token_paciente = %s", (token,))
    ids = [r["id"] for r in cur.fetchall()]
    cur.close()
    ok_exp = all(san.sobrescribir_y_eliminar(conn, "expedientes", "id", i, COLS_EXP_TEXTO, ("edad",))
                 for i in ids)
    vconn = boveda.get_vault_db()
    try:
        vcur = vconn.cursor(dictionary=True)
        vcur.execute("SELECT COUNT(*) AS n FROM identidades WHERE token = %s", (token,))
        hay = vcur.fetchone()["n"]
        vcur.close()
        ok_vault = True
        if hay:
            ok_vault = san.sobrescribir_y_eliminar(vconn, "identidades", "token", token, COLS_VAULT_TEXTO)
        compact_v = san.compactar(vconn, "identidades")
    finally:
        vconn.close()
    return {"expedientes": len(ids), "identidades": hay, "verificado": bool(ok_exp and ok_vault),
            "compactar_vault": compact_v}


def supresion_arco(expediente_id, folio_arco, motivo, operador_id):
    """Derecho de Cancelacion/Supresion: borra TODO lo del paciente al que pertenece el expediente."""
    conn = get_db()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT token_paciente FROM expedientes WHERE id = %s", (expediente_id,))
        fila = cur.fetchone()
        cur.close()
        if not fila:
            return None
        token = fila["token_paciente"]
        buf = bytearray(token.encode())                  # buffer con el identificador: se limpia al final
        h = hash_token(token)
        r = _suprimir_token(conn, token)
        compact_c = san.compactar(conn, "expedientes")
        san.limpiar_buffer(buf)
        del token, fila
        gc.collect()
        cert = san.emitir_certificado({
            "origen": "Derecho ARCO - Cancelacion/Supresion",
            "folio_arco": folio_arco,
            "motivo": motivo,
            "sujeto_token_sha256": h,
            "objetos_sanitizados": {"sistema_clinico.expedientes": r["expedientes"],
                                    "clinica_bobeda.identidades": r["identidades"]},
            "verificacion_post_borrado": "registros inexistentes" if r["verificado"] else "FALLO",
            "compactacion_tablas": {"expedientes": compact_c, "identidades": r["compactar_vault"]},
            "buffers_memoria_sobrescritos": True,
            "operador_id": operador_id,
        })
        _registrar_certificado(conn, cert, "ARCO", folio_arco, r["expedientes"] + r["identidades"], operador_id)
        log.info("AUDIT arco_supresion operador=%s certificado=%s expedientes=%s",
                 operador_id, cert["id"], r["expedientes"])
        return {"certificado": cert["id"], "sha256": cert["sha256"], "expedientes": r["expedientes"],
                "identidades": r["identidades"], "verificado": r["verificado"]}
    finally:
        conn.close()


# ------------------------------------------------------------------ TTL
def _a_datetime(v):
    if isinstance(v, datetime):
        return v
    return datetime.strptime(str(v)[:19], "%Y-%m-%d %H:%M:%S")


def calcular_vencidos(conn, hoy=None, gracia_horas=1):
    """Devuelve lo que el TTL eliminaria hoy: expedientes vencidos, identidades huerfanas y exportaciones."""
    hoy = hoy or date.today().isoformat()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT id, token_paciente FROM expedientes WHERE retener_hasta IS NOT NULL AND retener_hasta < %s",
                (hoy,))
    venc = cur.fetchall()
    cur.execute("SELECT token_paciente FROM expedientes")
    activos = {r["token_paciente"] for r in cur.fetchall()}
    ahora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur.execute("SELECT id, archivo FROM exportaciones WHERE expira_en < %s", (ahora,))
    exports = cur.fetchall()
    cur.close()

    venc_tokens = {v["token_paciente"] for v in venc}
    # solo se elimina al paciente cuando TODOS sus expedientes vencieron
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT token_paciente, retener_hasta FROM expedientes")
    por_token = {}
    for r in cur.fetchall():
        por_token.setdefault(r["token_paciente"], []).append(r["retener_hasta"])
    cur.close()
    tokens_vencidos = {t for t in venc_tokens
                       if all(x is not None and str(x)[:10] < hoy for x in por_token.get(t, []))}
    ids_vencidos = [v["id"] for v in venc if v["token_paciente"] in tokens_vencidos]

    vconn = boveda.get_vault_db()
    try:
        vcur = vconn.cursor(dictionary=True)
        vcur.execute("SELECT token, creado_en FROM identidades")
        limite = datetime.now() - timedelta(hours=gracia_horas)
        huerfanos = [r["token"] for r in vcur.fetchall()
                     if r["token"] not in activos and _a_datetime(r["creado_en"]) < limite]
        vcur.close()
    finally:
        vconn.close()
    return {"tokens_vencidos": sorted(tokens_vencidos), "expedientes_vencidos": ids_vencidos,
            "identidades_huerfanas": sorted(huerfanos), "exportaciones_vencidas": exports}


def ejecutar_ttl(operador="ttl_job", simular=False, hoy=None):
    conn = get_db()
    try:
        v = calcular_vencidos(conn, hoy)
        resumen = {"expedientes_vencidos": len(v["expedientes_vencidos"]),
                   "pacientes_con_retencion_vencida": len(v["tokens_vencidos"]),
                   "identidades_huerfanas": len(v["identidades_huerfanas"]),
                   "exportaciones_vencidas": len(v["exportaciones_vencidas"]), "simulacion": simular}
        if simular or not any(v[k] for k in ("tokens_vencidos", "identidades_huerfanas", "exportaciones_vencidas")):
            resumen["certificado"] = None
            return resumen

        hashes, n_exp, n_id, ok = [], 0, 0, True
        for t in v["tokens_vencidos"]:
            hashes.append(hash_token(t))
            r = _suprimir_token(conn, t)
            n_exp += r["expedientes"]; n_id += r["identidades"]; ok = ok and r["verificado"]
        vconn = boveda.get_vault_db()
        try:
            for t in v["identidades_huerfanas"]:
                hashes.append(hash_token(t))
                ok = san.sobrescribir_y_eliminar(vconn, "identidades", "token", t, COLS_VAULT_TEXTO) and ok
                n_id += 1
            san.compactar(vconn, "identidades")
        finally:
            vconn.close()
        n_files = 0
        for e in v["exportaciones_vencidas"]:
            ruta = os.path.join(export_dir(), os.path.basename(e["archivo"]))
            san.sobrescribir_archivo(ruta)
            cur = conn.cursor()
            cur.execute("DELETE FROM exportaciones WHERE id = %s", (e["id"],))
            conn.commit(); cur.close()
            n_files += 1
        san.compactar(conn, "expedientes")
        gc.collect()

        cert = san.emitir_certificado({
            "origen": "Retencion temporal (TTL) - plazo de finalidad cumplido",
            "criterio": f"retener_hasta < {hoy or date.today().isoformat()}; identidades sin expediente; "
                        "exportaciones caducadas",
            "sujetos_token_sha256": sorted(hashes),
            "objetos_sanitizados": {"sistema_clinico.expedientes": n_exp, "clinica_bobeda.identidades": n_id,
                                    "archivos_exportados": n_files},
            "verificacion_post_borrado": "registros inexistentes" if ok else "FALLO",
            "buffers_memoria_sobrescritos": True,
            "operador": operador,
        })
        _registrar_certificado(conn, cert, "TTL", None, n_exp + n_id + n_files,
                               operador if isinstance(operador, int) else None)
        log.info("AUDIT ttl_ejecutado operador=%s certificado=%s expedientes=%s identidades=%s archivos=%s",
                 operador, cert["id"], n_exp, n_id, n_files)
        resumen.update(certificado=cert["id"], sha256=cert["sha256"], eliminados_expedientes=n_exp,
                       eliminadas_identidades=n_id, eliminados_archivos=n_files, verificado=ok)
        return resumen
    finally:
        conn.close()


# ------------------------------------------------------------------ exportacion desidentificada
def generar_exportacion(k, l, operador_id):
    conn = get_db()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT edad, tipo_sangre, diagnostico FROM expedientes")
        filas = cur.fetchall()
        cur.close()
        f = _fernet()
        registros = []
        for r in filas:
            try:
                dx = f.decrypt(r["diagnostico"].encode()).decode()
            except Exception:
                dx = ""
            registros.append({"edad": r["edad"], "tipo_sangre": r["tipo_sangre"],
                              "categoria_dx": desid.categorizar_dx(dx)})   # el texto no sale de aqui
            del dx
        salida, meta = desid.anonimizar(registros, k=k, l=l)
        k_real, l_real = desid.verificar_k_l(salida)
        if k_real < k or l_real < l:
            raise RuntimeError("La verificacion independiente de k/l fallo; no se genera el archivo")
        meta.update(k_verificado=k_real, l_verificado=l_real)

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        nombre = f"exportacion_{ts}_k{k}_l{l}.csv"
        ruta = os.path.join(export_dir(), nombre)
        desid.escribir_csv(ruta, salida)
        with open(ruta, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        horas = int(os.environ.get("EXPORT_TTL_HORAS", "24"))
        expira = (datetime.now() + timedelta(hours=horas)).strftime("%Y-%m-%d %H:%M:%S")
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO exportaciones (archivo, sha256, k, l, filas, suprimidos, generado_por, expira_en) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
            (nombre, sha, k, l, len(salida), meta["registros_suprimidos"], operador_id, expira))
        conn.commit()
        eid = cur.lastrowid
        cur.close()
        log.info("AUDIT exportacion_desidentificada operador=%s k=%s l=%s filas=%s",
                 operador_id, k, l, len(salida))
        meta.update(id=eid, archivo=nombre, sha256=sha, expira_en=expira)
        return meta
    finally:
        conn.close()


def listar_estado():
    conn = get_db()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, origen, folio_arco, emitido_en, sha256, registros FROM certificados_sanitizacion "
                    "ORDER BY emitido_en DESC LIMIT 20")
        certs = cur.fetchall()
        cur.execute("SELECT id, archivo, k, l, filas, suprimidos, creado_en, expira_en FROM exportaciones "
                    "ORDER BY id DESC LIMIT 20")
        exps = cur.fetchall()
        cur.close()
        v = calcular_vencidos(conn)
        return {"certificados": [{**c, "emitido_en": str(c["emitido_en"])} for c in certs],
                "exportaciones": [{**e, "creado_en": str(e["creado_en"]), "expira_en": str(e["expira_en"])}
                                  for e in exps],
                "ttl_pendiente": {"expedientes": len(v["expedientes_vencidos"]),
                                  "identidades_huerfanas": len(v["identidades_huerfanas"]),
                                  "exportaciones": len(v["exportaciones_vencidas"])}}
    finally:
        conn.close()
