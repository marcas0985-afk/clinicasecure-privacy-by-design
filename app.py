"""
ClinicaSecure - Paso 1: correcciones de seguridad.
Los secretos ya NO viven en el codigo: se leen de variables de entorno (.env).
"""
import os
import re
import time
import hmac
import hashlib
import base64
import logging
from datetime import datetime
from functools import wraps
from urllib.parse import urlparse

import bcrypt                      # solo para migrar hashes antiguos
import pyotp
import mysql.connector
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from cryptography.fernet import Fernet
from flask import (Flask, render_template, request, jsonify, session,
                   redirect, url_for, send_from_directory)

try:                               # .env opcional (pip install python-dotenv)
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

import boveda                                         # Paso 2: boveda de identidad (tokens)
import sanitizacion
import ciclo_vida                                     # Paso 3: TTL, ARCO y exportacion desidentificada
from politicas import (autorizar, proyectar, ROL_ADMIN, ROLES_MEDICOS, ROLES_CLINICOS)

log = logging.getLogger("clinicasecure")
logging.basicConfig(level=logging.INFO)

# Modulo C: los eventos AUDIT tambien viajan por Syslog RFC 5424 al colector SIEM
if os.environ.get("SYSLOG_HOST"):
    import syslog_rfc5424
    log.addHandler(syslog_rfc5424.Rfc5424Handler(
        os.environ["SYSLOG_HOST"], os.environ.get("SYSLOG_PORT", "5514"), os.environ.get("SYSLOG_PROTO", "udp")))


def _l(valor, n=64):
    """Valor controlado por el usuario -> seguro para el log (sin espacios ni saltos: no se pueden falsear campos)."""
    return re.sub(r"[^\w.@+-]", "_", str(valor))[:n]


def _env(nombre):
    valor = os.environ.get(nombre)
    if not valor:
        raise RuntimeError(f"Falta la variable de entorno {nombre}. Revisa tu archivo .env (ver .env.example).")
    return valor


app = Flask(__name__)
app.secret_key = _env("SECRET_KEY")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",  # pon 1 cuando uses HTTPS
    PERMANENT_SESSION_LIFETIME=15 * 60,                                  # sesion de 15 min
)

cipher_suite = Fernet(_env("FERNET_KEY").encode())
PEPPER = _env("PEPPER").encode()

db_config = {
    "host": os.environ.get("DB_HOST", "localhost"),
    "user": os.environ.get("DB_USER", "clinica_app"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": os.environ.get("DB_NAME", "sistema_clinico"),
}


def get_db():
    return mysql.connector.connect(**db_config)


# ---------------------------------------------------------------- roles
ROLES_REGISTRABLES = ROLES_CLINICOS          # el admin NUNCA se crea desde el formulario publico


# ------------------------------------------------- contraseñas: Argon2id + pepper
_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)  # Argon2id, salt unico automatico


def _preparar(password: str) -> str:
    """Pepper a nivel de aplicacion: HMAC-SHA256(pepper, password)."""
    return base64.b64encode(hmac.new(PEPPER, password.encode("utf-8"), hashlib.sha256).digest()).decode()


def hash_password(password: str) -> str:
    return _ph.hash(_preparar(password))


_HASH_FALSO = None


def verificar_password(user, password: str):
    """Devuelve (ok, nuevo_hash_o_None). Migra hashes bcrypt viejos a Argon2id."""
    global _HASH_FALSO
    if _HASH_FALSO is None:
        _HASH_FALSO = hash_password("relleno-tiempo-constante")
    if not user:                      # mismo costo exista o no el usuario
        try:
            _ph.verify(_HASH_FALSO, _preparar(password))
        except Exception:
            pass
        return False, None
    h = user["password_hash"] or ""
    if h.startswith("$argon2"):
        try:
            _ph.verify(h, _preparar(password))
        except (VerifyMismatchError, InvalidHashError):
            return False, None
        nuevo = hash_password(password) if _ph.check_needs_rehash(h) else None
        return True, nuevo
    # hash antiguo (bcrypt) -> se verifica y se migra
    try:
        ok = bcrypt.checkpw(password.encode("utf-8"), h.encode("utf-8"))
    except ValueError:
        ok = False
    return ok, (hash_password(password) if ok else None)


# ------------------------------------------------- limite de intentos (anti fuerza bruta)
_intentos = {}
VENTANA, MAX_INTENTOS = 300, 5


def _bloqueado(clave) -> bool:
    ahora = time.time()
    _intentos[clave] = [t for t in _intentos.get(clave, []) if ahora - t < VENTANA]
    return len(_intentos[clave]) >= MAX_INTENTOS


def _fallo(clave):
    _intentos.setdefault(clave, []).append(time.time())


def _limpiar(clave):
    _intentos.pop(clave, None)


_ultimo_totp = {}                     # evita reutilizar el mismo codigo TOTP (replay)


def _totp_valido(user_id, secreto, codigo) -> bool:
    codigo = (codigo or "").strip()
    if _ultimo_totp.get(user_id) == codigo:
        return False
    if pyotp.TOTP(secreto.strip().upper()).verify(codigo, valid_window=1):
        _ultimo_totp[user_id] = codigo
        return True
    return False


# ------------------------------------------------- decoradores de acceso
def _respuesta_no_autorizado(codigo, mensaje):
    if request.path.startswith(("/api/", "/admin/")):
        return jsonify({"status": "error", "error": mensaje, "message": mensaje}), codigo
    return redirect(url_for("index"))


def login_required(f):
    @wraps(f)
    def deco(*a, **k):
        if "user_id" not in session:
            return _respuesta_no_autorizado(401, "Sesión requerida")
        return f(*a, **k)
    return deco


def roles_required(*roles):
    def decorador(f):
        @wraps(f)
        @login_required
        def deco(*a, **k):
            if session.get("rol") not in roles:
                return _respuesta_no_autorizado(403, "No autorizado para este rol")
            return f(*a, **k)
        return deco
    return decorador


# ------------------------------------------------- cabeceras y CSRF
@app.before_request
def proteger_post():
    """Rechaza POST que vengan de otro origen (defensa CSRF ademas de SameSite=Lax)."""
    if request.method == "POST":
        origen = request.headers.get("Origin") or request.headers.get("Referer")
        if origen and urlparse(origen).netloc != request.host:
            return jsonify({"status": "error", "message": "Origen no permitido"}), 403


@app.after_request
def cabeceras(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"      # nunca cachear paginas con PII
    return resp


# ------------------------------------------------- navegacion
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# ------------------------------------------------- panel de administracion (SOLO admin)
@app.route("/admin")
@roles_required(ROL_ADMIN)
def admin_panel():
    return render_template("admin.html")


@app.route("/admin/users")
@roles_required(ROL_ADMIN)
def get_users_json():
    try:
        conn = get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, nombre, ap_paterno, usuario, rol, correo, esta_aprobado FROM empleados")
        usuarios = cur.fetchall()
        cur.close(); conn.close()
        return jsonify(usuarios)
    except Exception:
        log.exception("Error al listar usuarios")
        return jsonify({"status": "error", "message": "Error interno"}), 500


@app.route("/admin/approve/<int:id>", methods=["POST"])
@roles_required(ROL_ADMIN)
def approve_user(id):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("UPDATE empleados SET esta_aprobado = 1 WHERE id = %s", (id,))
        conn.commit()
        cur.close(); conn.close()
        log.info("AUDIT aprobar_usuario admin=%s objetivo=%s", session["user_id"], id)
        return jsonify({"status": "success"})
    except Exception:
        log.exception("Error al aprobar usuario")
        return jsonify({"status": "error", "message": "Error interno"}), 500


# ------------------------------------------------- dashboard (minimizacion + propósito "listado")
@app.route("/bd")
@roles_required(*ROLES_CLINICOS)
def dashboard():
    try:
        pol = autorizar(session["rol"], "listado")
        uid = session["user_id"]
        conn = get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, token_paciente, edad, tipo_sangre, doctor_id, nombre_doctor, enfermera_id, "
            "nombre_enfermera, fecha_registro, ultima_actualizacion, actualizado_por "
            "FROM expedientes WHERE doctor_id = %s OR enfermera_id = %s ORDER BY fecha_registro DESC",
            (uid, uid))
        filas = cur.fetchall()
        cur.execute("SELECT id, nombre, ap_paterno, rol FROM empleados WHERE esta_aprobado = 1")
        personal = cur.fetchall()
        cur.close(); conn.close()

        identidades = boveda.resolver([f["token_paciente"] for f in filas])
        expedientes = [proyectar(pol, f, identidades.get(f["token_paciente"])) for f in filas]
        log.info("AUDIT politica_permitir usuario=%s rol=%s proposito=listado registros=%s",
                 uid, session["rol"], len(expedientes))
        return render_template("bd.html", expedientes=expedientes, personal=personal)
    except Exception:
        log.exception("Error en dashboard")
        return "Error interno", 500


# ------------------------------------------------- registro y login
@app.route("/register", methods=["POST"])
def register():
    try:
        d = request.form
        rol = d.get("role")
        if rol not in ROLES_REGISTRABLES:
            return jsonify({"status": "error", "message": "Rol no permitido"}), 400
        password = d.get("password") or ""
        if len(password) < 10:
            return jsonify({"status": "error", "message": "La contraseña debe tener al menos 10 caracteres"}), 400

        otp_secret = pyotp.random_base32()
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            """INSERT INTO empleados (nombre, ap_paterno, ap_materno, correo, usuario, rol,
                                      password_hash, otp_secret, esta_aprobado)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,0)""",
            (d.get("names"), d.get("pat"), d.get("mat"), d.get("email"),
             d.get("username"), rol, hash_password(password), otp_secret))
        conn.commit()
        cur.close(); conn.close()
        return jsonify({"status": "success", "otp_secret": otp_secret})
    except mysql.connector.IntegrityError:
        return jsonify({"status": "error", "message": "Usuario o correo ya registrado"}), 409
    except Exception:
        log.exception("Error en registro")
        return jsonify({"status": "error", "message": "Error interno"}), 500


@app.route("/login", methods=["POST"])
def login():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    otp_code = request.form.get("otp_code") or ""
    clave = (request.remote_addr, username.lower())

    if _bloqueado(clave):
        log.warning("AUDIT login_bloqueado usuario=%s ip=%s", _l(username), request.remote_addr)
        return jsonify({"status": "error", "message": "Demasiados intentos. Espera 5 minutos."}), 429

    conn = get_db()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM empleados WHERE usuario = %s", (username,))
    user = cur.fetchone()

    ok, nuevo_hash = verificar_password(user, password)
    # Mensaje unico para no revelar si fallo usuario, contraseña o 2FA
    generico = {"status": "error", "message": "Credenciales o código 2FA incorrectos."}

    if not ok or not _totp_valido(user["id"], user["otp_secret"], otp_code):
        conn.close()
        _fallo(clave)
        log.warning("AUDIT login_fallido usuario=%s ip=%s", _l(username), request.remote_addr)
        return jsonify(generico), 401

    if nuevo_hash:                                       # migracion bcrypt -> Argon2id
        cur.execute("UPDATE empleados SET password_hash = %s WHERE id = %s", (nuevo_hash, user["id"]))
        conn.commit()
    cur.close(); conn.close()

    if user["esta_aprobado"] == 0:
        return jsonify({"status": "error",
                        "message": "ACCESO RESTRINGIDO: Tu cuenta aún no ha sido validada por el administrador de ClinicaSecure."})

    _limpiar(clave)
    session.clear()                                      # nueva sesion (evita fijacion)
    session.permanent = True
    session["user_id"] = user["id"]
    session["nombre_completo"] = f"{user['nombre']} {user['ap_paterno']}"
    session["rol"] = user["rol"]                         # el secreto OTP ya NO se guarda en la sesion
    log.info("AUDIT login_ok usuario=%s rol=%s ip=%s", _l(username), _l(user["rol"]), request.remote_addr)
    destino = url_for("admin_panel") if user["rol"] == ROL_ADMIN else url_for("dashboard")
    return jsonify({"status": "success", "redirect": destino})


# ------------------------------------------------- expedientes (tokenizacion + ABAC por propósito)
def _es_responsable(p) -> bool:
    uid = int(session["user_id"])
    return uid in (int(p["doctor_id"]), int(p["enfermera_id"]))


def _desbloqueo(exp_id):
    """Propósito con el que se desbloqueo el expediente (o None si no hay desbloqueo vigente)."""
    d = session.get("desbloqueados", {}).get(str(exp_id))
    if d and d["exp"] > time.time():
        return d["proposito"]
    return None


@app.route("/guardar_expediente", methods=["POST"])
@roles_required(*ROLES_MEDICOS)                          # solo medicos crean expedientes
def guardar_expediente():
    nombre = (request.form.get("nombre") or "").strip()
    nss = (request.form.get("nss") or "").strip()
    edad = request.form.get("edad")
    sangre = request.form.get("sangre")
    diag = request.form.get("diagnostico") or ""
    doctor_id = request.form.get("doctor_id")
    enfermera_id = request.form.get("enfermera_id")

    if not (nombre and nss.isdigit() and len(nss) == 11 and edad and edad.isdigit() and diag):
        return "Datos inválidos", 400

    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT nombre, ap_paterno FROM empleados WHERE id=%s AND esta_aprobado=1 "
                    "AND rol IN ('Medico Especialista','Medico General')", (doctor_id,))
        doc = cur.fetchone()
        cur.execute("SELECT nombre, ap_paterno FROM empleados WHERE id=%s AND esta_aprobado=1 "
                    "AND rol='Enfermería'", (enfermera_id,))
        enf = cur.fetchone()
        if not doc or not enf:
            return "Doctor o enfermera inválidos", 400

        token = boveda.tokenizar(nombre, nss)            # nombre y NSS van SOLO a la boveda
        cur.execute(
            """INSERT INTO expedientes (token_paciente, edad, tipo_sangre, diagnostico, doctor_id,
                   nombre_doctor, enfermera_id, nombre_enfermera, actualizado_por, retener_hasta)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (token, int(edad), sangre, cipher_suite.encrypt(diag.encode()).decode(),
             doctor_id, f"{doc['nombre']} {doc['ap_paterno']}", enfermera_id,
             f"{enf['nombre']} {enf['ap_paterno']}", f"Registro: {session['nombre_completo']}",
             ciclo_vida.fecha_retencion()))
        conn.commit()
        log.info("AUDIT crear_expediente usuario=%s", session["user_id"])
    finally:
        cur.close(); conn.close()
    return redirect(url_for("dashboard"))


@app.route("/api/desbloquear_expediente/<int:id>", methods=["POST"])
@roles_required(*ROLES_CLINICOS)
def api_desbloquear(id):
    """Reautenticacion 2FA + PROPÓSITO declarado. El servidor decide; el formulario es solo cortesia."""
    clave = ("otp", session["user_id"])
    if _bloqueado(clave):
        return jsonify({"error": "Demasiados intentos. Espera 5 minutos."}), 429

    datos = request.get_json(silent=True) or {}
    codigo = datos.get("codigo", "")
    proposito = str(datos.get("proposito", ""))[:40]

    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT otp_secret FROM empleados WHERE id=%s", (session["user_id"],))
        emp = cur.fetchone()
        cur.execute("SELECT doctor_id, enfermera_id FROM expedientes WHERE id=%s", (id,))
        p = cur.fetchone()
    finally:
        cur.close(); conn.close()

    if not p or not _es_responsable(p):
        log.warning("AUDIT acceso_denegado usuario=%s ip=%s expediente=%s motivo=no_asignado",
                    session["user_id"], request.remote_addr, id)
        return jsonify({"error": "No autorizado"}), 403

    if not autorizar(session["rol"], proposito, detalle=True):   # <- control de function creep
        log.warning("AUDIT politica_denegar usuario=%s rol=%s proposito=%s expediente=%s ip=%s",
                    session["user_id"], _l(session["rol"]), _l(proposito), id, request.remote_addr)
        return jsonify({"error": "Propósito no autorizado para tu rol. Para análisis estadístico "
                                 "usa la exportación desidentificada."}), 403

    if not emp or not _totp_valido(f"u{session['user_id']}", emp["otp_secret"], codigo):
        _fallo(clave)
        return jsonify({"error": "Código incorrecto"}), 403

    _limpiar(clave)
    desb = dict(session.get("desbloqueados", {}))
    desb[str(id)] = {"exp": time.time() + 300, "proposito": proposito}
    session["desbloqueados"] = desb
    log.info("AUDIT desbloquear_expediente usuario=%s ip=%s expediente=%s proposito=%s",
             session["user_id"], request.remote_addr, id, _l(proposito))
    return jsonify({"status": "success"})


@app.route("/ver_detalle/<int:id>")
@roles_required(*ROLES_CLINICOS)
def ver_detalle(id):
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM expedientes WHERE id = %s", (id,))
    paciente = cur.fetchone()
    cur.close(); conn.close()

    if not paciente or not _es_responsable(paciente):    # misma respuesta: no revela si existe
        log.warning("AUDIT consulta_expediente usuario=%s ip=%s expediente=%s resultado=denegado",
                    session["user_id"], request.remote_addr, id)
        return render_template("404.html"), 404
    proposito = _desbloqueo(id)                          # 2FA y propósito: los guarda el SERVIDOR
    pol = autorizar(session["rol"], proposito, detalle=True) if proposito else None
    if not pol:
        log.warning("AUDIT consulta_expediente usuario=%s ip=%s expediente=%s resultado=sin_desbloqueo",
                    session["user_id"], request.remote_addr, id)
        return redirect(url_for("dashboard"))

    diag = None
    if "diagnostico" in pol["campos"]:
        try:
            diag = cipher_suite.decrypt(paciente["diagnostico"].encode()).decode()
        except Exception:
            diag = "[No se pudo descifrar]"
    identidad = boveda.resolver([paciente["token_paciente"]]).get(paciente["token_paciente"])
    p = proyectar(pol, paciente, identidad, diag)
    log.info("AUDIT ver_expediente usuario=%s rol=%s ip=%s expediente=%s proposito=%s",
             session["user_id"], _l(session["rol"]), request.remote_addr, id, _l(proposito))
    return render_template("detalle.html", p=p, diag_descifrado=p["diagnostico"], actualizaciones=[],
                           proposito=proposito, puede_anotar=pol["puede_anotar"])


@app.route("/agregar_actualizacion/<int:id>", methods=["POST"])
@roles_required(*ROLES_CLINICOS)
def agregar_actualizacion(id):
    nota = (request.form.get("contenido") or "").strip()
    proposito = _desbloqueo(id)
    pol = autorizar(session["rol"], proposito, detalle=True) if proposito else None
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT doctor_id, enfermera_id, diagnostico FROM expedientes WHERE id=%s", (id,))
        reg = cur.fetchone()
        if not reg or not _es_responsable(reg) or not pol or not pol["puede_anotar"]:
            return render_template("404.html"), 404
        if not nota:
            return redirect(url_for("ver_detalle", id=id))

        try:
            viejo = cipher_suite.decrypt(reg["diagnostico"].encode()).decode()
        except Exception:
            return "No se pudo descifrar el expediente", 500
        autor = session["nombre_completo"]
        nuevo = f"{viejo}\n\n[Actualización {datetime.now():%d/%m/%Y %H:%M} - {autor}]:\n{nota}"
        cur.execute("UPDATE expedientes SET diagnostico=%s, ultima_actualizacion=NOW(), actualizado_por=%s WHERE id=%s",
                    (cipher_suite.encrypt(nuevo.encode()).decode(), autor, id))
        conn.commit()
        log.info("AUDIT actualizar_expediente usuario=%s expediente=%s", session["user_id"], id)
    finally:
        cur.close(); conn.close()
    return redirect(url_for("ver_detalle", id=id))


@app.route("/admin/auditoria/expedientes")
@roles_required(ROL_ADMIN)
def auditoria_expedientes():
    """Propósito "auditoria": el admin ve metadatos del sistema, NUNCA datos personales ni clinicos."""
    pol = autorizar(session["rol"], "auditoria")
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT id, token_paciente, doctor_id, enfermera_id, fecha_registro, "
                "ultima_actualizacion, actualizado_por FROM expedientes ORDER BY id")
    filas = cur.fetchall()
    cur.close(); conn.close()
    log.info("AUDIT politica_permitir usuario=%s rol=%s proposito=auditoria registros=%s",
             session["user_id"], session["rol"], len(filas))
    return jsonify({"proposito": "auditoria", "pii_incluida": bool(pol["campos"]), "expedientes": [
        {"id": f["id"], "token": f["token_paciente"][:8] + "…", "doctor_id": f["doctor_id"],
         "enfermera_id": f["enfermera_id"], "registrado": str(f["fecha_registro"]),
         "ultima_actualizacion": str(f["ultima_actualizacion"])} for f in filas]})



# ------------------------------------------------- Modulo B: ciclo de vida (SOLO admin, con 2FA)
def _admin_2fa(codigo):
    """Reautenticacion TOTP del admin para acciones irreversibles. Devuelve (ok, respuesta_error)."""
    clave = ("otp", session["user_id"])
    if _bloqueado(clave):
        return False, (jsonify({"error": "Demasiados intentos. Espera 5 minutos."}), 429)
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    try:
        cur.execute("SELECT otp_secret FROM empleados WHERE id=%s", (session["user_id"],))
        emp = cur.fetchone()
    finally:
        cur.close(); conn.close()
    if not emp or not _totp_valido(f"u{session['user_id']}", emp["otp_secret"], codigo):
        _fallo(clave)
        return False, (jsonify({"error": "Código 2FA incorrecto"}), 403)
    _limpiar(clave)
    return True, None


@app.route("/admin/ciclo-vida")
@roles_required(ROL_ADMIN)
def ciclo_vida_panel():
    return render_template("admin_ciclo.html")


@app.route("/admin/ciclo-vida/estado")
@roles_required(ROL_ADMIN)
def ciclo_vida_estado():
    return jsonify(ciclo_vida.listar_estado())


@app.route("/admin/exportacion/generar", methods=["POST"])
@roles_required(ROL_ADMIN)
def exportacion_generar():
    if not autorizar(session["rol"], "exportacion_desidentificada"):
        return jsonify({"error": "Propósito no autorizado"}), 403
    d = request.get_json(silent=True) or {}
    try:
        k, l = int(d.get("k", 3)), int(d.get("l", 2))
    except (TypeError, ValueError):
        return jsonify({"error": "k y l deben ser enteros"}), 400
    if not (2 <= k <= 20 and 1 <= l <= 7 and l <= k):
        return jsonify({"error": "Parámetros fuera de rango (2<=k<=20, 1<=l<=min(k,7))"}), 400
    try:
        return jsonify({"status": "success", "exportacion": ciclo_vida.generar_exportacion(k, l, session["user_id"])})
    except ValueError as e:
        return jsonify({"error": str(e)}), 422


@app.route("/admin/exportacion/<int:id>/descargar")
@roles_required(ROL_ADMIN)
def exportacion_descargar(id):
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT archivo FROM exportaciones WHERE id=%s AND expira_en > NOW()", (id,))
    fila = cur.fetchone()
    cur.close(); conn.close()
    if not fila:
        return render_template("404.html"), 404
    log.info("AUDIT descarga_exportacion admin=%s exportacion=%s", session["user_id"], id)
    return send_from_directory(os.path.abspath(ciclo_vida.export_dir()), os.path.basename(fila["archivo"]),
                               as_attachment=True)


@app.route("/admin/arco/supresion", methods=["POST"])
@roles_required(ROL_ADMIN)
def arco_supresion():
    """Cancelacion/Supresion (ARCO): borrado seguro NIST 800-88 + certificado. Irreversible."""
    if not autorizar(session["rol"], "supresion_arco"):
        return jsonify({"error": "Propósito no autorizado"}), 403
    d = request.get_json(silent=True) or {}
    folio = str(d.get("folio_arco", "")).strip()[:60]
    motivo = str(d.get("motivo", "")).strip()[:200]
    if not (str(d.get("expediente_id", "")).isdigit() and folio and motivo and d.get("confirmacion") == "SUPRIMIR"):
        return jsonify({"error": "Faltan datos: expediente, folio ARCO, motivo y la palabra SUPRIMIR"}), 400
    ok, err = _admin_2fa(d.get("codigo"))
    if not ok:
        return err
    res = ciclo_vida.supresion_arco(int(d["expediente_id"]), folio, motivo, session["user_id"])
    if not res:
        return jsonify({"error": "Expediente inexistente"}), 404
    return jsonify({"status": "success", "resultado": res})


@app.route("/admin/ttl/ejecutar", methods=["POST"])
@roles_required(ROL_ADMIN)
def ttl_ejecutar():
    d = request.get_json(silent=True) or {}
    simular = bool(d.get("simular", True))
    if not simular:
        ok, err = _admin_2fa(d.get("codigo"))
        if not ok:
            return err
    return jsonify({"status": "success", "resultado": ciclo_vida.ejecutar_ttl(
        operador=session["user_id"], simular=simular)})


@app.route("/admin/certificados/<cid>.<ext>")
@roles_required(ROL_ADMIN)
def certificado_descargar(cid, ext):
    if ext not in ("json", "pdf"):
        return render_template("404.html"), 404
    conn = get_db()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT archivo_json, archivo_pdf FROM certificados_sanitizacion WHERE id=%s", (cid,))
    fila = cur.fetchone()
    cur.close(); conn.close()
    if not fila:
        return render_template("404.html"), 404
    nombre = fila["archivo_json" if ext == "json" else "archivo_pdf"]
    return send_from_directory(os.path.abspath(sanitizacion.cert_dir()), os.path.basename(nombre),
                               as_attachment=True)


@app.errorhandler(404)
def pagina_no_encontrada(e):
    return render_template("404.html"), 404


if __name__ == "__main__":
    if os.environ.get("SANDBOX", "0") == "1":                  # Modulo C: confinamiento del proceso
        import sandbox
        sandbox.aplicar(escritura=[ciclo_vida.export_dir(), sanitizacion.cert_dir()])
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"),
            debug=os.environ.get("FLASK_DEBUG", "0") == "1")   # debug apagado por defecto
