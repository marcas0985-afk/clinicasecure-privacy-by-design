"""
Motor de politicas ABAC (control de acceso basado en atributos).

Decide QUE campos de un expediente puede ver alguien segun:
  - su rol,
  - el PROPOSITO que declara al pedir el acceso,
y minimiza: filtra columnas (cualitativa) y generaliza valores (cuantitativa).
Todo lo que no este explicitamente permitido, se niega.
"""
ROL_ADMIN = "Admin de Sistemas"
ROLES_MEDICOS = ("Medico Especialista", "Medico General")
ROLES_CLINICOS = ROLES_MEDICOS + ("Enfermería",)

RESTRINGIDO = "[restringido]"
RESTRINGIDO_DIAG = "[restringido por política de propósito]"

# propósito -> política
POLITICAS = {
    "atencion_medica": {
        "roles": ROLES_MEDICOS,
        "campos": {"nombre", "nss", "edad", "tipo_sangre", "diagnostico"},
        "nss": "completo", "edad": "exacta",
        "detalle": True, "puede_anotar": True,
    },
    "cuidados_enfermeria": {
        "roles": ("Enfermería",),
        "campos": {"nombre", "nss", "edad", "tipo_sangre", "diagnostico"},
        "nss": "enmascarado", "edad": "rango",          # generalizacion por rangos
        "detalle": True, "puede_anotar": True,
    },
    "listado": {                                         # uso interno del dashboard
        "roles": ROLES_CLINICOS,
        "campos": {"nombre", "nss"},
        "nss": "enmascarado", "edad": "rango",
        "detalle": False, "puede_anotar": False,
    },
    "auditoria": {                                       # el admin ve metadatos, nunca PII
        "roles": (ROL_ADMIN,),
        "campos": set(),
        "nss": "enmascarado", "edad": "rango",
        "detalle": False, "puede_anotar": False,
    },
    "exportacion_desidentificada": {                     # Modulo B: solo salida agregada, sin PII
        "roles": (ROL_ADMIN,),
        "campos": set(),
        "nss": "enmascarado", "edad": "rango",
        "detalle": False, "puede_anotar": False,
    },
    "supresion_arco": {                                  # Modulo B: derecho de cancelacion/supresion
        "roles": (ROL_ADMIN,),
        "campos": set(),
        "nss": "enmascarado", "edad": "rango",
        "detalle": False, "puede_anotar": False,
    },
    # "investigacion", "marketing", etc. NO existen aqui: se niegan siempre.
    # El analisis estadistico se hace con la exportacion desidentificada (Modulo B).
}


def autorizar(rol, proposito, detalle=False):
    """Devuelve la politica si (rol, proposito) esta permitido; si no, None."""
    pol = POLITICAS.get(proposito)
    if not pol or rol not in pol["roles"]:
        return None
    if detalle and not pol["detalle"]:
        return None
    return pol


def enmascarar_nss(nss):
    return "*" * 7 + nss[-4:] if nss else RESTRINGIDO


def rango_edad(edad):
    try:
        e = int(edad)
    except (TypeError, ValueError):
        return RESTRINGIDO
    base = (e // 10) * 10
    return f"{base}-{base + 9}"


def proyectar(pol, fila, identidad, diag=None):
    """Aplica la politica: devuelve SOLO lo permitido, lo demas queda restringido."""
    c = pol["campos"]
    out = {
        # metadatos no personales: siempre visibles para quien llega hasta aqui
        "id": fila["id"],
        "doctor_id": fila["doctor_id"], "nombre_doctor": fila["nombre_doctor"],
        "enfermera_id": fila["enfermera_id"], "nombre_enfermera": fila["nombre_enfermera"],
        "fecha_registro": fila.get("fecha_registro"),
        "ultima_actualizacion": fila.get("ultima_actualizacion"),
        "actualizado_por": fila.get("actualizado_por"),
    }
    if "nombre" in c:
        out["nombre_paciente"] = identidad["nombre"] if identidad else "[identidad no disponible]"
    else:
        out["nombre_paciente"] = RESTRINGIDO

    if "nss" in c and identidad:
        nss = identidad["nss"]
        out["nss"] = nss if pol["nss"] == "completo" else enmascarar_nss(nss)
        out["nss_mask"] = enmascarar_nss(nss)
    else:
        out["nss"] = out["nss_mask"] = RESTRINGIDO

    out["edad"] = (fila["edad"] if pol["edad"] == "exacta" else rango_edad(fila["edad"])) if "edad" in c else RESTRINGIDO
    out["tipo_sangre"] = fila["tipo_sangre"] if "tipo_sangre" in c else RESTRINGIDO
    out["diagnostico"] = diag if ("diagnostico" in c and diag is not None) else RESTRINGIDO_DIAG
    return out
