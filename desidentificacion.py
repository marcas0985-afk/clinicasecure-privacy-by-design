"""
Exportacion analitica desidentificada (Modulo B, requisito 2).

Combina dos metodos:
  1) Safe Harbor (HIPAA 164.514(b)(2)): el conjunto de salida NO incluye ninguno de los 18
     identificadores (nombre, NSS, token, fechas, personal tratante, folios...). La edad >= 90 se agrupa.
  2) k-anonimato con l-diversidad sobre los cuasi-identificadores (edad, grupo sanguineo):
     busqueda de generalizacion de dominio completo (menor perdida de informacion primero),
     con supresion limitada de registros atipicos.
"""
import csv
import itertools
from collections import defaultdict

# ---- jerarquias de generalizacion -------------------------------------------------
NIVELES_EDAD = 5      # 0 exacta, 1 rango de 5, 2 rango de 10, 3 rango de 20, 4 "*"
NIVELES_SANGRE = 3    # 0 exacta (O+), 1 grupo ABO (O), 2 "*"
TOPE_EDAD = 90        # Safe Harbor: 90 o mas se agrupa en "90+"

COLUMNAS_SALIDA = ["rango_edad", "grupo_sanguineo", "categoria_dx"]

# 18 identificadores de Safe Harbor y como se trata cada uno en este sistema
SAFE_HARBOR = [
    ("Nombres", "no se exporta (vive solo en la boveda)"),
    ("Subdivisiones geograficas menores a estado", "el sistema no las captura"),
    ("Fechas (salvo el anio) y edades >= 90", "no se exportan fechas; edad >= 90 se agrupa en '90+'"),
    ("Telefonos", "el sistema no los captura"),
    ("Numeros de fax", "el sistema no los captura"),
    ("Correos electronicos", "no se exportan (solo existen para el personal)"),
    ("Numeros de seguro social (NSS)", "no se exporta (boveda)"),
    ("Numeros de expediente medico", "no se exporta (se usa un conjunto sin id)"),
    ("Numeros de beneficiario de plan de salud", "el sistema no los captura"),
    ("Numeros de cuenta", "el sistema no los captura"),
    ("Numeros de certificado o licencia", "el sistema no los captura"),
    ("Identificadores de vehiculos", "el sistema no los captura"),
    ("Identificadores de dispositivos", "el sistema no los captura"),
    ("URLs", "el sistema no las captura"),
    ("Direcciones IP", "no se exportan"),
    ("Identificadores biometricos", "el sistema no los captura"),
    ("Fotografias", "el sistema no las captura"),
    ("Cualquier otro codigo identificador unico", "el token del paciente NO se exporta"),
]

# ---- categorizacion del diagnostico (atributo sensible) ----------------------------
_CATEGORIAS = [
    ("Cardiovascular", ("hipertens", "cardi", "infarto", "arritm", "angina")),
    ("Endocrino-metabolico", ("diabet", "tiroid", "obesid", "glucosa")),
    ("Respiratorio", ("asma", "neumon", "epoc", "bronq")),
    ("Digestivo", ("gastr", "colitis", "apendic", "hepat")),
    ("Musculoesqueletico", ("fractur", "artrit", "lumbalg", "osteo")),
    ("Infeccioso", ("infecci", "covid", "dengue", "influenza")),
    ("Neurologico", ("migra", "epilep", "cefalea")),
]


def categorizar_dx(texto):
    t = (texto or "").lower()
    for nombre, claves in _CATEGORIAS:
        if any(c in t for c in claves):
            return nombre
    return "Otro"


# ---- generalizacion -------------------------------------------------------------------
def gen_edad(edad, nivel):
    e = int(edad)
    if nivel >= 4:
        return "*"
    if e >= TOPE_EDAD:
        return f"{TOPE_EDAD}+"
    if nivel == 0:
        return str(e)
    ancho = {1: 5, 2: 10, 3: 20}[nivel]
    base = (e // ancho) * ancho
    return f"{base}-{base + ancho - 1}"


def gen_sangre(sangre, nivel):
    s = (sangre or "").strip().upper()
    if nivel >= 2 or not s:
        return "*"
    if nivel == 1:
        return s.rstrip("+-")
    return s


def _generalizar(registros, ne, ns):
    return [(gen_edad(r["edad"], ne), gen_sangre(r["tipo_sangre"], ns), r["categoria_dx"]) for r in registros]


def _evaluar(generalizados, k, l):
    """Agrupa por cuasi-identificadores y separa clases que cumplen k y l de las que se suprimen."""
    clases = defaultdict(list)
    for fila in generalizados:
        clases[(fila[0], fila[1])].append(fila)
    validas, suprimidas = [], 0
    for filas in clases.values():
        if len(filas) >= k and len({f[2] for f in filas}) >= l:
            validas.extend(filas)
        else:
            suprimidas += len(filas)
    return validas, suprimidas, len(clases)


def anonimizar(registros, k=3, l=2, max_supresion=0.15):
    """
    registros: lista de dicts con edad, tipo_sangre y categoria_dx.
    Devuelve (filas_salida, metadatos). Lanza ValueError si no se puede cumplir k/l.
    """
    n = len(registros)
    if n < k:
        raise ValueError(f"Conjunto insuficiente: {n} registros para k={k}")
    # Se evalua todo el reticulo y se elige el nodo de menor perdida de informacion:
    # generalizacion ponderada (la edad pesa mas: es la variable analitica principal) + fraccion suprimida.
    mejor = None
    for ne, ns in itertools.product(range(NIVELES_EDAD), range(NIVELES_SANGRE)):
        validas, suprimidas, _ = _evaluar(_generalizar(registros, ne, ns), k, l)
        if not validas or suprimidas / n > max_supresion:
            continue
        gen = 0.6 * ne / (NIVELES_EDAD - 1) + 0.4 * ns / (NIVELES_SANGRE - 1)
        perdida = gen + suprimidas / n
        if mejor is None or perdida < mejor[0]:
            mejor = (perdida, ne, ns, validas, suprimidas)
    if mejor:
        _, ne, ns, validas, suprimidas = mejor
        meta = {
            "metodo": "k-anonimato + l-diversidad (distinta) con generalizacion de dominio completo "
                      "y supresion limitada; Safe Harbor aplicado en la seleccion de columnas",
            "k": k, "l": l,
            "nivel_generalizacion": {"edad": ne, "grupo_sanguineo": ns},
            "registros_origen": n, "registros_exportados": len(validas),
            "registros_suprimidos": suprimidas,
            "clases_equivalencia": len({(f[0], f[1]) for f in validas}),
            "precision": round(1 - (0.6 * ne / (NIVELES_EDAD - 1) + 0.4 * ns / (NIVELES_SANGRE - 1)), 3),
            "columnas": COLUMNAS_SALIDA,
        }
        return sorted(validas), meta
    raise ValueError("No fue posible cumplir k y l dentro del limite de supresion; "
                     "se necesitan mas registros o un k menor.")


def verificar_k_l(filas):
    """Verificacion independiente del resultado: devuelve (k_real, l_real)."""
    clases = defaultdict(list)
    for f in filas:
        clases[(f[0], f[1])].append(f[2])
    if not clases:
        return 0, 0
    return min(len(v) for v in clases.values()), min(len(set(v)) for v in clases.values())


def escribir_csv(ruta, filas):
    with open(ruta, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(COLUMNAS_SALIDA)
        w.writerows(filas)
