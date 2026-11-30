"""
Sanitizacion en ingesta: ofusca identificadores sensibles ANTES de persistir cualquier evento.
Cada patron reemplaza el dato por una etiqueta [TIPO]; el original nunca se guarda.
"""
import re

# CURP: 4 letras + fecha AAMMDD + sexo + entidad(2) + 3 consonantes + homoclave + digito
_CURP = re.compile(r"\b[A-Z]{4}\d{6}[HM][A-Z]{2}[B-DF-HJ-NP-TV-Z]{3}[A-Z0-9]\d\b", re.I)
# secuencias de 13 a 19 digitos con espacios o guiones (se valida con Luhn)
_TARJETA = re.compile(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])")
_NSS = re.compile(r"(?<![\w-])\d{11}(?![\w-])")
# clave=valor, clave="valor" o "clave": "valor" para claves sensibles
_SECRETO = re.compile(
    r"""(?ix)
    (?P<clave>"?\b(?:password|passwd|pwd|pass|contrase[ñn]a|secret|secreto|token|api[_-]?key|otp|codigo[_-]?2fa|authorization|cookie|fernet[_-]?key|pepper)\b"?)
    (?P<sep>\s*[:=]\s*)
    (?P<valor>"[^"]*"|'[^']*'|[^\s,;\]}]+)
    """)
_TOKEN_PACIENTE = re.compile(r"(?<![0-9a-fA-F])[0-9a-f]{32}(?![0-9a-fA-F])")
_JWT = re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")


def _luhn(digitos):
    suma, alterna = 0, False
    for d in reversed(digitos):
        n = int(d)
        if alterna:
            n *= 2
            if n > 9:
                n -= 9
        suma += n
        alterna = not alterna
    return suma % 10 == 0


def _sub_tarjeta(m):
    solo = re.sub(r"[ -]", "", m.group(0))
    return "[TARJETA]" if 13 <= len(solo) <= 19 and _luhn(solo) else m.group(0)


def _sub_secreto(m):
    valor = m.group("valor")
    comilla = valor[0] if valor[0] in "\"'" else ""
    return f"{m.group('clave')}{m.group('sep')}{comilla}[REDACTADO]{comilla}"


# el orden importa: primero secretos y JWT (pueden contener digitos), luego identificadores
_PASOS = [
    ("secreto", _SECRETO, _sub_secreto),
    ("jwt", _JWT, "[JWT]"),
    ("curp", _CURP, "[CURP]"),
    ("tarjeta", _TARJETA, _sub_tarjeta),
    ("nss", _NSS, "[NSS]"),
    ("token", _TOKEN_PACIENTE, "[TOKEN]"),
    ("email", _EMAIL, "[EMAIL]"),
]


def sanitizar(texto, cuentas=None):
    """Devuelve el texto ofuscado. `cuentas` (dict) acumula cuantas sustituciones hizo cada patron."""
    if not texto:
        return texto
    for nombre, patron, repl in _PASOS:
        texto, n = patron.subn(repl, texto)
        if n and cuentas is not None:
            cuentas[nombre] = cuentas.get(nombre, 0) + n
    return texto
