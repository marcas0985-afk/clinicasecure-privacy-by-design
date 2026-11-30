"""
Confinamiento del proceso (Modulo C, requisito 1) sin dependencias externas.

Se aplica al arrancar la app (SANDBOX=1) y es irreversible durante la vida del proceso:
  1) no_new_privs: el proceso no puede ganar privilegios (setuid, etc.).
  2) Landlock (kernel >= 5.13): el proceso solo LEE su espacio de trabajo, el interprete y las
     bibliotecas del sistema; solo ESCRIBE en sus carpetas de salida y /tmp; y NO puede EJECUTAR
     ningun programa (bloquea execve de /bin/sh, curl, etc.). Todo lo demas -> EACCES.
  3) Seccomp-BPF (filtro propio, escrito a mano): bloquea con EPERM las llamadas al sistema que
     una app web no necesita: execve/execveat, ptrace, mount, unshare, setns, bpf, kexec, modulos
     del kernel, keyctl, perf_event_open, userfaultfd, relojes, reboot y sockets AF_PACKET.
Si el kernel no soporta Landlock se informa y se continua con Seccomp (no se falla en silencio).
"""
import ctypes
import ctypes.util
import errno
import os
import platform
import struct
import sys

# ---------------------------------------------------------------- Seccomp-BPF
AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}

# nombre -> numero de syscall por arquitectura (verificado contra los headers del kernel)
SYSCALLS = {
    "x86_64": {
        "execve": 59, "execveat": 322, "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
        "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "unshare": 272, "setns": 308,
        "keyctl": 250, "add_key": 248, "request_key": 249, "bpf": 321, "perf_event_open": 298,
        "kexec_load": 246, "kexec_file_load": 320, "init_module": 175, "finit_module": 313,
        "delete_module": 176, "reboot": 169, "swapon": 167, "swapoff": 168, "userfaultfd": 323,
        "open_by_handle_at": 304, "name_to_handle_at": 303, "acct": 163, "settimeofday": 164,
        "clock_settime": 227, "iopl": 172, "ioperm": 173, "quotactl": 179, "open_tree": 428,
        "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
        "mount_setattr": 442, "socket": 41,
    },
    "aarch64": {
        "execve": 221, "execveat": 281, "ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271,
        "mount": 40, "umount2": 39, "pivot_root": 41, "chroot": 51, "unshare": 97, "setns": 268,
        "keyctl": 219, "add_key": 217, "request_key": 218, "bpf": 280, "perf_event_open": 241,
        "kexec_load": 104, "kexec_file_load": 294, "init_module": 105, "finit_module": 273,
        "delete_module": 106, "reboot": 142, "swapon": 224, "swapoff": 225, "userfaultfd": 282,
        "open_by_handle_at": 265, "name_to_handle_at": 264, "acct": 89, "settimeofday": 170,
        "clock_settime": 112, "quotactl": 60, "open_tree": 428, "move_mount": 429, "fsopen": 430,
        "fsconfig": 431, "fsmount": 432, "fspick": 433, "mount_setattr": 442, "socket": 198,
    },
}
BLOQUEADAS = [n for n in SYSCALLS["x86_64"] if n != "socket"]
AF_PACKET = 17

# instrucciones BPF clasicas
BPF_LD, BPF_JMP, BPF_RET = 0x00, 0x05, 0x06
BPF_W, BPF_ABS, BPF_JEQ, BPF_K = 0x00, 0x20, 0x10, 0x00
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000


def _ins(code, jt, jf, k):
    return struct.pack("HBBI", code, jt, jf, k)


def construir_filtro(arch=None):
    """Devuelve el programa BPF (bytes). Estructura:
       comprobar arquitectura -> cargar nr -> (nr in bloqueadas -> EPERM) -> socket(AF_PACKET) -> EPERM -> ALLOW."""
    arch = arch or platform.machine()
    if arch not in AUDIT_ARCH:
        raise OSError(f"Arquitectura no soportada para seccomp: {arch}")
    tabla = SYSCALLS[arch]
    bloq = [tabla[n] for n in BLOQUEADAS]
    n = len(bloq)
    # indices: 0 ld arch | 1 jeq arch | 2 kill | 3 ld nr | 4..4+n-1 jeq bloq | 4+n jeq socket
    #          5+n allow | 6+n ld arg0 | 7+n jeq AF_PACKET | 8+n allow | 9+n deny
    i_deny = 9 + n
    prog = [
        _ins(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
        _ins(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH[arch]),
        _ins(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        _ins(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
    ]
    for j, nr in enumerate(bloq):
        idx = 4 + j
        prog.append(_ins(BPF_JMP | BPF_JEQ | BPF_K, i_deny - idx - 1, 0, nr))
    idx = 4 + n
    prog.append(_ins(BPF_JMP | BPF_JEQ | BPF_K, (6 + n) - idx - 1, 0, tabla["socket"]))
    prog.append(_ins(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW))
    prog.append(_ins(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16))                         # arg0 (dominio)
    prog.append(_ins(BPF_JMP | BPF_JEQ | BPF_K, (i_deny) - (7 + n) - 1, 0, AF_PACKET))
    prog.append(_ins(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW))
    prog.append(_ins(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM))
    assert len(prog) == i_deny + 1 and all(len(p) == 8 for p in prog)
    return b"".join(prog)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _libc():
    return ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)


def _no_new_privs():
    if _libc().prctl(38, 1, 0, 0, 0) != 0:                      # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "no se pudo activar no_new_privs")


def aplicar_seccomp():
    prog = construir_filtro()
    buf = ctypes.create_string_buffer(prog, len(prog))
    fprog = _SockFprog(len(prog) // 8, ctypes.cast(buf, ctypes.c_void_p))
    if _libc().prctl(22, 2, ctypes.byref(fprog), 0, 0) != 0:    # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        raise OSError(ctypes.get_errno(), "no se pudo instalar el filtro seccomp")


# ---------------------------------------------------------------- Landlock
SYS_LANDLOCK_CREATE, SYS_LANDLOCK_ADD, SYS_LANDLOCK_RESTRICT = 444, 445, 446
FS = {"EXECUTE": 1 << 0, "WRITE_FILE": 1 << 1, "READ_FILE": 1 << 2, "READ_DIR": 1 << 3,
      "REMOVE_DIR": 1 << 4, "REMOVE_FILE": 1 << 5, "MAKE_CHAR": 1 << 6, "MAKE_DIR": 1 << 7,
      "MAKE_REG": 1 << 8, "MAKE_SOCK": 1 << 9, "MAKE_FIFO": 1 << 10, "MAKE_BLOCK": 1 << 11,
      "MAKE_SYM": 1 << 12, "REFER": 1 << 13, "TRUNCATE": 1 << 14, "IOCTL_DEV": 1 << 15}
LECTURA = FS["READ_FILE"] | FS["READ_DIR"]
ESCRITURA = (FS["WRITE_FILE"] | FS["REMOVE_DIR"] | FS["REMOVE_FILE"] | FS["MAKE_DIR"] | FS["MAKE_REG"] |
             FS["MAKE_SYM"] | FS["TRUNCATE"] | FS["REFER"])


def landlock_abi():
    r = _libc().syscall(SYS_LANDLOCK_CREATE, None, 0, 1)         # LANDLOCK_CREATE_RULESET_VERSION
    return r if r > 0 else 0


def _permitidos_por_abi(abi):
    ok = FS["EXECUTE"] | FS["WRITE_FILE"] | FS["READ_FILE"] | FS["READ_DIR"] | FS["REMOVE_DIR"] | FS["REMOVE_FILE"]
    ok |= FS["MAKE_CHAR"] | FS["MAKE_DIR"] | FS["MAKE_REG"] | FS["MAKE_SOCK"] | FS["MAKE_FIFO"]
    ok |= FS["MAKE_BLOCK"] | FS["MAKE_SYM"]
    if abi >= 2:
        ok |= FS["REFER"]
    if abi >= 3:
        ok |= FS["TRUNCATE"]
    if abi >= 5:
        ok |= FS["IOCTL_DEV"]
    return ok


def aplicar_landlock(lectura, escritura):
    abi = landlock_abi()
    if abi == 0:
        return None
    libc = _libc()
    soportado = _permitidos_por_abi(abi)
    manejados = soportado                                         # se manejan TODOS: lo no concedido se niega
    attr = struct.pack("Q", manejados)
    fd = libc.syscall(SYS_LANDLOCK_CREATE, attr, len(attr), 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset fallo")

    def regla(ruta, derechos):
        derechos &= soportado
        if not os.path.exists(ruta):
            return
        pfd = os.open(ruta, os.O_PATH | os.O_CLOEXEC)
        try:
            datos = struct.pack("Qi", derechos, pfd)             # landlock_path_beneath_attr (empaquetada)
            buf = ctypes.create_string_buffer(datos[:12], 12)
            if libc.syscall(SYS_LANDLOCK_ADD, fd, 1, buf, 0) != 0:
                raise OSError(ctypes.get_errno(), f"landlock_add_rule fallo para {ruta}")
        finally:
            os.close(pfd)

    for ruta in lectura:
        regla(ruta, LECTURA)
    for ruta in escritura:
        regla(ruta, LECTURA | ESCRITURA)
    regla("/dev", LECTURA | FS["WRITE_FILE"])                    # /dev/null, /dev/urandom
    if libc.syscall(SYS_LANDLOCK_RESTRICT, fd, 0) != 0:
        raise OSError(ctypes.get_errno(), "landlock_restrict_self fallo")
    os.close(fd)
    return abi


def rutas_de_lectura(base):
    rutas = {os.path.abspath(base), sys.prefix, sys.base_prefix, "/usr", "/lib", "/lib64", "/etc",
             "/proc", "/run", "/sys/devices/system/cpu", "/var/lib/ca-certificates"}
    return sorted(r for r in rutas if os.path.exists(r))


def aplicar(base=None, escritura=(), lectura_extra=()):
    """Aplica el confinamiento completo. `escritura` = carpetas donde la app puede escribir."""
    base = base or os.path.dirname(os.path.abspath(__file__))
    escritura = [os.path.abspath(e) for e in escritura] + ["/tmp"]
    for e in escritura:
        os.makedirs(e, exist_ok=True)
    _no_new_privs()
    abi = aplicar_landlock(rutas_de_lectura(base) + list(lectura_extra), escritura)
    aplicar_seccomp()
    estado = (f"Landlock ABI {abi}" if abi else "Landlock NO disponible en este kernel") + " + Seccomp-BPF"
    print(f"[sandbox] confinamiento activo: {estado}; escritura solo en {', '.join(escritura)}", file=sys.stderr)
    return {"landlock_abi": abi, "seccomp": True}
