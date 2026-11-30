"""
Demostracion del confinamiento (Modulo C, requisito 1). Aplica sandbox.py y luego intenta hacer
lo que un atacante que lograra ejecutar codigo en la app intentaria. Cada intento debe quedar BLOQUEADO.
Uso:  python demo_sandbox.py
"""
import ctypes
import os
import socket
import subprocess
import sys
import tempfile

import sandbox

BASE = os.path.dirname(os.path.abspath(__file__))
SALIDA = os.path.join(BASE, "exportaciones")
os.makedirs(SALIDA, exist_ok=True)
SECRETO = os.path.expanduser("~/.bashrc") if os.path.exists(os.path.expanduser("~/.bashrc")) else "/etc/shadow"

print("=== ANTES de aplicar el confinamiento ===")
antes = {}
try:
    antes["leer fuera del espacio de trabajo"] = bool(open(SECRETO).read(1) or True)
except OSError as e:
    antes["leer fuera del espacio de trabajo"] = f"error {e.errno}"
antes["ejecutar /bin/true"] = subprocess.run(["/bin/true"]).returncode == 0
for k, v in antes.items():
    print(f"  {k:40s} -> permitido ({v})")

print("\n=== Aplicando confinamiento (Landlock + Seccomp-BPF) ===")
sandbox.aplicar(BASE, escritura=[SALIDA])
libc = ctypes.CDLL(None, use_errno=True)
resultados = []


def prueba(nombre, debe_bloquearse, fn):
    try:
        fn()
        bloqueado, det = False, "permitido"
    except (OSError, PermissionError) as e:
        bloqueado, det = True, f"bloqueado (errno {e.errno}: {os.strerror(e.errno or 0)})"
    ok = (bloqueado == debe_bloquearse)
    resultados.append(ok)
    print(f"  [{'OK' if ok else 'FALLA'}] {nombre:46s} -> {det}")


def ejecutar():
    subprocess.run(["/bin/true"], check=True)


def seccomp_syscall(nombre, *args):
    def f():
        nr = sandbox.SYSCALLS[sandbox.platform.machine()][nombre]
        if libc.syscall(nr, *args) == -1:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
    return f


def escribir(ruta):
    def f():
        with open(ruta, "w") as fh:
            fh.write("x")
    return f


def leer(ruta):
    def f():
        open(ruta).read(1)
    return f


def sock_packet():
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW)


def sock_tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.close()


print("\n--- Landlock: rutas fuera del espacio de trabajo ---")
prueba("leer " + SECRETO, True, leer(SECRETO))
prueba("escribir en /etc", True, escribir("/etc/clinicasecure_prueba"))
prueba("escribir en el directorio del proyecto", True, escribir(os.path.join(BASE, "intruso.txt")))
prueba("escribir en la carpeta de salida (permitido)", False, escribir(os.path.join(SALIDA, ".prueba")))
prueba("leer un archivo del proyecto (permitido)", False, leer(os.path.join(BASE, "app.py")))
print("\n--- Landlock: ejecucion de programas (execve) ---")
prueba("ejecutar /bin/true", True, ejecutar)
prueba("os.execv('/bin/sh')", True, lambda: os.execv("/bin/sh", ["sh"]))
print("\n--- Seccomp-BPF: llamadas al sistema bloqueadas ---")
prueba("ptrace(PTRACE_TRACEME)", True, seccomp_syscall("ptrace", 0, 0, 0, 0))
prueba("mount(...)", True, seccomp_syscall("mount", 0, 0, 0, 0, 0))
prueba("unshare(CLONE_NEWNS)", True, seccomp_syscall("unshare", 0x00020000))
prueba("bpf(...)", True, seccomp_syscall("bpf", 0, 0, 0))
prueba("reboot(...)", True, seccomp_syscall("reboot", 0, 0, 0, 0))
prueba("socket(AF_PACKET)", True, sock_packet)
print("\n--- Lo que la app SI necesita sigue funcionando ---")
prueba("socket TCP/IP normal (permitido)", False, sock_tcp)
prueba("archivo temporal en /tmp (permitido)", False, lambda: tempfile.NamedTemporaryFile().close())
try:
    os.remove(os.path.join(SALIDA, ".prueba"))
except OSError:
    pass
print(f"\nRESULTADO: {sum(resultados)}/{len(resultados)} comprobaciones correctas")
sys.exit(0 if all(resultados) else 1)
