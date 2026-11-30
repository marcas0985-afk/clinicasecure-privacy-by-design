#!/usr/bin/env bash
# Carga el perfil AppArmor. Ejecutar con sudo. Requiere: apparmor-utils.
set -euo pipefail
cd "$(dirname "$0")"
apparmor_parser -r -W apparmor-clinicasecure-app
aa-status | grep -E "clinicasecure-app" || { echo "perfil NO cargado"; exit 1; }
echo "Perfil clinicasecure-app cargado."
echo "Si el contenedor no arranca por el perfil: sudo aa-complain clinicasecure-app (modo aprendizaje) y revisa 'dmesg | grep apparmor'."
