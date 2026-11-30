# ClinicaSecure: plataforma Privacy-by-Design con Zero Trust y auditoría SIEM

Proyecto Integrador Final, Opción 1 (ICSA 252, Privacidad y Seguridad de los Datos Personales, BUAP).
Autor: Mario Baruch Castillo Hernández. Docente: Daniel Marcelo González Arriaga.

ClinicaSecure es una aplicación de gestión hospitalaria en Flask y MariaDB. La versión original (v0) tenía nueve fallas de seguridad y privacidad; esta versión las corrige en tres módulos y sustenta cada corrección con pruebas (antes y después) en el informe técnico.

## Qué incluye

### Módulo A: gobernanza, identidad y control de acceso
- Contraseñas con **Argon2id**, salt único por usuario y **pepper** en el entorno (migración perezosa desde bcrypt al iniciar sesión).
- Segundo factor **TOTP**, con límite de intentos y código de un solo uso.
- **Bóveda de identidad** (`boveda.py`, base `clinica_bobeda`): nombre y NSS viven aparte; la base clínica solo guarda tokens opacos.
- **ABAC por propósito** (`politicas.py`): filtra columnas y generaliza valores según rol y propósito declarado.
- Protección CSRF y llaves fuera del código (variables de entorno, ver `.env.example`).

### Módulo B: ciclo de vida, desidentificación y borrado certificado
- **TTL** (`ttl_job.py`, `ciclo_vida.py`): elimina expedientes vencidos, identidades huérfanas y exportaciones caducadas.
- **Exportación desidentificada** (`desidentificacion.py`): Safe Harbor más k-anonimato y l-diversidad, con verificación independiente de k y l.
- **Supresión ARCO** y sanitización **NIST SP 800-88** (`sanitizacion.py`): sobrescritura en 3 pasadas, verificación, limpieza de buffers y **certificado JSON y PDF** con SHA-256 y firma HMAC. Se verifica con `verificar_certificado.py`.

### Módulo C: confinamiento, Syslog RFC 5424 y SIEM
- `syslog_rfc5424.py`: envío de eventos de auditoría por UDP/TCP (RFC 5424, octet-counting RFC 6587).
- `siem/`: colector con **sanitización por regex** (tarjetas con Luhn, CURP, NSS, contraseñas, tokens, JWT, correo) antes de guardar, SQLite, panel web en `http://127.0.0.1:5601` y **tres reglas de correlación** (`siem/reglas.json`):
  - R1 fuerza bruta: 5 o más fallos de una IP en 60 s.
  - R2 consulta masiva: 8 o más expedientes distintos de un usuario en 30 s.
  - R3 posible compromiso: inicio de sesión exitoso tras 3 o más fallos en 120 s.
- `sandbox.py`: **Landlock + Seccomp-BPF** dentro del proceso (`SANDBOX=1`); `demo_sandbox.py` lo demuestra.
- `Dockerfile`, `docker-compose.yml`, `sandbox/seccomp-clinicasecure.json` y `sandbox/apparmor-clinicasecure-app`: contenedores endurecidos (usuario sin root, solo lectura, sin capacidades, seccomp y AppArmor).
- `simular_ataques.py`: fuerza bruta, consulta masiva e inyección de eventos sintéticos.

## Puesta en marcha

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # completar las llaves con los comandos del encabezado del archivo
python migrar_paso2.py          # bóveda de identidad
python migrar_paso3.py          # ciclo de vida del dato
python crear_admin.py           # primer administrador
python generar_datos_sinteticos.py --n 200
python app.py                   # aplicación en http://127.0.0.1:5000
python -m siem.colector         # SIEM (otra terminal)
python ttl_job.py --simular     # retención sin borrar nada
python simular_ataques.py inyectar
```

Despliegue en contenedores:

```bash
chmod -R a+rwX siem/datos
sudo ./sandbox/cargar_perfiles.sh
sudo docker compose up --build
```

Todos los datos de prueba son sintéticos. Nunca se sube `.env`, `venv/`, `certificados/`, `exportaciones/` ni `siem/datos/`.

## Revisión de la base de datos

El esquema final de las dos bases (`sistema_clinico` y `clinica_bobeda`) está en `esquema_clinicasecure_v2.sql`, sin datos.

### Con phpMyAdmin (XAMPP)
1. Abrir phpMyAdmin y entrar a la pestaña **Importar**.
2. Elegir `esquema_clinicasecure_v2.sql` y pulsar **Continuar**. Se crean las dos bases con sus tablas y columnas.
3. Para los usuarios con permisos mínimos, abrir la pestaña **SQL** y ejecutar el contenido de `crear_usuario_bd.sql`.
4. Revisar: en `sistema_clinico` las tablas clínicas guardan solo tokens; en `clinica_bobeda` está la identidad real.

### Con terminal
```bash
mysql -u root -p < esquema_clinicasecure_v2.sql
mysql -u root -p -e "SHOW TABLES FROM clinica_bobeda; SHOW TABLES FROM sistema_clinico;"
```

### Con la aplicación funcionando
El esquema solo da la estructura. Para datos y la app completa se usan las migraciones y el generador: `python migrar_paso2.py`, `python migrar_paso3.py`, `python generar_datos_sinteticos.py --n 200`.

## Limitaciones conocidas
Sin TLS en el entorno de desarrollo; el secreto TOTP del personal se guarda sin cifrar; el borrado es lógico (Clear de NIST SP 800-88); la bóveda es una base lógica en el mismo servidor MariaDB. Detalle y mejoras propuestas en la sección 10 del informe técnico.
