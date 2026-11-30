# Responsive Login & Registration Form
## [Watch it on youtube](https://youtu.be/dUkI8y_Mpv4)
### Responsive Login & Registration Form

- Responsive Login & Registration Form Using HTML CSS And JavaScript
- You can switch between signing in and creating an account.
- Contains floating and fixed labels when writing the entry.
- Contains an image cropped to a shape.
- Developed first with the Mobile First methodology, then for desktop.
- Compatible with all mobile devices and with a beautiful and pleasant user interface.

💙 Join the channel to see more videos like this. [Bedimcode](https://www.youtube.com/@Bedimcode)

![preview img](/preview.png)

## Modulo C - Syslog RFC 5424, SIEM propio y confinamiento

- `syslog_rfc5424.py`: handler que envia los eventos `AUDIT` por UDP/TCP (RFC 5424, octet-counting RFC 6587).
- `siem/`: colector con sanitizacion por regex (tarjetas con Luhn, CURP, NSS, contrasenas, tokens, JWT, correo), almacenamiento SQLite, reglas de correlacion (`siem/reglas.json`) y panel en http://127.0.0.1:5601.
- `sandbox.py`: Landlock + Seccomp-BPF dentro del proceso (`SANDBOX=1`). `demo_sandbox.py` lo demuestra.
- `Dockerfile`, `docker-compose.yml`, `sandbox/seccomp-clinicasecure.json`, `sandbox/apparmor-clinicasecure-app`.
- `simular_ataques.py`: fuerza bruta, consulta masiva e inyeccion de eventos sinteticos.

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
El esquema solo da la estructura. Para datos y la app completa se usan las migraciones y el generador:
`python migrar_paso2.py`, `python migrar_paso3.py`, `python generar_datos_sinteticos.py --n 200`.
