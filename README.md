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
