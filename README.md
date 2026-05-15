# Email Automation — TAME Formación

Aplicación Flask para automatizar el envío de emails con scheduler integrado.

## Instalación

```bash
pip install -r requirements.txt --break-system-packages
```

## Arrancar

```bash
python app.py
```

Accede en: http://localhost:5000

## Configuración SMTP (Gmail)

1. Activa la verificación en dos pasos en tu cuenta Google
2. Genera una **App Password**: Google Account → Seguridad → Contraseñas de aplicaciones
3. En la app: host = `smtp.gmail.com`, puerto = `587`, TLS activado

## Funcionalidades

- **Login / Registro** por usuario
- **Configuración SMTP** con botón de test
- **Destinatarios** en base de datos (activar/desactivar por usuario)
- **Campañas** con asunto, cuerpo y intervalo de envío en horas
- **Scheduler** integrado (APScheduler) — comprueba cada minuto si hay que enviar
- **Envío inmediato** con botón "Enviar ahora"
- **Registro de envíos** con estado OK/Error
