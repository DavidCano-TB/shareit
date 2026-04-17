# DVDcoin Bank — Integración completa v4.0 + Social

## ¿Qué incluye este paquete?

Este es el proyecto completo integrado con:
- ✅ `main.py` original (v4.0 con todos los módulos existentes)
- ✅ Bases de datos reales (`data/*.db`) — usuarios, derechos, transacciones, stats, opo, mensajes
- ✅ `conf/jwt_secret.txt` y `conf/master.txt` — credenciales reales
- ✅ `conf/.ngrok_token` — token ngrok existente
- ✅ Todos los juegos: pasapalabra, millonario, quién soy, cifras y letras, cuentos, OPO
- ✅ Chat de mensajes (`static/messages/`)
- ✅ Galería de billetes (`static/gallery/`)
- ✅ Traducciones i18n (es/en/fr/de/it/eu/ca)
- ✅ Red social nueva (`social.html`, `social_router.py`, `social_db.py`, `webrtc_signaling.py`)
- ✅ Setup Wizard para primera configuración
- ✅ Scripts de despliegue DigitalOcean
- ✅ Configuración VS Code completa

## Arrancar en 3 pasos

```bash
# 1. Entorno virtual
python -m venv venv
# Windows:
venv\Scripts\activate
# Mac/Linux:
source venv/bin/activate

# 2. Instalar dependencias
pip install -r requirements.txt

# 3. Arrancar (usa los conf/ y data/ reales directamente)
python main.py
```

Abre: **http://localhost:8000**

## Rutas disponibles

| URL | Descripción |
|-----|-------------|
| `/` | DVDcoin Bank (login, transferencias, saldo) |
| `/social` | Red social (feed, vídeo/audio en directo) |
| `/messages` | Chat de mensajes |
| `/pasapalabra` | Juego Pasapalabra |
| `/millonario` | ¿Quién quiere ser millonario? |
| `/quiensoy` | ¿Quién soy? |
| `/cifrasletras` | Cifras y letras |
| `/cuentos` | Biblioteca de cuentos |
| `/opo` | OPO game |
| `/stats` | Estadísticas |

## Credenciales (desde tus archivos)
- **Contraseña maestra**: ver `conf/master.txt`
- **JWT secret**: ver `conf/jwt_secret.txt`
- **Ngrok token**: ver `conf/.ngrok_token`

## Primera vez en un servidor nuevo

```bash
python setup_wizard.py
```
Te pedirá: IP del Droplet, dominio, CORS, etc. y guarda en `conf/deploy.env`.

## Desplegar en DigitalOcean

```bash
bash scripts/deploy_digitalocean.sh
```
