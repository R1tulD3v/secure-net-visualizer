Live link - https://secure-net-visualizer.onrender.com/
# SECURE.NET — Encryption & Network-Attack Visualizer

An interactive simulation of a secure channel: RSA handshake, AES-GCM-256 encrypted
messaging, and a network layer that can simulate **eavesdrop**, **MITM**, and **replay**
attacks — with active defense (tampered packets fail the integrity check and terminate
the session).

- **Backend** — Flask REST API (`backend/`) implementing the RSA/AES crypto and the
  network-attack simulator. Also serves the built frontend.
- **Frontend** — Vanilla JS + Vite (`frontend/`), uses `node-forge` (RSA-OAEP) and the
  browser WebCrypto API (AES-GCM). Canvas traffic animation + live packet sniffer.

## Local development

Run the two dev servers in separate terminals:

```bash
# Terminal 1 — backend (http://localhost:5000)
cd backend
python -m venv venv && venv\Scripts\activate    # Windows
pip install -r requirements.txt
python app.py
```

```bash
# Terminal 2 — frontend (http://localhost:5173, proxies /api to :5000)
cd frontend
npm install
npm run dev
```

Open http://localhost:5173.

## Production build (single service)

The frontend builds into `frontend/dist`, which Flask then serves alongside the API
from one origin (so the app uses relative `/api` URLs).

```bash
cd frontend && npm install && npm run build
cd ../backend && pip install -r requirements.txt
gunicorn app:app --bind 0.0.0.0:5000 --workers 1
```

> Runs with a **single** gunicorn worker on purpose — sessions and keys are held in
> memory and must not be split across processes.

## Deploy to Render

This repo ships a `Dockerfile` and `render.yaml`. On [Render](https://render.com):

1. **New → Web Service** and connect this GitHub repo (Render auto-detects `render.yaml`,
   or pick **Docker** as the runtime).
2. Free plan is fine. Deploy — the build runs the Vite build then starts gunicorn.
3. Your app is live at `https://<service-name>.onrender.com`.
