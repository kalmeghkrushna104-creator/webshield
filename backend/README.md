# WebShield Django REST Backend

This directory contains the complete Python + Django + Django REST Framework + SQLite + ReportLab backend for **WebShield – Web Application Security Risk Assessment System**.

## Local Setup Instructions

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt

python manage.py makemigrations api
python manage.py migrate
python manage.py runserver 8000
```

## Connecting the React Frontend to Django

By default, the React frontend calls `/api/*`, which works seamlessly in the AI Studio preview environment via `server.ts`. To point the React frontend directly to the Django backend running on port `8000`, set:

```bash
VITE_API_BASE_URL=http://127.0.0.1:8000/api
```

Note that DRF `TokenAuthentication` uses `Authorization: Token <key>` by default, whereas `server.ts` uses `Authorization: Bearer <key>`. If connecting directly to Django, either configure `VITE_AUTH_SCHEME=Token` in `.env` (already supported in `src/lib/api.ts`) or add a custom `BearerTokenAuthentication` subclass in DRF.
