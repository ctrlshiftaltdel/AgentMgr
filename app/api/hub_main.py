"""ASGI entrypoint for the independent Hub service.

Run with: ``uvicorn app.api.hub_main:app --host 127.0.0.1 --port 8100``
"""

from __future__ import annotations

from app.api.hub_app import create_hub_app

app = create_hub_app()
