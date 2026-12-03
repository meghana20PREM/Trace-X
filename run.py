"""Run TRACE-X web application."""
from __future__ import annotations

import os
import uvicorn


if __name__ == "__main__":
    host = os.environ.get("TRACEX_HOST", "127.0.0.1")
    port = int(os.environ.get("TRACEX_PORT", "8080"))
    uvicorn.run("backend.app:app", host=host, port=port, reload=False)
