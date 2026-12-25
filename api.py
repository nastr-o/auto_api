"""Entrypoint for running the Unified Reddit API server."""
import uvicorn

from app.config import load_settings
from app.main import app


def main() -> None:
    settings = load_settings()
    uvicorn.run(app, host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
