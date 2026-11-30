import os
import uvicorn

from core.config import settings


if __name__ == "__main__":
    port = int(os.environ.get("PORT", settings.API_PORT))
    uvicorn.run("main:app", host="0.0.0.0", port=port)
