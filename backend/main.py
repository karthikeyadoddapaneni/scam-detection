"""
CIPHER — FastAPI Backend Application Entry Point
Exposes detection routes (/api/detect/*), history routes (/api/history), health check (/api/health),
and static web hosting.
"""

import os
import sys

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Load environment variables from .env file (API keys, config)
from dotenv import load_dotenv
load_dotenv(os.path.join(PROJECT_ROOT, ".env"))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse

from backend.api.message_routes import router as message_router
from backend.api.email_routes import router as email_router
from backend.api.url_routes import router as url_router
from backend.api.phone_routes import router as phone_router
from backend.api.qr_routes import router as qr_router
from backend.api.history_routes import router as history_router
from backend.schemas.schemas import HealthResponse

# Instantiate FastAPI
app = FastAPI(
    title="CIPHER — Online Fraud & Digital Threat Detection API",
    description="Modular AI threat detection backend supporting Messages, Email, URLs, Phone Numbers, and QR Codes.",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS Configuration
allowed_origins_str = os.environ.get("ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:8000,http://127.0.0.1:8000,*")
allowed_origins = [o.strip() for o in allowed_origins_str.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API Routers
app.include_router(message_router)
app.include_router(email_router)
app.include_router(url_router)
app.include_router(phone_router)
app.include_router(qr_router)
app.include_router(history_router)


@app.get("/api/health", response_model=HealthResponse, tags=["Health Check"])
async def health_check():
    return {"status": "ok", "service": "CIPHER Backend"}


# Serve static web frontend if index.html exists
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.exists(os.path.join(ROOT_DIR, "index.html")):
    app.mount("/css", StaticFiles(directory=os.path.join(ROOT_DIR, "css")), name="css")
    app.mount("/js", StaticFiles(directory=os.path.join(ROOT_DIR, "js")), name="js")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        return FileResponse(os.path.join(ROOT_DIR, "index.html"))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
