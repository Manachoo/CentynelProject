"""FastAPI application — entry point for the ia-forense platform API."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.migrations.run import run_migrations
from api.routers import configs, scans, webhooks

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup: run DB migrations. Shutdown: clean up."""
    logger.info("Running database migrations...")
    run_migrations()
    yield


app = FastAPI(
    title="IA Forense API",
    description="AI-powered code security auditing platform. Submit repos, get structured reports.",
    version="0.1.0",
    lifespan=lifespan,
    redirect_slashes=False,
)

# CORS — allow frontend (Next.js on Vercel) + local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",       # local Next.js dev
        "https://*.vercel.app",        # Vercel preview deploys
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(scans.router, prefix="/api/v1")
app.include_router(configs.router, prefix="/api/v1")
app.include_router(webhooks.router, prefix="/api/v1")


@app.get("/api/v1/health")
async def health():
    return {"status": "ok", "version": "0.1.0"}
