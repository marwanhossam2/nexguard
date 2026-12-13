from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.audit.middleware import AuditMiddleware
from app.core.config import settings
from app.core.rate_limit import RateLimitMiddleware
from app.api.v1.api import api_router

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="NexGuard Cyber Security Suite - Backend API",
    openapi_url="/api/v1/openapi.json",
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Added before AuditMiddleware so audit records also capture 429 responses.
app.add_middleware(RateLimitMiddleware)
app.add_middleware(AuditMiddleware)

# Include API router
app.include_router(api_router, prefix="/api/v1")


# Health check endpoint
@app.get("/health")
def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": settings.APP_NAME, "version": settings.APP_VERSION}


# Root endpoint
@app.get("/")
def root():
    """Root endpoint."""
    return {
        "message": "Welcome to NexGuard Cyber Security Suite API",
        "version": settings.APP_VERSION,
        "docs": "/api/v1/docs",
    }