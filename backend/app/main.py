from app.api import (
    auth_router,
    users_router,
    aws_router,
    audit_router,
    remediation_router,
    dashboard_router,
)
from app.services.scheduler_service import start_scheduler, stop_scheduler
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.database.base import Base
from app.database.database import engine

# Import models so SQLAlchemy knows about them
from app.models import User, AuditLog, ScanSnapshot

# Create all database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.app_name,
    description="AI-powered cloud security misconfiguration detection and remediation platform.",
    version=settings.app_version,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
def startup_event():
    start_scheduler()


@app.on_event("shutdown")
def shutdown_event():
    stop_scheduler()


app.include_router(auth_router)
app.include_router(users_router)
app.include_router(aws_router)
app.include_router(audit_router)
app.include_router(remediation_router)
app.include_router(dashboard_router)


@app.get("/")
def root():
    return {
        "message": f"Welcome to {settings.app_name}",
        "version": settings.app_version,
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "application": settings.app_name,
    }