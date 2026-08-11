from app.api import auth_router, users_router, aws_router
from fastapi import FastAPI

from app.core.config import settings
from app.database.base import Base
from app.database.database import engine

# Import models so SQLAlchemy knows about them
from app.models import User

# Create all database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.app_name,
    description="AI-powered cloud security misconfiguration detection and remediation platform.",
    version=settings.app_version,
)
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(aws_router)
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