"""
API Routes for Sentinel-Gate.
"""

from app.routes.admin import router as admin_router
from app.routes.execution import router as execution_router
from app.routes.health import router as health_router

__all__ = [
    "admin_router",
    "execution_router",
    "health_router",
]
