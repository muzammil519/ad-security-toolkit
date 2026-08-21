from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import Base, engine
import app.models  # noqa: F401 - ensure all models are registered before create_all

from app.api import (
    auth_routes, assessment_routes, findings_routes, dashboard_routes,
    ad_object_routes, graph_routes, report_routes,
)

app = FastAPI(title=settings.APP_NAME)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)


app.include_router(auth_routes.router)
app.include_router(assessment_routes.router)
app.include_router(findings_routes.router)
app.include_router(dashboard_routes.router)
app.include_router(ad_object_routes.router)
app.include_router(graph_routes.router)
app.include_router(report_routes.router)


@app.get("/api/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME, "ad_source_mode": settings.AD_SOURCE_MODE}
