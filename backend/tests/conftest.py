import os
import sys
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database import Base, get_db
import app.models  # noqa: F401 - register all models on Base.metadata
from app.models.users import AppUser, Role
from app.auth.security import hash_password

TEST_DB_URL = "sqlite:///./test_ad_toolkit.db"


@pytest.fixture()
def db_session():
    """Fresh, isolated SQLite DB per test (file removed before/after)."""
    if os.path.exists("./test_ad_toolkit.db"):
        os.remove("./test_ad_toolkit.db")
    engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()
        if os.path.exists("./test_ad_toolkit.db"):
            os.remove("./test_ad_toolkit.db")


@pytest.fixture()
def seeded_app_users(db_session):
    """Creates one AppUser per role, returns {role_name: (username, password)}."""
    creds = {
        "ADMIN": ("admin", "TestAdmin123!"),
        "SECURITY_ANALYST": ("analyst", "TestAnalyst123!"),
        "VIEWER": ("viewer", "TestViewer123!"),
    }
    for role_name, (username, password) in creds.items():
        db_session.add(AppUser(username=username, hashed_password=hash_password(password),
                                role=Role(role_name)))
    db_session.commit()
    return creds


@pytest.fixture()
def client(db_session, seeded_app_users):
    """FastAPI TestClient wired to the isolated test DB via dependency override."""
    from fastapi.testclient import TestClient
    from app.main import app

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def login(client, username, password):
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture()
def analyst_headers(client, seeded_app_users):
    username, password = seeded_app_users["SECURITY_ANALYST"]
    token = login(client, username, password)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def viewer_headers(client, seeded_app_users):
    username, password = seeded_app_users["VIEWER"]
    token = login(client, username, password)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def admin_headers(client, seeded_app_users):
    username, password = seeded_app_users["ADMIN"]
    token = login(client, username, password)
    return {"Authorization": f"Bearer {token}"}
