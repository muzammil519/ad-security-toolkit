"""
Creates the local DB schema and default application accounts for each role.

Usage:  python seed.py

CHANGE THESE PASSWORDS before using this anywhere but a local sandbox.
"""
from app.database import Base, engine, SessionLocal
import app.models  # noqa: F401
from app.models.users import AppUser, Role
from app.auth.security import hash_password

Base.metadata.create_all(bind=engine)
db = SessionLocal()

defaults = [
    ("admin", "ChangeMe-Admin123!", Role.ADMIN),
    ("analyst", "ChangeMe-Analyst123!", Role.SECURITY_ANALYST),
    ("viewer", "ChangeMe-Viewer123!", Role.VIEWER),
]

for username, password, role in defaults:
    if not db.query(AppUser).filter_by(username=username).first():
        db.add(AppUser(username=username, hashed_password=hash_password(password), role=role))
        print(f"Created {role.value} user: {username} / {password}")
    else:
        print(f"User already exists: {username}")

db.commit()
db.close()
print("\nSeed complete. Start the API with:  uvicorn app.main:app --reload")
