"""
Seed demo users for local development.

Realtime dashboard data comes from:
- manual AWS scans
- scheduled scans every 5 minutes
- live /dashboard/live polling in the UI

Usage (from backend folder):
    .\\venv\\Scripts\\Activate.ps1
    python seed_data.py
"""

from app.core.security import hash_password
from app.database.base import Base
from app.database.database import SessionLocal, engine
from app.models.user import User

DEMO_USERS = [
    {
        "full_name": "ACS Admin",
        "email": "admin@acs.local",
        "password": "Admin@123",
        "is_admin": True,
    },
    {
        "full_name": "Security Analyst",
        "email": "analyst@acs.local",
        "password": "Analyst@123",
        "is_admin": False,
    },
]


def seed_users(db):
    created = 0

    for user_data in DEMO_USERS:
        existing = (
            db.query(User)
            .filter(User.email == user_data["email"])
            .first()
        )

        if existing:
            print(f"User already exists: {user_data['email']}")
            continue

        db.add(
            User(
                full_name=user_data["full_name"],
                email=user_data["email"],
                hashed_password=hash_password(
                    user_data["password"]
                ),
                is_active=True,
                is_admin=user_data["is_admin"],
            )
        )
        created += 1
        print(f"Created user: {user_data['email']}")

    db.commit()
    return created


def main():
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()

    try:
        users_created = seed_users(db)

        print()
        print("Seed complete.")
        print(f"  Users created: {users_created}")
        print()
        print("Demo login accounts:")
        for user_data in DEMO_USERS:
            role = "admin" if user_data["is_admin"] else "user"
            print(
                f"  [{role}] {user_data['email']} / "
                f"{user_data['password']}"
            )
        print()
        print(
            "Realtime data: run an AWS scan from the dashboard "
            "or wait for the 5-minute scheduled scan."
        )
    finally:
        db.close()


if __name__ == "__main__":
    main()
