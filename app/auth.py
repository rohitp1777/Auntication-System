from fastapi import APIRouter, Depends, HTTPException, Response, Request
from sqlalchemy.orm import Session
from datetime import datetime, timedelta

from .database import SessionLocal
from .models import User, RefreshToken
from .schemas import UserCreate
from .security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    get_current_user
)


router = APIRouter()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ================= REGISTER =================
@router.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):
    user_exists = db.query(User).filter(User.email == user.email).first()
    if user_exists:
        raise HTTPException(status_code=400, detail="User already exists")

    new_user = User(
        email=user.email,
        password_hash=hash_password(user.password)
    )
    db.add(new_user)
    db.commit()

    return {"message": "Registered successfully"}


# ================= LOGIN =================
@router.post("/login")
def login(user: UserCreate, response: Response, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.email == user.email).first()

    if not db_user or not verify_password(user.password, db_user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    access_token = create_access_token(db_user.id)
    refresh_token = create_refresh_token()

    db.add(
        RefreshToken(
            user_id=db_user.id,
            token_hash=hash_password(refresh_token),
            expires_at=datetime.utcnow() + timedelta(days=7),
            revoked=False
        )
    )
    db.commit()

    response.set_cookie(
        "access_token",
        access_token,
        httponly=True,
        samesite="strict"
    )
    response.set_cookie(
        "refresh_token",
        refresh_token,
        httponly=True,
        samesite="strict"
    )

    return {"message": "Login successful"}


# ================= LOGOUT =================
@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    refresh_token = request.cookies.get("refresh_token")

    if refresh_token:
        tokens = db.query(RefreshToken).all()
        for token in tokens:
            token.revoked = True
        db.commit()

    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")

    return {"message": "Logged out successfully"}


# ================= PROTECTED ROUTE =================
@router.get("/dashboard")
def dashboard(user_id: int = Depends(get_current_user)):
    return {
        "message": "Protected data access granted 🔐",
        "user_id": user_id
    }
