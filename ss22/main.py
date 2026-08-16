import jwt

from fastapi import FastAPI, Depends, HTTPException, Header
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import Base, engine, get_db
from model import User
from auth import hash_password, check_password,create_token,decode_token


app = FastAPI()

Base.metadata.create_all(bind=engine)


class UserRequest(BaseModel):
    username: str
    password: str


@app.post("/api/register")
def register(
    data: UserRequest,
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(
        User.username == data.username
    ).first()

    if user:
        raise HTTPException(
            400,
            "Username already exists"
        )

    user = User(
        username=data.username,
        hashed_password=hash_password(data.password)
    )

    db.add(user)
    db.commit()

    return {
        "message": "Register successfully"
    }


@app.post("/api/login")
def login(
    data: UserRequest,
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(
        User.username == data.username
    ).first()

    if not user:
        raise HTTPException(
            401,
            "Invalid username or password"
        )

    if not check_password(
        data.password,
        user.hashed_password
    ):
        raise HTTPException(
            401,
            "Invalid username or password"
        )

    token = create_token(user.username)

    return {
        "access_token": token,
        "token_type": "bearer"
    }


@app.get("/api/profile")
def profile(
    authorization: str = Header(None)
):
    if not authorization:
        raise HTTPException(
            401,
            "Unauthorized"
        )

    if not authorization.startswith("Bearer "):
        raise HTTPException(
            401,
            "Unauthorized"
        )

    token = authorization.split(" ")[1]

    try:
        data = decode_token(token)

        username = data["sub"]

        return {
            "message": f"Welcome, {username}!"
        }

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            401,
            "Token has expired"
        )

    except jwt.InvalidTokenError:
        raise HTTPException(
            401,
            "Invalid token"
        )