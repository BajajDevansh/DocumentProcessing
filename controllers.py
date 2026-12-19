from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from auth import login, verify_password,hash_password
from config import db

router = APIRouter()


class LoginRequest(BaseModel):
    username: str
    password: str
class RegisterRequest(BaseModel):
    email:str
    username:str
    password:str

@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register_controller(data: RegisterRequest) -> dict[str, str]:
    password_hash = await run_in_threadpool(hash_password, data.password)
    user_document = data.model_dump(exclude={"password"})
    user_document["password_hash"] = password_hash
    result = await run_in_threadpool(db.users.insert_one, user_document)
    return {"id": str(result.inserted_id), "username": data.username}

@router.post("/login")
async def login_controller(credentials: LoginRequest) -> dict[str, str]:
    user = await run_in_threadpool(
        db.users.find_one, {"username": credentials.username}
    )
    stored_password_hash = None
    if user is not None:
        stored_password_hash = user.get("password_hash") or user.get("password")
    if user is None or not await run_in_threadpool(
        verify_password, credentials.password, stored_password_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = await login(str(user["_id"]))
    return {"access_token": access_token, "token_type": "bearer"}
