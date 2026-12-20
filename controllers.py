from io import BytesIO

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Request,
    UploadFile,
    status,
)
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from gridfs import GridFSBucket
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from auth import authorize_user, hash_password, login, verify_password
from config import db

router = APIRouter()
_bearer_scheme = HTTPBearer(auto_error=False)
_pdf_bucket = GridFSBucket(db, bucket_name="pdfs")
_MAX_PDF_SIZE = 10 * 1024 * 1024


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


@router.post(
    "/users/{user_id}/pdfs",
    status_code=status.HTTP_201_CREATED,
)
async def upload_pdf(
    user_id: str,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, str]:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = authorize_user(credentials.credentials, user_id)
    content_type = request.headers.get("content-type", "").split(
        ";", maxsplit=1
    )[0].lower()
    if content_type != "application/pdf":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Content-Type must be application/pdf",
        )

    pdf_data = bytearray()
    async for chunk in request.stream():
        if len(pdf_data) + len(chunk) > _MAX_PDF_SIZE:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="PDF must be 10 MB or smaller",
            )
        pdf_data.extend(chunk)

    filename = request.headers.get("x-filename", "upload.pdf")
    return await _store_pdf(str(claims["sub"]), filename, pdf_data)


@router.post(
    "/users/{user_id}/pdfs/multipart",
    status_code=status.HTTP_201_CREATED,
)
async def upload_pdf_multipart(
    user_id: str,
    file: UploadFile = File(...),
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, str]:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = authorize_user(credentials.credentials, user_id)
    if file.content_type != "application/pdf":
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Uploaded file must have Content-Type application/pdf",
        )

    pdf_data = await file.read(_MAX_PDF_SIZE + 1)
    await file.close()
    if len(pdf_data) > _MAX_PDF_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="PDF must be 10 MB or smaller",
        )

    return await _store_pdf(
        str(claims["sub"]), file.filename or "upload.pdf", pdf_data
    )


async def _store_pdf(
    owner_id: str, filename: str, pdf_data: bytes | bytearray
) -> dict[str, str]:
    if not pdf_data.startswith(b"%PDF-"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Uploaded content is not a valid PDF",
        )

    filename = filename.replace("\\", "/").rsplit("/", maxsplit=1)[-1]
    if not filename:
        filename = "upload.pdf"
    if not filename.lower().endswith(".pdf"):
        filename += ".pdf"

    file_id = await run_in_threadpool(
        _pdf_bucket.upload_from_stream,
        filename,
        BytesIO(pdf_data),
        metadata={"owner_id": owner_id, "content_type": "application/pdf"},
    )
    return {"file_id": str(file_id), "filename": filename, "status": "stored"}
