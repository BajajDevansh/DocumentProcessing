from datetime import datetime, timezone
from io import BytesIO
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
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
from llm_service import generate_pdf_report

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
    status_code=status.HTTP_202_ACCEPTED,
)
async def upload_pdf(
    user_id: str,
    request: Request,
    background_tasks: BackgroundTasks,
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
    return await _store_pdf(
        str(claims["sub"]), filename, pdf_data, background_tasks
    )


@router.post(
    "/users/{user_id}/pdfs/multipart",
    status_code=status.HTTP_202_ACCEPTED,
)
async def upload_pdf_multipart(
    user_id: str,
    background_tasks: BackgroundTasks,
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
        str(claims["sub"]),
        file.filename or "upload.pdf",
        pdf_data,
        background_tasks,
    )


@router.get("/users/{user_id}/pdfs")
async def get_docs_by_user(
    user_id: str,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, Any]:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = authorize_user(credentials.credentials, user_id)
    owner_id = str(claims["sub"])

    docs = await run_in_threadpool(
        lambda: list(
            db["pdfs.files"]
            .find({"metadata.owner_id": owner_id})
            .sort("uploadDate", -1)
        )
    )
    return {
        "user_id": owner_id,
        "documents": [_serialize_pdf_doc(doc) for doc in docs],
    }


def _serialize_pdf_doc(doc: dict[str, Any]) -> dict[str, Any]:
    metadata = doc.get("metadata") or {}
    upload_date = doc.get("uploadDate")
    updated_at = metadata.get("updated_at")
    return {
        "file_id": str(doc["_id"]),
        "filename": doc.get("filename"),
        "owner_id": metadata.get("owner_id"),
        "content_type": metadata.get("content_type"),
        "length": doc.get("length"),
        "upload_date": upload_date.isoformat() if upload_date else None,
        "updated_at": updated_at.isoformat() if updated_at else None,
        "status": metadata.get("status"),
        "report": metadata.get("report"),
        "error": metadata.get("error"),
    }


def _process_pdf_in_background(
    file_id: Any, pdf_data: bytes, filename: str
) -> None:
    try:
        report = generate_pdf_report(pdf_data, filename)
    except Exception as exc:
        db["pdfs.files"].update_one(
            {"_id": file_id},
            {
                "$set": {
                    "metadata.status": "failed",
                    "metadata.error": str(exc),
                    "metadata.updated_at": datetime.now(timezone.utc),
                }
            },
        )
        return

    db["pdfs.files"].update_one(
        {"_id": file_id},
        {
            "$set": {
                "metadata.status": "processed",
                "metadata.report": report,
                "metadata.error": None,
                "metadata.updated_at": datetime.now(timezone.utc),
            }
        },
    )


async def _store_pdf(
    owner_id: str,
    filename: str,
    pdf_data: bytes | bytearray,
    background_tasks: BackgroundTasks,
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

    now = datetime.now(timezone.utc)
    file_id = await run_in_threadpool(
        _pdf_bucket.upload_from_stream,
        filename,
        BytesIO(pdf_data),
        metadata={
            "owner_id": owner_id,
            "content_type": "application/pdf",
            "status": "processing",
            "report": None,
            "error": None,
            "updated_at": now,
        },
    )

    background_tasks.add_task(
        _process_pdf_in_background, file_id, bytes(pdf_data), filename
    )

    return {
        "file_id": str(file_id),
        "filename": filename,
        "status": "processing",
    }
