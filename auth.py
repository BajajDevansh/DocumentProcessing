import hashlib
import hmac
import secrets

from fastapi import HTTPException, status
from jose import JWTError, jwt
from datetime import datetime,timedelta,timezone
SECRET_KEY="super-secret-key-change-this-in-production"
ALGORITHM="HS256"

async def createToken(data:dict):
    toEncode=data.copy()
    expiry=datetime.now(timezone.utc)+timedelta(minutes=7)
    toEncode.update(
        {
            "exp":expiry
        }
    )
    token=jwt.encode(toEncode,SECRET_KEY,ALGORITHM)

    return token


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 600_000
    )
    return f"{salt.hex()}${password_hash.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not isinstance(stored_hash, str):
        return False

    try:
        salt_hex, expected_hash = stored_hash.split("$", maxsplit=1)
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False

    actual_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 600_000
    ).hex()
    return hmac.compare_digest(actual_hash, expected_hash)


async def login(authenticated_user_id: str) -> str:
    """Issue a token after the user's credentials have been verified."""
    return await createToken({"sub": str(authenticated_user_id)})


def authorize_user(token: str, requested_user_id: str) -> dict:
    try:
        claims = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    token_user_id = claims.get("sub")
    if not isinstance(token_user_id, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is missing a valid user identity",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if token_user_id != str(requested_user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You may only access your own data",
        )

    return claims


    