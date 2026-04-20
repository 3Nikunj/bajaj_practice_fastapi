import base64
import hashlib
import hmac
import os
import secrets
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Optional
from uuid import uuid4

import jwt
from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Security,
    UploadFile,
    status,
)
from fastapi.openapi.utils import get_openapi
from fastapi.responses import FileResponse
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent.parent
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", str(BASE_DIR / "uploads"))).resolve()
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
load_dotenv(BASE_DIR / ".env")

JWT_SECRET = os.getenv("JWT_SECRET", "change-this-secret-before-hosting")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
PRACTICE_API_KEY = os.getenv("PRACTICE_API_KEY", "bajaj-practice-key")
PASSWORD_HASH_ITERATIONS = int(os.getenv("PASSWORD_HASH_ITERATIONS", "100000"))

bearer_scheme = HTTPBearer(auto_error=False)
api_key_scheme = APIKeyHeader(name="x-api-key", auto_error=False)


app = FastAPI(
    title="Bajaj Finserv API Testing Practice",
    version="1.0.0",
    description=(
        "A practice API for learning endpoint testing with FastAPI and Swagger UI. "
        "Includes JWT auth, API key auth, image upload/download, CRUD, headers, "
        "query params, and validation cases."
    ),
    contact={
        "name": "Practice API",
        "url": "https://fastapi.tiangolo.com/",
    },
    swagger_ui_parameters={"defaultModelsExpandDepth": -1},
)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    password: str = Field(min_length=6, max_length=50)
    full_name: Optional[str] = Field(default=None, max_length=60)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_seconds: int


class UserResponse(BaseModel):
    username: str
    full_name: Optional[str]
    created_at: datetime


class ItemCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=50)
    description: Optional[str] = Field(default=None, max_length=200)
    price: float = Field(gt=0)
    in_stock: bool = True


class ItemResponse(ItemCreateRequest):
    id: int
    created_by: str


class PracticeFormResponse(BaseModel):
    message: str
    candidate_name: str
    exam_track: str
    experience_level: str


class ImageUploadResponse(BaseModel):
    image_id: str
    filename: str
    content_type: str
    size_bytes: int
    uploaded_at: datetime


class ErrorResponse(BaseModel):
    detail: str


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    encoded_salt = base64.b64encode(salt).decode("utf-8")
    encoded_key = base64.b64encode(derived_key).decode("utf-8")
    return f"pbkdf2_sha256${PASSWORD_HASH_ITERATIONS}${encoded_salt}${encoded_key}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        algorithm, iteration_count, encoded_salt, encoded_key = hashed_password.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(encoded_salt.encode("utf-8"))
        expected_key = base64.b64decode(encoded_key.encode("utf-8"))
        derived_key = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            salt,
            int(iteration_count),
        )
    except (ValueError, TypeError):
        return False

    return hmac.compare_digest(derived_key, expected_key)


users_db: dict[str, dict] = {
    "tester": {
        "username": "tester",
        "full_name": "Practice Tester",
        "hashed_password": hash_password("tester123"),
        "created_at": datetime.now(timezone.utc),
    }
}

items_db: dict[int, dict] = {
    1: {
        "id": 1,
        "name": "Sample Item",
        "description": "Use this for GET/PUT/DELETE practice.",
        "price": 199.0,
        "in_stock": True,
        "created_by": "tester",
    }
}

images_db: dict[str, dict] = {}


def create_access_token(username: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": username, "exp": expire}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(
    credentials: Annotated[Optional[HTTPAuthorizationCredentials], Depends(bearer_scheme)],
) -> dict:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )
    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
        )
        username = payload.get("sub")
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc

    user = users_db.get(username)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    return user


def require_api_key(api_key: Annotated[Optional[str], Security(api_key_scheme)]) -> str:
    if api_key != PRACTICE_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing API key",
        )
    return api_key


def image_url(image_id: str) -> str:
    return f"/images/{image_id}/download"


@app.get("/", tags=["General"])
def root() -> dict:
    return {
        "message": "Bajaj Finserv API testing practice server is running",
        "docs": "/docs",
        "redoc": "/redoc",
    }


@app.get("/health", tags=["General"])
def health() -> dict:
    return {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc),
        "users_count": len(users_db),
        "items_count": len(items_db),
        "images_count": len(images_db),
    }


@app.post(
    "/auth/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Authentication"],
    responses={409: {"model": ErrorResponse}},
)
def register(payload: RegisterRequest) -> UserResponse:
    if payload.username in users_db:
        raise HTTPException(status_code=409, detail="Username already exists")

    user = {
        "username": payload.username,
        "full_name": payload.full_name,
        "hashed_password": hash_password(payload.password),
        "created_at": datetime.now(timezone.utc),
    }
    users_db[payload.username] = user
    return UserResponse(**{k: user[k] for k in ("username", "full_name", "created_at")})


@app.post(
    "/auth/login",
    response_model=TokenResponse,
    tags=["Authentication"],
    responses={401: {"model": ErrorResponse}},
)
def login(payload: LoginRequest) -> TokenResponse:
    user = users_db.get(payload.username)
    if not user or not verify_password(payload.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = create_access_token(payload.username)
    return TokenResponse(
        access_token=token,
        expires_in_seconds=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@app.get("/auth/me", response_model=UserResponse, tags=["Authentication"])
def get_me(current_user: Annotated[dict, Depends(get_current_user)]) -> UserResponse:
    return UserResponse(
        username=current_user["username"],
        full_name=current_user["full_name"],
        created_at=current_user["created_at"],
    )


@app.get("/secure/api-key-check", tags=["API Key Auth"])
def api_key_check(_: Annotated[str, Depends(require_api_key)]) -> dict:
    return {
        "message": "API key accepted",
        "hint": "Use header x-api-key with the configured value",
    }


@app.get("/headers/check", tags=["Request Testing"])
def check_headers(
    user_agent: Annotated[Optional[str], Header()] = None,
    x_test_suite: Annotated[Optional[str], Header()] = None,
) -> dict:
    return {
        "received_user_agent": user_agent,
        "received_x_test_suite": x_test_suite,
    }


@app.get("/search", tags=["Request Testing"])
def search_items(
    keyword: Annotated[str, Query(min_length=2)],
    limit: Annotated[int, Query(ge=1, le=50)] = 10,
    in_stock: Optional[bool] = None,
) -> dict:
    matches = []
    for item in items_db.values():
        if keyword.lower() in item["name"].lower() or keyword.lower() in (
            item.get("description") or ""
        ).lower():
            if in_stock is None or item["in_stock"] == in_stock:
                matches.append(item)
    return {"keyword": keyword, "count": min(len(matches), limit), "results": matches[:limit]}


@app.get("/items", response_model=list[ItemResponse], tags=["Items"])
def list_items() -> list[ItemResponse]:
    return [ItemResponse(**item) for item in items_db.values()]


@app.get(
    "/items/{item_id}",
    response_model=ItemResponse,
    tags=["Items"],
    responses={404: {"model": ErrorResponse}},
)
def get_item(item_id: int) -> ItemResponse:
    item = items_db.get(item_id)
    if not item:
        raise HTTPException(status_code=404, detail="Item not found")
    return ItemResponse(**item)


@app.post(
    "/items",
    response_model=ItemResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Items"],
)
def create_item(
    payload: ItemCreateRequest,
    current_user: Annotated[dict, Depends(get_current_user)],
) -> ItemResponse:
    new_id = max(items_db.keys(), default=0) + 1
    item = payload.model_dump()
    item["id"] = new_id
    item["created_by"] = current_user["username"]
    items_db[new_id] = item
    return ItemResponse(**item)


@app.put(
    "/items/{item_id}",
    response_model=ItemResponse,
    tags=["Items"],
    responses={404: {"model": ErrorResponse}},
)
def update_item(
    item_id: int,
    payload: ItemCreateRequest,
    current_user: Annotated[dict, Depends(get_current_user)],
) -> ItemResponse:
    existing = items_db.get(item_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Item not found")

    updated = payload.model_dump()
    updated["id"] = item_id
    updated["created_by"] = current_user["username"]
    items_db[item_id] = updated
    return ItemResponse(**updated)


@app.delete(
    "/items/{item_id}",
    tags=["Items"],
    responses={404: {"model": ErrorResponse}},
)
def delete_item(
    item_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
) -> dict:
    if item_id not in items_db:
        raise HTTPException(status_code=404, detail="Item not found")
    deleted_by = current_user["username"]
    deleted = items_db.pop(item_id)
    return {"message": "Item deleted", "deleted_item": deleted, "deleted_by": deleted_by}


@app.post("/practice/form-submit", response_model=PracticeFormResponse, tags=["Forms"])
def submit_form(
    candidate_name: Annotated[str, Form(min_length=2)],
    exam_track: Annotated[str, Form(min_length=2)],
    experience_level: Annotated[str, Form(min_length=2)],
) -> PracticeFormResponse:
    return PracticeFormResponse(
        message="Form received successfully",
        candidate_name=candidate_name,
        exam_track=exam_track,
        experience_level=experience_level,
    )


@app.post(
    "/images/upload",
    response_model=ImageUploadResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Images"],
    responses={400: {"model": ErrorResponse}},
)
async def upload_image(
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
) -> ImageUploadResponse:
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Only image files are allowed")

    suffix = Path(file.filename or "").suffix.lower() or ".bin"
    image_id = uuid4().hex
    stored_name = f"{image_id}{suffix}"
    saved_path = UPLOAD_DIR / stored_name

    with saved_path.open("wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    size_bytes = saved_path.stat().st_size
    uploaded_at = datetime.now(timezone.utc)
    images_db[image_id] = {
        "image_id": image_id,
        "filename": file.filename,
        "stored_name": stored_name,
        "content_type": file.content_type,
        "size_bytes": size_bytes,
        "uploaded_at": uploaded_at,
        "uploaded_by": current_user["username"],
    }

    return ImageUploadResponse(
        image_id=image_id,
        filename=file.filename or stored_name,
        content_type=file.content_type,
        size_bytes=size_bytes,
        uploaded_at=uploaded_at,
    )


@app.get("/images", tags=["Images"])
def list_images() -> list[dict]:
    return [
        {
            "image_id": image["image_id"],
            "filename": image["filename"],
            "content_type": image["content_type"],
            "size_bytes": image["size_bytes"],
            "uploaded_at": image["uploaded_at"],
            "download_url": image_url(image["image_id"]),
        }
        for image in images_db.values()
    ]


@app.get(
    "/images/{image_id}/download",
    tags=["Images"],
    responses={404: {"model": ErrorResponse}},
)
def download_image(image_id: str) -> FileResponse:
    image = images_db.get(image_id)
    if not image:
        raise HTTPException(status_code=404, detail="Image not found")

    file_path = UPLOAD_DIR / image["stored_name"]
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Stored file is missing")

    return FileResponse(
        path=file_path,
        media_type=image["content_type"],
        filename=image["filename"],
    )


@app.delete(
    "/images/{image_id}",
    tags=["Images"],
    responses={404: {"model": ErrorResponse}},
)
def delete_image(
    image_id: str,
    current_user: Annotated[dict, Depends(get_current_user)],
) -> dict:
    image = images_db.get(image_id)
    if not image:
        raise HTTPException(status_code=404, detail="Image not found")

    file_path = UPLOAD_DIR / image["stored_name"]
    if file_path.exists():
        file_path.unlink()
    images_db.pop(image_id)

    return {"message": "Image deleted", "deleted_by": current_user["username"]}


@app.get("/debug/random-failure", tags=["Edge Cases"])
def random_failure() -> dict:
    if secrets.randbelow(10) < 3:
        raise HTTPException(status_code=500, detail="Intentional random failure for testing")
    return {"message": "Request succeeded this time"}


def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema

    schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    schema["components"]["securitySchemes"] = {
        "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
        "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "x-api-key"},
    }
    schema["info"]["x-logo"] = {"url": "https://fastapi.tiangolo.com/img/logo-margin/logo-teal.png"}
    app.openapi_schema = schema
    return app.openapi_schema


app.openapi = custom_openapi
