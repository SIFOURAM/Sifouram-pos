from dotenv import load_dotenv
from pathlib import Path
ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

import os, uuid, logging, bcrypt, jwt, requests, threading, hmac, hashlib, time, json, asyncio, secrets
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from io import BytesIO
from typing import Optional, List, Dict, Any
from urllib.parse import urlsplit
from fastapi import FastAPI, APIRouter, HTTPException, Depends, Request, Response, BackgroundTasks, Body
from fastapi.concurrency import run_in_threadpool
import base64, re
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field, field_validator, model_validator
from pymongo import ReturnDocument
from pymongo.read_concern import ReadConcern
from PIL import Image, ImageStat
from seed import SEED_USERS

client = AsyncIOMotorClient(os.environ['MONGO_URL'])
db = client[os.environ['DB_NAME']]
app = FastAPI(title="SI FOUR AM API")
api = APIRouter(prefix="/api")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("si4am")
JWT_ALG = "HS256"
NOID = {"_id": 0}


def jwt_secret() -> str:
    # Fail fast: tokens must never be issued or accepted without a strong configured secret.
    secret = os.environ.get("JWT_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError("JWT_SECRET belum dikonfigurasi atau terlalu pendek (minimal 32 karakter).")
    return secret


def trust_proxy_headers() -> bool:
    # Set TRUST_PROXY_HEADERS=1 only when the app runs behind a trusted reverse proxy
    # (nginx/ingress/CDN) that strips inbound X-Forwarded-For from clients.
    return os.environ.get("TRUST_PROXY_HEADERS", "").strip().lower() in {"1", "true", "yes"}
TERMS_VERSION = "2026-06-01"
PRIVACY_VERSION = "2026-06-01"
APP_VERSION = os.environ.get("APP_VERSION", "1.0.0.1")
VALID_ROLES = {"owner", "admin", "barteam", "rider"}
EXPENSE_CATEGORIES = {
    "Raw Material",
    "Packaging",
    "Fuel / Transport",
    "Salary",
    "Rent",
    "Utilities",
    "Marketing",
    "Equipment",
    "Other",
}
AUTH_COOKIE = "si4am_session"
MAX_REQUEST_BYTES = 5 * 1024 * 1024
RATE_BUCKETS: Dict[str, deque] = defaultdict(deque)


def trusted_origins():
    origins = set()
    for value in os.environ.get("CORS_ORIGINS", "").split(","):
        value = value.strip().rstrip("/")
        try:
            parsed = urlsplit(value)
            if (
                parsed.scheme in {"http", "https"}
                and parsed.hostname
                and parsed.netloc == parsed.hostname + (f":{parsed.port}" if parsed.port else "")
                and not parsed.path
                and not parsed.query
                and not parsed.fragment
            ):
                origins.add(f"{parsed.scheme}://{parsed.netloc}")
        except ValueError:
            continue
    # Capacitor Android serves the application from this fixed HTTPS origin.
    origins.add("https://localhost")
    return origins


CORS_ORIGINS = trusted_origins()


def request_origin(request: Request) -> str:
    return request.headers.get("origin", "").strip().rstrip("/")


def is_cross_site_request(request: Request) -> bool:
    origin = request_origin(request)
    return bool(origin and origin != str(request.base_url).rstrip("/"))


def trusted_cross_site_request(request: Request) -> bool:
    return (
        request.url.scheme == "https"
        and request_origin(request).startswith("https://")
        and is_cross_site_request(request)
        and request_origin(request) in CORS_ORIGINS
    )


class AuthRequestSecurityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path.startswith("/api") and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request_origin(request)
            if origin and origin != str(request.base_url).rstrip("/") and not trusted_cross_site_request(request):
                return Response("Origin tidak diizinkan", status_code=403)
            if request.headers.get("sec-fetch-site") == "cross-site" and not trusted_cross_site_request(request):
                return Response("Permintaan cross-site tidak diizinkan", status_code=403)
            if request.cookies.get(AUTH_COOKIE) and request.headers.get("x-si4am-request") != "1":
                return Response("Header keamanan diperlukan", status_code=403)
        response = await call_next(request)
        if request_origin(request) in CORS_ORIGINS:
            response.headers.add_vary_header("Origin")
        return response


app.add_middleware(AuthRequestSecurityMiddleware)


async def audit_event(
    action: str,
    request: Request,
    user_id: Optional[str] = None,
    outcome: str = "allowed",
    detail: str = "",
    session=None,
):
    await db.audit_logs.insert_one({
        "id": uid(),
        "action": action,
        "user_id": user_id,
        "ip": request_ip(request),
        "outcome": outcome,
        "detail": detail[:200],
        "created_at": now_iso(),
    }, session=session)


def enforce_rate_limit(request: Request, scope: str, limit: int, window_seconds: int):
    now = time.monotonic()
    key = f"{scope}:{request_ip(request)}"
    bucket = RATE_BUCKETS[key]
    while bucket and bucket[0] <= now - window_seconds:
        bucket.popleft()
    if len(bucket) >= limit:
        raise HTTPException(429, "Terlalu banyak permintaan. Coba kembali sebentar lagi.")
    bucket.append(now)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        content_length = request.headers.get("content-length")
        if request.url.path.startswith("/api") and content_length:
            try:
                if int(content_length) > MAX_REQUEST_BYTES:
                    return Response("Payload terlalu besar", status_code=413)
            except ValueError:
                return Response("Content-Length tidak valid", status_code=400)
        response = await call_next(request)
        ignored_realtime_paths = {"/api/gps", "/api/notifications/read"}
        if request.url.path.startswith("/api") and request.method in {"POST", "PUT", "DELETE"}:
            if (
                200 <= response.status_code < 300
                and not request.url.path.startswith("/api/auth/")
                and request.url.path not in ignored_realtime_paths
            ):
                await db.counters.update_one(
                    {"key": "app_revision"},
                    {"$inc": {"value": 1}},
                    upsert=True,
                )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        if "Referrer-Policy" not in response.headers:
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(self), geolocation=(self), microphone=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        return response


app.add_middleware(SecurityHeadersMiddleware)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def uid():
    return str(uuid.uuid4())


WIB = timezone(timedelta(hours=7))


def now_wib():
    return datetime.now(WIB).strftime("%H:%M:%S")


def validate_iso_date(value: str) -> str:
    """Validate calendar dates consistently at model boundaries."""
    if not isinstance(value, str) or datetime.strptime(value, "%Y-%m-%d").date().isoformat() != value:
        raise ValueError("Tanggal harus berformat YYYY-MM-DD")
    return value


async def record_weekly_rank_reset(run_id: str):
    await db.rank_resets.update_one(
        {"run_id": run_id},
        {"$setOnInsert": {"run_id": run_id, "reset_at": now_iso(), "period": "weekly"}},
        upsert=True,
    )


@api.post("/cron/weekly-rank-reset")
async def weekly_rank_reset(request: Request, background_tasks: BackgroundTasks, body: Optional[Dict[str, Any]] = Body(None)):
    # Cron endpoints must ack 2xx immediately; enqueue/background the actual work.
    secret = os.environ.get("WEBHOOK_CRON_SECRET", "")
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(401, "Unauthorized cron request")
    token = header[7:]
    if not secret or not token or not hmac.compare_digest(token, secret):
        raise HTTPException(401, "Unauthorized cron request")
    run_id = request.headers.get("X-Webhook-Id") or (body or {}).get("run_id")
    if not run_id:
        raise HTTPException(400, "Missing cron run id")
    if await db.rank_resets.find_one({"run_id": run_id}, NOID):
        return {"ok": True, "duplicate": True}
    background_tasks.add_task(record_weekly_rank_reset, run_id)
    return {"ok": True, "queued": True}


BUNDLES = {1: {"cups": 4, "price": 45000, "name": "BUNDLING 1"}, 2: {"cups": 10, "price": 110000, "name": "BUNDLING 2"}}
ALLOWANCE = 20000
_gs_url_cache: Dict[str, Any] = {"url": None}


async def gs_url() -> Optional[str]:
    cfg = await db.config.find_one({"key": "apps_script_url"})
    return (cfg or {}).get("value") or os.environ.get("GOOGLE_APPS_SCRIPT_URL")


def _gs_post(url: str, payload: dict):
    try:
        requests.post(url, json=payload, timeout=20)
    except Exception as e:
        logger.warning(f"Apps Script sync failed: {e}")


async def gs_sync(sheet: str, record: dict, photo: Optional[str] = None, photo_name: str = ""):
    """Fire-and-forget sync to Google Sheets / Drive via Apps Script web app."""
    url = await gs_url()
    if not url:
        return
    rec = {k: v for k, v in record.items() if k not in ("photo", "checkin_photo", "checkout_photo", "_id")}
    threading.Thread(target=_gs_post, args=(url, {"sheet": sheet, "record": rec, "photo": photo, "photo_name": photo_name}), daemon=True).start()


# ---------- Supabase Storage (file & media) ----------
from supabase import create_client, Client

supabase: Optional[Client] = None


def init_supabase():
    global supabase
    if supabase:
        return supabase
    url = os.environ.get("SUPABASE_URL")
    key = os.environ.get("SUPABASE_SERVICE_KEY")
    if not url or not key:
        logger.warning("Supabase credentials not configured. File uploads will fail.")
        return None
    supabase = create_client(url, key)
    return supabase


def put_object(path: str, data: bytes, content_type: str) -> dict:
    sb = init_supabase()
    if not sb:
        raise HTTPException(503, "Storage service belum dikonfigurasi")
    bucket = os.environ.get("SUPABASE_STORAGE_BUCKET", "sifouram-files")
    try:
        sb.storage.from_(bucket).upload(
            path=path,
            file=data,
            file_options={"content-type": content_type, "upsert": "true"},
        )
        return {"path": path, "size": len(data)}
    except Exception as e:
        logger.error(f"Supabase upload failed: {e}")
        raise HTTPException(500, f"Gagal upload file: {str(e)}")


def get_object(path: str):
    sb = init_supabase()
    if not sb:
        raise HTTPException(503, "Storage service belum dikonfigurasi")
    bucket = os.environ.get("SUPABASE_STORAGE_BUCKET", "sifouram-files")
    try:
        data = sb.storage.from_(bucket).download(path)
    except Exception as e:
        logger.error(f"Supabase download failed for {path}: {e}")
        raise HTTPException(404, "File not found")
    ext = path.split(".")[-1].lower()
    content_type = {
        "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png",
        "webp": "image/webp", "pdf": "application/pdf",
    }.get(ext, "application/octet-stream")
    return data, content_type

APP_NAME = "sifouram"


async def store_photo(data_url: Optional[str], folder: str, user_id: str) -> Optional[str]:
    """Upload a base64 data-URL image to object storage; returns /api/files/<path> URL (falls back to the data URL)."""
    if not data_url or not data_url.startswith("data:"):
        return data_url
    m = re.match(r"^data:(image/(\w+));base64,(.*)$", data_url, re.S)
    if not m:
        return data_url
    ext = "jpg" if m.group(2) == "jpeg" else m.group(2)
    path = f"{APP_NAME}/{folder}/{user_id}/{uid()}.{ext}"
    try:
        raw = base64.b64decode(m.group(3))
        res = put_object(path, raw, m.group(1))
        await db.files.insert_one({"id": uid(), "storage_path": res["path"], "folder": folder, "user_id": user_id, "content_type": m.group(1), "size": res.get("size", len(raw)), "is_deleted": False, "created_at": now_iso()})
        return f"/api/files/{res['path']}"
    except Exception as e:
        logger.warning(f"Object storage upload failed, keeping inline image: {e}")
        return data_url


def hash_pw(p: str) -> str:
    return bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()


def check_pw(p: str, h: str) -> bool:
    try:
        return bcrypt.checkpw(p.encode(), h.encode())
    except Exception:
        return False


def make_token(user_id: str, session_id: str, expires_at: datetime) -> str:
    return jwt.encode(
        {
            "sub": user_id,
            "sid": session_id,
            "exp": expires_at,
            "type": "access",
        },
        jwt_secret(),
        algorithm=JWT_ALG,
    )


def make_identify_token(user_id: str, claimed_identifier: str = "") -> str:
    return jwt.encode(
        {
            "sub": user_id,
            "cid": hashlib.sha256(claimed_identifier.encode()).hexdigest()[:16],
            "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
            "type": "identified",
        },
        jwt_secret(),
        algorithm=JWT_ALG,
    )


def request_ip(request: Request) -> str:
    if trust_proxy_headers():
        # Only honor proxy headers when TRUST_PROXY_HEADERS is set (app behind a
        # proxy that overwrites X-Forwarded-For). The leftmost hop is the original
        # client; rightmost values are trivially spoofable.
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


async def next_document_number(kind: str, date: str, session=None) -> int:
    counter = await db.counters.find_one_and_update(
        {"key": f"{kind}:{date}"},
        {"$inc": {"value": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
        projection=NOID,
        session=session,
    )
    return counter["value"]


def public_user(u: dict) -> dict:
    return {k: v for k, v in u.items() if k not in ("_id", "password_hash", "pin_hash")}


def next_wib_midnight() -> datetime:
    now = datetime.now(WIB)
    return (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)


def as_utc(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except ValueError:
        return None


async def rider_session_deadline(user_id: str) -> Optional[datetime]:
    today_date = datetime.now(WIB).strftime("%Y-%m-%d")
    eod = await db.eod.find_one({"rider_id": user_id, "date": today_date}, NOID)
    if not eod:
        eod = await db.eod.find_one(
            {"rider_id": user_id, "closed_at": {"$exists": True}},
            NOID,
            sort=[("closed_at", -1)],
        )
    closed_at = as_utc(eod.get("closed_at")) if eod else None
    deadline = closed_at + timedelta(hours=4) if closed_at else None
    if eod and eod.get("date") == today_date:
        return deadline
    return deadline if deadline and deadline > datetime.now(timezone.utc) else None


async def session_expiry_for(user: dict) -> datetime:
    if user["role"] in {"owner", "admin", "barteam"}:
        return next_wib_midnight()
    rider_deadline = await rider_session_deadline(user["id"])
    return rider_deadline or (datetime.now(timezone.utc) + timedelta(days=30))


async def get_user(request: Request) -> dict:
    token = request.cookies.get(AUTH_COOKIE)
    auth = request.headers.get("Authorization", "")
    if not token and auth.startswith("Bearer "):
        token = auth[7:]
    if not token:
        raise HTTPException(401, "Not authenticated")
    try:
        payload = jwt.decode(token, jwt_secret(), algorithms=[JWT_ALG])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Invalid token")
    if payload.get("type") != "access":
        raise HTTPException(401, "Invalid token type")
    session_id = payload.get("sid")
    if not session_id:
        raise HTTPException(401, "Sesi tidak valid")
    session = await db.sessions.find_one(
        {
            "id": session_id,
            "user_id": payload["sub"],
            "revoked": {"$ne": True},
        },
        NOID,
    )
    if not session:
        raise HTTPException(401, "Sesi sudah berakhir")
    u = await db.users.find_one({"id": payload["sub"]})
    if not u or u.get("active", True) is False:
        raise HTTPException(401, "User not found")
    expires_at = as_utc(session.get("expires_at"))
    if u["role"] == "rider":
        rider_deadline = await rider_session_deadline(u["id"])
        if rider_deadline:
            deadline_changed = not expires_at or abs((expires_at - rider_deadline).total_seconds()) > 1
            if deadline_changed:
                expires_at = rider_deadline
                await db.sessions.update_one({"id": session_id}, {"$set": {"expires_at": expires_at}})
    if expires_at and datetime.now(timezone.utc) >= expires_at:
        await db.sessions.update_one(
            {"id": session_id},
            {"$set": {"revoked": True, "revoked_at": now_iso()}},
        )
        raise HTTPException(401, "Sesi sudah berakhir")
    u["session_ends_at"] = expires_at.isoformat() if expires_at else None
    u["session_id"] = session["id"]
    return u


def roles(*allowed):
    async def dep(request: Request, u: dict = Depends(get_user)):
        if u["role"] not in allowed:
            await audit_event(
                "authorization.denied",
                request,
                u["id"],
                "denied",
                f"role={u['role']}",
            )
            raise HTTPException(403, "Forbidden for role " + u["role"])
        return u
    return dep


STAFF = roles("owner", "admin", "barteam")
SUPER = roles("owner")
REPORTS = roles("owner", "admin")
ADMIN = roles("admin")
ANY = get_user


# ---------- Models ----------
class IdentifyIn(BaseModel):
    identifier: str
    terms_accepted: bool
    privacy_accepted: bool


class LoginIn(BaseModel):
    account_token: str
    pin: str
    remember: bool = False
    identifier: str = ""


class PinIn(BaseModel):
    pin: str


class UserCreateIn(BaseModel):
    name: str
    username: str
    role: str
    pin: str
    email: Optional[str] = None
    whatsapp: Optional[str] = None
    password: Optional[str] = None
    active: bool = True
    photo: Optional[str] = None
    banks: Optional[list] = None


class ProfileIn(BaseModel):
    name: Optional[str] = None
    whatsapp: Optional[str] = None
    email: Optional[str] = None
    photo: Optional[str] = None
    joined_at: Optional[str] = None
    placement: Optional[str] = None
    bank_name: Optional[str] = None
    bank_account: Optional[str] = None
    bank_holder: Optional[str] = None
    banks: Optional[list] = None


class PasswordIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=8, max_length=72)


class PinChangeIn(BaseModel):
    password: str
    new_pin: str


class MaterialIn(BaseModel):
    name: str
    unit: str
    pack_qty: float = Field(gt=0, allow_inf_nan=False)
    pack_price: float = Field(ge=0, allow_inf_nan=False)
    pack_label: str = "pack"
    category: str = "raw"
    min_stock: float = Field(default=0, ge=0, allow_inf_nan=False)


class InvTxIn(BaseModel):
    material_id: str
    type: str  # in | out | opname
    qty: float = Field(ge=0, allow_inf_nan=False)
    note: str = ""
    date: str
    item_name: str = ""
    supplier: str = ""

    _valid_date = field_validator("date")(validate_iso_date)


class RecipeItem(BaseModel):
    material_id: str = Field(min_length=1)
    qty: float = Field(gt=0, allow_inf_nan=False)


class MenuIn(BaseModel):
    name: str
    price: float = Field(ge=0, allow_inf_nan=False)
    max_stock: int = 30
    photo: Optional[str] = None
    recipe: List[RecipeItem] = []
    order: Optional[int] = None


class ProduceIn(BaseModel):
    menu_id: str
    qty: int = Field(ge=0)
    date: str
    type: str = "produce"  # produce | adjust
    note: str = ""

    _valid_date = field_validator("date")(validate_iso_date)

    @model_validator(mode="after")
    def validate_quantity(self):
        if self.type == "produce" and self.qty <= 0:
            raise ValueError("Jumlah produksi harus lebih dari nol")
        if self.type == "adjust" and self.qty < 0:
            raise ValueError("Stok hasil opname tidak boleh negatif")
        return self


class AttendanceIn(BaseModel):
    rider_id: str
    pin: str
    photo: str
    date: str
    lat: Optional[float] = None
    lng: Optional[float] = None

    _valid_date = field_validator("date")(validate_iso_date)


class RiderStockIn(BaseModel):
    rider_id: str
    date: str
    items: Dict[str, int]
    photo: Optional[str] = None

    _valid_date = field_validator("date")(validate_iso_date)

    @field_validator("items")
    @classmethod
    def validate_items(cls, value: Dict[str, int]):
        if any(quantity < 0 for quantity in value.values()):
            raise ValueError("Jumlah stock tidak boleh negatif")
        return value


class RiderStockVerifyIn(BaseModel):
    photo: str


class SaleItem(BaseModel):
    menu_id: Optional[str] = None
    qty: int = Field(default=1, ge=1)
    bundle: Optional[int] = None
    bundle_id: Optional[str] = None
    bundle_price: Optional[int] = Field(default=None, ge=0)
    components: Optional[Dict[str, int]] = None  # menu_id -> cups (for bundles)

    @field_validator("components")
    @classmethod
    def validate_components(cls, value: Optional[Dict[str, int]]):
        if value is not None and any(quantity < 1 for quantity in value.values()):
            raise ValueError("Komponen bundling harus minimal satu cup")
        return value


class SalePaymentPart(BaseModel):
    method: str
    amount: float = Field(allow_inf_nan=False)


class SaleIn(BaseModel):
    rider_id: str
    date: str
    customer_name: str = ""
    customer_phone: str = ""
    items: List[SaleItem] = Field(min_length=1)
    payment_method: str = "cash"
    payment_parts: List[SalePaymentPart] = []
    cash_received: float = Field(default=0, ge=0, allow_inf_nan=False)
    order_type: str = "takeaway"
    table_number: str = ""
    client_id: Optional[str] = None

    _valid_date = field_validator("date")(validate_iso_date)


class DepositRow(BaseModel):
    menu_id: str
    stock: int = 0
    remaining: int = 0
    cash: int = 0
    qris: int = 0
    wastage: int = 0


class DepositIn(BaseModel):
    rider_id: str
    date: str
    pic_id: Optional[str] = None
    rows: List[DepositRow]

    _valid_date = field_validator("date")(validate_iso_date)


class InvoiceRow(BaseModel):
    menu_id: str
    qty: int = Field(ge=0)
    price: Optional[float] = Field(default=None, ge=0, allow_inf_nan=False)


class InvoiceIn(BaseModel):
    customer_name: str
    customer_phone: str
    date: str
    rows: List[InvoiceRow]
    payment_method: str = "cash"
    discount: float = Field(default=0, ge=0, allow_inf_nan=False)
    down_payment: float = Field(default=0, ge=0, allow_inf_nan=False)
    note: str = ""
    client_id: Optional[str] = None

    _valid_date = field_validator("date")(validate_iso_date)


class PayIn(BaseModel):
    amount: float = Field(gt=0, allow_inf_nan=False)
    method: str = "cash"
    payment_id: Optional[str] = None


class ExpenseIn(BaseModel):
    date: str
    category: str
    amount: float = Field(gt=0)
    note: str = ""
    account: str = "cash"
    type: str = "expense"  # expense | income
    merchant: str = ""
    purchase_mode: str = ""
    payment_method: str = ""
    proof: Optional[str] = None
    extraction: Optional[Dict[str, Any]] = None

    _valid_date = field_validator("date")(validate_iso_date)


class ExpenseExtractIn(BaseModel):
    proof: str


class HandoverExpense(BaseModel):
    name: str
    amount: float


class HandoverIn(BaseModel):
    date: str
    period_start: str
    period_end: str
    giver_id: str
    receiver_id: str
    expected_cash: float
    received_cash: float
    expenses: List[HandoverExpense] = []
    note: str = ""
    client_id: Optional[str] = None

    _valid_dates = field_validator("date", "period_start", "period_end")(validate_iso_date)


class WithdrawalIn(BaseModel):
    rider_id: str
    date: str
    type: str  # allowance | incentive
    method: str  # cash | bank
    amount: float
    note: str = ""
    bank_name: Optional[str] = None
    bank_account: Optional[str] = None
    bank_holder: Optional[str] = None

    _valid_date = field_validator("date")(validate_iso_date)


class ConfigIn(BaseModel):
    apps_script_url: str


class PurchaseOrderItemIn(BaseModel):
    material_id: str
    qty: float = Field(gt=0)
    unit_price: float = Field(default=0, ge=0)


class PurchaseOrderIn(BaseModel):
    items: List[PurchaseOrderItemIn] = []
    material_id: Optional[str] = None
    qty: Optional[float] = None
    vendor_name: str = ""
    expected_date: Optional[str] = None
    note: str = ""

    @field_validator("expected_date")
    @classmethod
    def validate_expected_date(cls, value: Optional[str]):
        if not value:
            return None
        try:
            validate_iso_date(value)
        except ValueError as error:
            raise ValueError("Target tiba harus berformat YYYY-MM-DD") from error
        return value


class PurchaseOrderDecisionIn(BaseModel):
    note: str = ""


class PurchaseOrderReceiveIn(BaseModel):
    photo: str
    received_note: str = ""


class BroadcastIn(BaseModel):
    roles: List[str]
    message: str


class PaymentAccountIn(BaseModel):
    name: str
    bank_name: str
    account_number: str
    account_holder: str
    active: bool = True
    qris_photo: Optional[str] = None
    rider_id: Optional[str] = None


class PaymentAccountUpdateIn(PaymentAccountIn):
    pass


class GpsIn(BaseModel):
    lat: float
    lng: float


class SettingsIn(BaseModel):
    theme: Optional[str] = None
    language: Optional[str] = None
    notifications: Optional[bool] = None
    gps_mode: Optional[str] = None
    motivation_preference: Optional[str] = None


def bootstrap_email_config():
    key = os.environ.get("RESEND_API_KEY", "").strip()
    sender = os.environ.get("BOOTSTRAP_EMAIL_FROM", "").strip()
    origin = os.environ.get("BOOTSTRAP_PUBLIC_ORIGIN", "").strip()
    try:
        parsed = urlsplit(origin)
        valid_origin = (parsed.scheme == "https" and parsed.hostname and not parsed.username
                        and not parsed.password and not parsed.path and not parsed.query
                        and not parsed.fragment and parsed.port in (None, 443))
    except ValueError:
        valid_origin = False
    if not key or not sender or not valid_origin:
        raise RuntimeError("Invalid bootstrap email configuration")
    return key, sender, origin


async def send_bootstrap_email(email, token, config):
    key, sender, origin = config
    link = f"{origin}/api/auth/bootstrap-owner/confirm#{token}"
    try:
        response = await run_in_threadpool(
            requests.post, "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {key}"},
            json={"from": sender, "to": [email], "subject": "Konfirmasi Owner SI FOUR AM",
                  "text": f"Buka tautan ini dan konfirmasi untuk mengaktifkan akun Owner. Tautan berlaku 24 jam:\n{link}"},
            timeout=10, allow_redirects=False,
        )
        if not 200 <= response.status_code < 300:
            raise RuntimeError("Bootstrap email delivery failed")
    except requests.RequestException:
        raise RuntimeError("Bootstrap email delivery failed") from None


@api.get("/auth/bootstrap-owner/confirm", response_class=Response)
async def bootstrap_owner_confirmation_page():
    return Response('''<!doctype html><html lang="id"><meta charset="utf-8">
<meta name="referrer" content="no-referrer"><title>Konfirmasi Owner</title>
<h1>Konfirmasi akun Owner</h1><p>Aktifkan akun hanya jika Anda meminta pendaftaran ini.</p>
<button id="confirm" type="button">Aktifkan akun Owner</button><p id="result" role="status"></p>
<script>
const token = location.hash.slice(1); history.replaceState(null, '', location.pathname);
document.getElementById('confirm').onclick = async function () {
  this.disabled = true;
  try {
    const response = await fetch('/api/auth/bootstrap-owner/confirm', {method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Si4am-Request': '1'},
      body: JSON.stringify({token})});
    document.getElementById('result').textContent = response.ok ? 'Akun Owner aktif. Silakan masuk.' : 'Tautan tidak valid atau kedaluwarsa.';
  } catch (_) { document.getElementById('result').textContent = 'Konfirmasi gagal. Coba lagi.'; this.disabled = false; }
};
</script></html>''', media_type="text/html", headers={"Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


class BootstrapConfirmationIn(BaseModel):
    token: str = Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]{43}$")


@api.post("/auth/bootstrap-owner/confirm")
async def confirm_bootstrap_owner(body: BootstrapConfirmationIn, request: Request):
    enforce_rate_limit(request, "bootstrap-confirm", 10, 600)
    token_hash = hashlib.sha256(body.token.encode("ascii")).hexdigest()
    result = await db.users.update_one(
        {"id": "bootstrap-owner", "role": "owner", "active": False,
         "bootstrap_token_hash": token_hash, "bootstrap_token_expires_at": {"$gt": datetime.now(timezone.utc)}},
        {"$set": {"active": True, "pending_approval": False, "email_verified_at": now_iso()},
         "$unset": {"bootstrap_token_hash": "", "bootstrap_token_expires_at": ""}},
    )
    if result.modified_count != 1:
        raise HTTPException(400, "Tautan tidak valid atau kedaluwarsa")
    return {"message": "Akun Owner aktif"}


# ---------- Seeding ----------
async def seed():
    if os.environ.get("BOOTSTRAP_OWNER") == "1":
        required = ("BOOTSTRAP_OWNER_NAME", "BOOTSTRAP_OWNER_USERNAME", "BOOTSTRAP_OWNER_EMAIL", "BOOTSTRAP_OWNER_PHONE", "BOOTSTRAP_OWNER_PASSWORD", "BOOTSTRAP_OWNER_PIN")
        values = {key: os.environ.get(key, "").strip() for key in required}
        if not all(values.values()) or len(values["BOOTSTRAP_OWNER_PASSWORD"]) < 12 or len(values["BOOTSTRAP_OWNER_PASSWORD"].encode()) > 72 or not re.fullmatch(r"[0-9]{6}", values["BOOTSTRAP_OWNER_PIN"]):
            raise RuntimeError("Invalid bootstrap owner configuration; check required fields, password length and PIN format")
        email_config = bootstrap_email_config()
        token = secrets.token_urlsafe(32)
        collections = await db.list_collection_names()
        if any([await db[name].find_one({}, {"_id": 1}) for name in collections if not name.startswith("system.")]):
            raise RuntimeError("Owner bootstrap requires a completely empty database")
        await db.users.create_index("username", unique=True)
        await db.users.create_index("id", unique=True)
        await db.users.insert_one({
            "id": "bootstrap-owner", "username": values["BOOTSTRAP_OWNER_USERNAME"],
            "name": values["BOOTSTRAP_OWNER_NAME"], "email": values["BOOTSTRAP_OWNER_EMAIL"].lower(),
            "whatsapp": values["BOOTSTRAP_OWNER_PHONE"], "role": "owner", "active": False,
            "pending_approval": True, "password_hash": hash_pw(values["BOOTSTRAP_OWNER_PASSWORD"]),
            "bootstrap_token_hash": hashlib.sha256(token.encode("ascii")).hexdigest(),
            "bootstrap_token_expires_at": datetime.now(timezone.utc) + timedelta(hours=24),
            "pin_hash": hash_pw(values["BOOTSTRAP_OWNER_PIN"]), "photo": None,
            "created_at": now_iso(), "settings": {"theme": "dark", "language": "id", "notifications": True},
        })
        await send_bootstrap_email(values["BOOTSTRAP_OWNER_EMAIL"].lower(), token, email_config)
    await db.users.create_index("username", unique=True)
    await db.users.create_index("id", unique=True)
    await db.users.create_index("whatsapp")
    await db.attendance.create_index([("rider_id", 1), ("date", 1)], unique=True)
    await db.rider_stock.create_index([("rider_id", 1), ("date", 1)], unique=True)
    await db.deposits.create_index([("rider_id", 1), ("date", 1)], unique=True)
    await db.sales.create_index([("rider_id", 1), ("date", 1)])
    await db.customers.create_index("phone")
    await db.login_attempts.create_index("identifier")
    await db.sessions.create_index("id", unique=True)
    await db.sessions.create_index("expires_at", expireAfterSeconds=0)
    await db.audit_logs.create_index([("created_at", -1)])
    await db.audit_logs.create_index([("user_id", 1), ("created_at", -1)])
    await db.coach_sessions.create_index([("user_id", 1), ("updated_at", -1)])
    await db.coach_chats.create_index([("user_id", 1), ("session_id", 1), ("created_at", 1)])
    for su in SEED_USERS:
        ex = await db.users.find_one({"username": su["username"]})
        doc = {
            "name": su["name"],
            "email": su["email"].lower(),
            "whatsapp": su["whatsapp"],
            "role": su["role"],
            "active": True,
            "pending_approval": False,
        }
        if not ex:
            doc.update({"id": uid(), "username": su["username"], "password_hash": hash_pw(su["password"]), "pin_hash": hash_pw(su["pin"]),
                        "photo": None, "joined_at": "2024-01-01", "placement": "Jakarta", "created_at": now_iso(),
                        "settings": {"theme": "dark", "language": "en", "notifications": True, "gps_mode": "while_using"}})
            await db.users.insert_one(doc)
        else:
            # Jangan ubah akun yang sudah ada saat backend dimulai ulang.
            pass
    await db.sales.create_index("client_id", unique=True, sparse=True)
    await db.invoices.create_index("client_id", unique=True, sparse=True)
    await db.withdrawals.create_index([("rider_id", 1), ("date", 1)])
    await db.rank_revisions.create_index("revision", unique=True)


@app.on_event("startup")
async def on_startup():
    jwt_secret()  # fail fast: no auth without a strong configured secret
    await seed()
    try:
        init_supabase()
        logger.info("Supabase storage initialized")
    except Exception as e:
        logger.warning(f"Supabase init skipped: {e}")


@api.get("/files/{path:path}")
async def serve_file(path: str, u=Depends(ANY)):
    rec = await db.files.find_one({"storage_path": path, "is_deleted": False}, NOID)
    if not rec:
        raise HTTPException(404, "File not found")
    protected_folders = {"expenses", "purchase_orders"}
    if rec.get("folder") in protected_folders and u["role"] not in {"owner", "admin", "barteam"}:
        raise HTTPException(403, "Akses bukti pengeluaran tidak diizinkan")
    data, ct = get_object(path)
    return Response(
        content=data,
        media_type=rec.get("content_type", ct),
        headers={"Cache-Control": "private, no-store"},
    )


@api.get("/files")
async def list_files(folder: Optional[str] = None, u=Depends(STAFF)):
    q = {"is_deleted": False, **({"folder": folder} if folder else {})}
    return await db.files.find(q, NOID).sort("created_at", -1).limit(200).to_list(200)


@api.delete("/files/{path:path}")
async def delete_file(path: str, u=Depends(SUPER)):
    await db.files.update_one({"storage_path": path}, {"$set": {"is_deleted": True}})
    return {"ok": True}


# ---------- Auth ----------
def set_auth_cookie(response: Response, request: Request, token: str, expires_at: datetime):
    response.set_cookie(
        key=AUTH_COOKIE,
        value=token,
        httponly=True,
        secure=True,
        samesite="none" if trusted_cross_site_request(request) else "lax",
        max_age=max(1, int((expires_at - datetime.now(timezone.utc)).total_seconds())),
        path="/",
    )


def clear_auth_cookie(response: Response, request: Request):
    response.delete_cookie(
        AUTH_COOKIE,
        path="/",
        secure=True,
        httponly=True,
        samesite="none" if trusted_cross_site_request(request) else "lax",
    )


@api.post("/auth/identify")
async def identify_account(body: IdentifyIn, request: Request):
    enforce_rate_limit(request, "auth-identify", 12, 60)
    if not body.terms_accepted or not body.privacy_accepted:
        raise HTTPException(400, "Syarat & Ketentuan serta Kebijakan Privasi harus disetujui.")
    ident = body.identifier.strip().lower()
    phone = re.sub(r"\D", "", ident)
    # Generic message for every failure mode so the response does not reveal
    # whether an account exists, is pending approval, or is deactivated.
    GENERIC = "Identitas atau PIN salah, atau akun belum aktif. Hubungi Owner/Admin."
    clauses = [{"username": ident}]
    if ident:
        clauses += [{"email": ident}, {"whatsapp": ident}]
    if phone:
        clauses.append({"whatsapp": phone})
    u = await db.users.find_one({"$or": clauses})
    if not u or u.get("pending_approval") or u.get("active", True) is False:
        await audit_event("auth.identify", request, outcome="denied", detail="unknown/ineligible account")
        raise HTTPException(401, GENERIC)
    consent = {
        "terms_version": TERMS_VERSION,
        "privacy_version": PRIVACY_VERSION,
        "accepted_at": now_iso(),
    }
    await db.users.update_one({"id": u["id"]}, {"$set": {"consent": consent}})
    u["consent"] = consent
    await audit_event("auth.identify", request, u["id"])
    # Return only the minimal account data needed for the PIN step; role, photo,
    # and other profile data stay on the server until authentication completes.
    return {
        "account_token": make_identify_token(u["id"], ident),
        "user": {"id": u["id"], "name": u.get("name", ""), "role": u["role"]},
    }


@api.post("/auth/login")
async def login(body: LoginIn, request: Request, response: Response):
    enforce_rate_limit(request, "auth-login", 10, 60)
    try:
        payload = jwt.decode(body.account_token, jwt_secret(), algorithms=[JWT_ALG])
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Sesi identifikasi telah berakhir. Masukkan akun kembali.")
    if payload.get("type") != "identified" or not payload.get("sub"):
        raise HTTPException(401, "Sesi identifikasi tidak valid.")
    u = await db.users.find_one({"id": payload["sub"]})
    generic = "PIN belum didaftarkan, atau akun tidak aktif. Segera hubungi Tim Bar atau Owner."
    if not u or u.get("active", True) is False or u.get("pending_approval", False):
        await audit_event("auth.login", request, outcome="denied", detail="inactive or pending account")
        raise HTTPException(401, generic)
    if payload.get("cid") and body.identifier:
        claimed = body.identifier.strip().lower()
        if not hmac.compare_digest(payload["cid"], hashlib.sha256(claimed.encode()).hexdigest()[:16]):
            await audit_event("auth.login", request, u["id"], "denied", "identifier mismatch")
            raise HTTPException(401, generic)
    key = await pin_attempt_key(u["id"])
    if not re.fullmatch(r"[0-9]{6}", body.pin) or not u.get("pin_hash") or not check_pw(body.pin, u["pin_hash"]):
        await db.login_attempts.update_one({"identifier": key}, {"$inc": {"count": 1}, "$set": {"last": now_iso()}}, upsert=True)
        await audit_event("auth.login", request, u["id"], "denied", "invalid PIN")
        raise HTTPException(401, generic)
    await db.login_attempts.delete_one({"identifier": key})
    session_id = uid()
    expires_at = await session_expiry_for(u)
    if u["role"] == "rider" and expires_at <= datetime.now(timezone.utc):
        await audit_event("auth.login", request, u["id"], "denied", "rider EOD deadline passed")
        raise HTTPException(403, "Sesi Rider hari ini telah berakhir setelah batas empat jam EOD.")
    token = make_token(u["id"], session_id, expires_at)
    await db.sessions.insert_one({
        "id": session_id,
        "user_id": u["id"],
        "expires_at": expires_at,
        "revoked": False,
        "created_at": now_iso(),
        "ip": request_ip(request),
    })
    set_auth_cookie(response, request, token, expires_at)
    await audit_event("auth.login", request, u["id"])
    u["session_ends_at"] = expires_at.isoformat()
    return {"user": public_user(u)}


def register_role(requested: str) -> tuple:
    """Public signup never grants a privileged role directly. A requested
    admin role is recorded for Owner approval and the account starts as rider."""
    if requested == "admin":
        return "rider", "admin"
    if requested == "barteam":
        return "barteam", "barteam"
    return requested, None


# ========== REGISTRATION ENDPOINT (PUBLIC - NO LOGIN REQUIRED) ==========
@api.post("/auth/register")
async def register_user(body: dict, request: Request):
    """Register user baru (pending approval dari Owner).

    Keamanan:
    - Privileged-role signup (admin/owner) tidak bisa aktif sendiri: role admin
      disimpan sebagai role_requested dan akun dibuat sebagai rider; hanya Owner
      yang dapat mengangkatnya saat approval.
    - Respons selalu sama untuk input valid, apakah nomor sudah terdaftar atau
      belum, agar endpoint tidak bisa dipakai untuk enumerasi akun.
    """
    enforce_rate_limit(request, "auth-register", 3, 600)

    GENERIC_OK = "Pendaftaran diterima. Menunggu persetujuan Owner."

    name = str(body.get("name", "")).strip()
    phone = str(body.get("phone", "")).strip()
    email = str(body.get("email", "")).strip().lower() if body.get("email") else None
    role = str(body.get("role", "")).strip().lower()
    password = str(body.get("password", ""))
    pin = str(body.get("pin", ""))

    if not re.fullmatch(r"[0-9]{6}", pin):
        raise HTTPException(400, "PIN harus terdiri dari 6 angka")

    if not name or not phone or not password:
        raise HTTPException(400, "Nama, nomor HP, dan password wajib diisi")

    if role not in {"rider", "barteam"}:
        raise HTTPException(400, "Role tidak valid. Registrasi publik hanya untuk rider atau barteam")

    if len(password) < 6:
        raise HTTPException(400, "Password minimal 6 karakter")

    # Uniform response on duplicate: do not confirm whether the number exists.
    existing = await db.users.find_one({"whatsapp": phone})
    if existing:
        await audit_event("auth.register", request, outcome="duplicate", detail=f"role={role}")
        return {"message": GENERIC_OK}

    # Admin self-signup must never grant admin directly: store the request,
    # create the account as rider, and require Owner approval to elevate.
    effective_role, role_requested = register_role(role)

    # Generate username dari phone
    username = phone.replace("+", "").replace(" ", "").replace("-", "")

    # Generate unique user_id
    user_id = username
    counter = 1
    while await db.users.find_one({"id": user_id}):
        user_id = f"{username}{counter}"
        counter += 1

    new_user = {
        "id": user_id,
        "username": user_id,
        "name": name,
        "whatsapp": phone,
        "email": email,
        "role": effective_role,
        "password_hash": hash_pw(password),
        "pin_hash": hash_pw(pin),
        "active": False,  # Menunggu approval (inactive sampai disetujui)
        "pending_approval": True,  # Flag pending
        "photo": None,
        "banks": [],
        "settings": {
            "theme": "dark",
            "language": "id",
            "notifications": True
        },
        "created_at": now_iso(),
    }
    if role_requested:
        new_user["role_requested"] = role_requested

    await db.users.insert_one(new_user)

    await db.notifications.insert_one({
        "id": uid(),
        "for_role": "owner",
        "type": "registration",
        "title": "Pendaftaran Baru",
        "body": f"{name} ({phone}) mendaftar sebagai {role}. Menunggu persetujuan Owner.",
        "ref_id": user_id,
        "read": False,
        "created_at": now_iso(),
    })

    await audit_event("auth.register", request, outcome="pending", detail=f"role={role}")

    return {"message": GENERIC_OK}


# ========== GET PENDING USERS (OWNER ONLY) ==========
@api.get("/users/pending")
async def get_pending_users(u=Depends(SUPER)):
    """List semua user yang pending approval (Owner only)."""
    users = await db.users.find(
        {"pending_approval": True},
        {"_id": 0, "password_hash": 0, "pin_hash": 0}
    ).sort("created_at", -1).to_list(200)

    return users


# ========== APPROVE USER (OWNER ONLY) ==========
@api.post("/users/{user_id}/approve")
async def approve_user(user_id: str, request: Request, u=Depends(SUPER)):
    """Approve pending user. Admin role requested via public signup hanya bisa
    diaktifkan oleh Owner; role_requested diterapkan saat approval."""
    user = await db.users.find_one({"id": user_id, "pending_approval": True})
    if not user:
        raise HTTPException(404, "User pending tidak ditemukan")

    final_role = user.get("role", "rider")
    if user.get("role_requested") in VALID_ROLES and user["role_requested"] != "owner":
        final_role = user["role_requested"]

    # Update status jadi active
    result = await db.users.update_one(
        {"id": user_id, "pending_approval": True, "role": user.get("role", "rider"),
         "role_requested": user.get("role_requested")},
        {"$set": {
            "active": True,
            "pending_approval": False,
            "role": final_role,
            "approved_by": u["name"],
            "approved_at": now_iso(),
        },
         "$unset": {"role_requested": ""}}
    )
    if result.modified_count != 1:
        raise HTTPException(409, "Status user telah berubah; periksa kembali")

    # Kirim notifikasi ke user yang disetujui
    await db.notifications.insert_one({
        "id": uid(),
        "for_user": user_id,
        "type": "registration",
        "title": "Akun Disetujui",
        "body": f"Selamat! Akun Anda telah disetujui oleh {u['name']}. Silakan login dengan PIN yang Anda buat saat mendaftar.",
        "ref_id": user_id,
        "read": False,
        "created_at": now_iso(),
    })

    await audit_event("users.approve", request, u["id"], detail=f"approved={user_id} role={final_role}")

    return {"message": f"User {user['name']} berhasil disetujui dan dapat login"}


# ========== REJECT USER (OWNER ONLY) ==========
@api.post("/users/{user_id}/reject")
async def reject_user(user_id: str, request: Request, u=Depends(SUPER)):
    """Reject dan hapus pending user (Owner only)."""
    user = await db.users.find_one({"id": user_id, "pending_approval": True})
    if not user:
        raise HTTPException(404, "User pending tidak ditemukan")

    # Hapus user dari database
    result = await db.users.delete_one({"id": user_id, "pending_approval": True})
    if result.deleted_count != 1:
        raise HTTPException(409, "Status user telah berubah; periksa kembali")

    await audit_event("users.reject", request, u["id"], detail=f"rejected={user_id}")

    return {"message": f"Pendaftaran {user['name']} ditolak dan dihapus"}


@api.post("/auth/google/session")
async def google_login(body: dict, request: Request, response: Response):
    enforce_rate_limit(request, "auth-google", 10, 60)
    session_id = str(body.get("session_id") or "").strip()
    if not session_id:
        raise HTTPException(400, "Sesi Google tidak ditemukan")
    sb = init_supabase()
    if not sb:
        raise HTTPException(503, "Supabase Auth belum dikonfigurasi")
    try:
        auth_user = sb.auth.get_user(session_id)
        if not auth_user or not auth_user.user:
            raise HTTPException(401, "Sesi Google tidak valid atau telah kedaluwarsa")
        google = {
            "email": auth_user.user.email,
            "name": (auth_user.user.user_metadata or {}).get("full_name", auth_user.user.email),
            "email_verified": auth_user.user.email_confirmed_at is not None,
        }
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(424, "Google Sign-In belum dapat diverifikasi") from error
    if google.get("email_verified") is False:
        raise HTTPException(401, "Email Google harus terverifikasi")
    email = str(google.get("email") or "").strip().lower()
    user = await db.users.find_one({"email": email, "active": {"$ne": False}}, NOID)
    if not user:
        pending = await db.google_access_requests.find_one({"email": email, "status": "pending"}, NOID)
        if not pending:
            request_id = uid()
            await db.google_access_requests.insert_one({
                "id": request_id,
                "email": email,
                "name": str(google.get("name") or email)[:120],
                "status": "pending",
                "created_at": now_iso(),
            })
            for role in ("owner", "admin"):
                await purchase_order_notification(
                    for_role=role,
                    po_id=request_id,
                    title="Persetujuan Google Sign-In",
                    body=f"{email} meminta akses ke aplikasi melalui Google.",
                )
        await audit_event("auth.google", request, outcome="pending", detail="approval required")
        raise HTTPException(403, "Permintaan akses Google dikirim. Menunggu persetujuan Owner atau Admin.")
    session_key = uid()
    expires_at = await session_expiry_for(user)
    if user["role"] == "rider" and expires_at <= datetime.now(timezone.utc):
        raise HTTPException(403, "Sesi Rider hari ini telah berakhir setelah batas empat jam EOD.")
    token = make_token(user["id"], session_key, expires_at)
    await db.sessions.insert_one({
        "id": session_key,
        "user_id": user["id"],
        "expires_at": expires_at,
        "revoked": False,
        "created_at": now_iso(),
        "ip": request_ip(request),
        "provider": "google",
    })
    set_auth_cookie(response, request, token, expires_at)
    await audit_event("auth.google", request, user["id"])
    user["session_ends_at"] = expires_at.isoformat()
    return {"user": public_user(user)}


@api.post("/auth/logout")
async def logout(request: Request, response: Response, u=Depends(ANY)):
    token = request.cookies.get(AUTH_COOKIE)
    if token:
        try:
            payload = jwt.decode(token, jwt_secret(), algorithms=[JWT_ALG])
            if payload.get("sid"):
                await db.sessions.update_one(
                    {"id": payload["sid"], "user_id": u["id"]},
                    {"$set": {"revoked": True, "revoked_at": now_iso()}},
                )
        except jwt.InvalidTokenError:
            pass
    clear_auth_cookie(response, request)
    await audit_event("auth.logout", request, u["id"])
    return {"ok": True}


@api.get("/auth/me")
async def me(u=Depends(ANY)):
    return public_user(u)


@api.get("/sync/revision")
async def sync_revision(u=Depends(ANY)):
    counter = await db.counters.find_one({"key": "app_revision"}, NOID)
    return {"revision": counter.get("value", 0) if counter else 0, "session_ends_at": u.get("session_ends_at")}


async def pin_attempt_key(user_id: str) -> str:
    key = f"pin:{user_id}"
    attempt = await db.login_attempts.find_one({"identifier": key})
    if attempt and attempt.get("count", 0) >= 5:
        last = as_utc(attempt.get("last"))
        if not last or last > datetime.now(timezone.utc) - timedelta(minutes=15):
            raise HTTPException(429, "Terlalu banyak percobaan PIN. Coba lagi dalam 15 menit.")
    return key


@api.post("/auth/verify-pin")
async def verify_pin(body: PinIn, request: Request, u=Depends(ANY)):
    enforce_rate_limit(request, "pin-gate", 10, 60)
    if not re.fullmatch(r"[0-9]{6}", body.pin):
        raise HTTPException(400, "PIN harus berisi 6 angka")
    key = await pin_attempt_key(u["id"])
    if not check_pw(body.pin, u.get("pin_hash", "")):
        await db.login_attempts.update_one(
            {"identifier": key},
            {"$inc": {"count": 1}, "$set": {"last": now_iso()}},
            upsert=True,
        )
        await audit_event("auth.verify_pin", request, u["id"], "denied")
        raise HTTPException(401, "PIN salah")
    await db.login_attempts.delete_one({"identifier": key})
    await audit_event("auth.verify_pin", request, u["id"])
    return {"ok": True}


@api.put("/auth/profile")
async def update_profile(body: ProfileIn, request: Request, u=Depends(ANY)):
    upd = {k: v for k, v in body.model_dump().items() if v is not None}
    if "name" in upd:
        if upd["name"] != u.get("name"):
            raise HTTPException(403, "Perubahan nama harus diajukan untuk persetujuan")
        upd.pop("name")
    if "banks" in upd and isinstance(upd["banks"], list):
        upd["banks"] = upd["banks"][:3]
    if "email" in upd:
        upd["email"] = upd["email"].lower()
    if upd.get("photo"):
        upd["photo"] = await store_photo(upd["photo"], "profiles", u["id"])
    await db.users.update_one({"id": u["id"]}, {"$set": upd})
    await audit_event("auth.profile_update", request, u["id"])
    return public_user(await db.users.find_one({"id": u["id"]}))


class IdentityChangeIn(BaseModel):
    name: Optional[str] = Field(default=None, max_length=120)
    username: Optional[str] = Field(default=None, max_length=80)


@api.post("/auth/identity-requests")
async def request_identity_change(body: IdentityChangeIn, request: Request, u=Depends(ANY)):
    changes = {}
    if body.name is not None:
        name = body.name.strip()
        if not name:
            raise HTTPException(400, "Nama tidak boleh kosong")
        if name != u.get("name"):
            changes["name"] = name
    if body.username is not None:
        username = body.username.strip().lower()
        if not username or not re.fullmatch(r"[a-z0-9._-]+", username):
            raise HTTPException(400, "Username tidak valid")
        if username != u.get("username"):
            changes["username"] = username
    if not changes:
        raise HTTPException(400, "Tidak ada perubahan identitas")

    async def transact(session):
        await pos_acquire_lock("identity-user|" + u["id"], session)
        current = await db.users.find_one({"id": u["id"]}, NOID, session=session)
        if not current or any(current.get(k) != u.get(k) for k in changes):
            raise HTTPException(409, "Identitas telah berubah. Muat ulang dan coba lagi")
        if await db.identity_requests.find_one({"user_id": u["id"], "status": "pending"}, NOID, session=session):
            raise HTTPException(409, "Masih ada permintaan identitas yang menunggu")
        if "username" in changes and await db.users.find_one({"username": changes["username"], "id": {"$ne": u["id"]}}, NOID, session=session):
            raise HTTPException(409, "Username sudah digunakan")
        doc = {"id": uid(), "user_id": u["id"], "current": {k: current.get(k) for k in changes},
               "changes": changes, "status": "pending", "created_at": now_iso()}
        await db.identity_requests.insert_one(dict(doc), session=session)
        for role in ("owner", "admin"):
            await db.notifications.insert_one({"id": uid(), "for_role": role, "type": "identity_request",
                "title": "Permintaan perubahan identitas", "body": f"{current.get('name', '')} meminta perubahan identitas.",
                "ref_id": doc["id"], "read": False, "created_at": now_iso()}, session=session)
        await audit_event("identity.request", request, u["id"], detail=f"request={doc['id']}", session=session)
        return doc

    return await pos_run_transaction(transact)


@api.get("/app-version")
async def app_version():
    download_url = os.environ.get("APP_DOWNLOAD_URL", "").strip()
    if download_url and urlsplit(download_url).scheme not in {"http", "https"}:
        logger.error("APP_DOWNLOAD_URL harus menggunakan HTTP atau HTTPS")
        download_url = ""
    return {"version": APP_VERSION, "download_url": download_url or None}


@api.get("/auth/identity-requests/pending")
async def my_pending_identity_request(u=Depends(ANY)):
    return await db.identity_requests.find_one({"user_id": u["id"], "status": "pending"}, NOID)


@api.get("/identity-requests")
async def list_identity_requests(u=Depends(REPORTS)):
    return await db.identity_requests.find({"status": "pending"}, NOID).sort("created_at", 1).to_list(1000)


async def approve_identity_request(request_id: str, request: Request, u: dict):
    from pymongo.errors import DuplicateKeyError

    async def transact(session):
        pending = await db.identity_requests.find_one({"id": request_id, "status": "pending"}, NOID, session=session)
        if not pending:
            raise HTTPException(409, "Permintaan sudah diproses atau tidak ditemukan")
        await pos_acquire_lock("identity-user|" + pending["user_id"], session)
        current = await db.users.find_one({"id": pending["user_id"]}, NOID, session=session)
        if not current or any(current.get(k) != v for k, v in pending["current"].items()):
            raise HTTPException(409, "Identitas pengguna telah berubah; permintaan perlu ditinjau ulang")
        username = pending["changes"].get("username")
        if username and await db.users.find_one({"username": username, "id": {"$ne": pending["user_id"]}}, NOID, session=session):
            raise HTTPException(409, "Username sudah digunakan")
        await db.users.update_one({"id": pending["user_id"]}, {"$set": pending["changes"]}, session=session)
        result = await db.identity_requests.update_one({"id": request_id, "status": "pending"},
            {"$set": {"status": "approved", "approved_by": u["id"], "approved_at": now_iso()}}, session=session)
        if result.modified_count != 1:
            raise HTTPException(409, "Permintaan sudah diproses")
        await db.notifications.insert_one({"id": uid(), "for_user": pending["user_id"], "type": "identity_request",
            "title": "Perubahan identitas disetujui", "body": "Permintaan perubahan identitas Anda telah disetujui.",
            "ref_id": request_id, "read": False, "created_at": now_iso()}, session=session)
        await audit_event("identity.approve", request, u["id"], detail=f"request={request_id}", session=session)
        return {"id": request_id, "status": "approved"}

    try:
        return await pos_run_transaction(transact)
    except DuplicateKeyError as exc:
        raise HTTPException(409, "Username sudah digunakan") from exc


@api.post("/identity-requests/approve-all")
async def approve_all_identity_requests(request: Request, u=Depends(REPORTS)):
    pending = await db.identity_requests.find({"status": "pending"}, {"_id": 0, "id": 1}).sort("created_at", 1).to_list(1000)
    approved, failed = [], []
    for item in pending:
        try:
            approved.append(await approve_identity_request(item["id"], request, u))
        except HTTPException as exc:
            failed.append({"id": item["id"], "detail": exc.detail})
        except Exception:
            logger.exception("Persetujuan identitas gagal untuk %s", item["id"])
            failed.append({"id": item["id"], "detail": "Permintaan gagal diproses. Coba tinjau kembali."})
    return {"approved": approved, "failed": failed}


@api.post("/identity-requests/{request_id}/approve")
async def approve_one_identity_request(request_id: str, request: Request, u=Depends(REPORTS)):
    return await approve_identity_request(request_id, request, u)


@api.put("/auth/password")
async def change_password(body: PasswordIn, request: Request, u=Depends(ANY)):
    if not check_pw(body.old_password, u["password_hash"]):
        raise HTTPException(400, "Old password incorrect")
    await db.users.update_one({"id": u["id"]}, {"$set": {"password_hash": hash_pw(body.new_password)}})
    # Revoke all OTHER sessions; the session performing the change stays valid.
    session_filter = {"user_id": u["id"], "revoked": {"$ne": True}}
    if u.get("session_id"):
        session_filter["id"] = {"$ne": u["session_id"]}
    await db.sessions.update_many(
        session_filter,
        {"$set": {"revoked": True, "revoked_at": now_iso()}},
    )
    await audit_event("auth.password_change", request, u["id"])
    return {"ok": True}


@api.put("/auth/pin")
async def change_pin(body: PinChangeIn, request: Request, u=Depends(ANY)):
    if not re.fullmatch(r"[0-9]{6}", body.new_pin):
        raise HTTPException(400, "PIN harus berisi 6 angka")
    if not check_pw(body.password, u["password_hash"]):
        raise HTTPException(400, "Password incorrect")
    await db.users.update_one({"id": u["id"]}, {"$set": {"pin_hash": hash_pw(body.new_pin)}})
    # Revoke all OTHER sessions; the session performing the change stays valid.
    session_filter = {"user_id": u["id"], "revoked": {"$ne": True}}
    if u.get("session_id"):
        session_filter["id"] = {"$ne": u["session_id"]}
    await db.sessions.update_many(
        session_filter,
        {"$set": {"revoked": True, "revoked_at": now_iso()}},
    )
    await audit_event("auth.pin_change", request, u["id"])
    return {"ok": True}


@api.get("/settings")
async def get_settings(u=Depends(ANY)):
    return u.get("settings", {})


@api.put("/settings")
async def put_settings(body: SettingsIn, u=Depends(ANY)):
    upd = {f"settings.{k}": v for k, v in body.model_dump().items() if v is not None}
    await db.users.update_one({"id": u["id"]}, {"$set": upd})
    return (await db.users.find_one({"id": u["id"]}))["settings"]


@api.get("/users")
async def list_users(role: Optional[str] = None, u=Depends(ANY)):
    if u["role"] == "owner":
        q = {"role": role} if role else {}
        q["pending_approval"] = {"$ne": True}  # ✅ EXCLUDE PENDING USERS
        return await db.users.find(q, {"_id": 0, "password_hash": 0, "pin_hash": 0}).to_list(200)
    if u["role"] == "rider" and role == "owner":
        users = await db.users.find(
            {"role": "owner"},
            {"_id": 0, "id": 1, "name": 1, "whatsapp": 1, "role": 1},
        ).to_list(10)
        return users
    if u["role"] in {"admin", "barteam"} and role == "rider":
        return await db.users.find(
            {"role": "rider", "active": True, "pending_approval": {"$ne": True}},
            {"_id": 0, "id": 1, "name": 1, "role": 1, "photo": 1, "placement": 1},
        ).to_list(200)
    raise HTTPException(403, "Daftar pengguna hanya tersedia untuk Owner")


@api.get("/onboarding/owner")
async def owner_onboarding_status(u=Depends(SUPER)):
    if u.get("settings", {}).get("owner_onboarding_completed"):
        return {"show": False, "rider": None, "stock": None, "verified": True}
    riders = await db.users.find(
        {"role": "rider"},
        {"_id": 0, "id": 1, "name": 1, "active": 1, "created_at": 1},
    ).sort("created_at", 1).to_list(200)
    if not riders:
        return {"show": False, "rider": None, "stock": None, "verified": False}
    rider = riders[0]
    if rider.get("active") is False:
        return {"show": False, "rider": None, "stock": None, "verified": False}
    date = datetime.now(WIB).strftime("%Y-%m-%d")
    stock = await db.rider_stock.find_one(
        {"rider_id": rider["id"], "date": date},
        NOID,
    )
    return {
        "show": not stock or not stock.get("verified_at"),
        "rider": rider,
        "stock": {"id": stock["id"], "total": stock["total"]} if stock else None,
        "verified": bool(stock and stock.get("verified_at")),
    }


@api.post("/users")
async def create_user(body: UserCreateIn, u=Depends(SUPER)):
    username = body.username.strip().lower()
    if body.role not in VALID_ROLES:
        raise HTTPException(400, "Role tidak valid")
    if len(body.pin) != 6 or not body.pin.isdigit():
        raise HTTPException(400, "PIN harus berisi 6 angka")
    if body.photo and (not body.photo.startswith("data:image/") or len(body.photo) > 3_000_000):
        raise HTTPException(400, "Foto harus berupa gambar inline maksimal 2 MB")
    if body.banks and len(body.banks) > 3:
        raise HTTPException(400, "Maksimal tiga rekening bank")
    if await db.users.find_one({"username": username}):
        raise HTTPException(409, "Username sudah digunakan")
    doc = {
        "id": uid(),
        "name": body.name.strip(),
        "username": username,
        "email": (body.email or "").strip().lower(),
        "whatsapp": (body.whatsapp or "").strip(),
        "role": body.role,
        "active": body.active,
        "pending_approval": False,  # ✅ LANGSUNG AKTIF KALAU DIBUAT ADMIN
        "password_hash": hash_pw(body.password or uid()),
        "pin_hash": hash_pw(body.pin),
        "photo": body.photo,
        "banks": body.banks or [],
        "settings": {"theme": "dark", "language": "id", "notifications": True},
        "created_at": now_iso(),
    }
    await db.users.insert_one(doc)
    return public_user(doc)


# ---------- Inventory ----------
def menu_cost(menu: dict, mats: Dict[str, dict]) -> float:
    cost = 0.0
    for r in menu.get("recipe", []):
        m = mats.get(r["material_id"])
        if m and m.get("pack_qty"):
            cost += r["qty"] / m["pack_qty"] * m.get("pack_price", 0)
    return round(cost)


@api.get("/materials")
async def list_materials(u=Depends(ANY)):
    return await db.materials.find({}, NOID).sort("category", 1).to_list(200)


@api.post("/materials")
async def create_material(body: MaterialIn, u=Depends(STAFF)):
    doc = {**body.model_dump(), "id": uid(), "stock": 0, "created_at": now_iso()}
    await db.materials.insert_one(doc)
    doc.pop("_id", None)
    return doc


@api.get("/purchase-orders")
async def list_purchase_orders(u=Depends(STAFF)):
    query = {} if u["role"] in {"owner", "admin"} else {"requested_by": u["id"]}
    return await db.purchase_orders.find(
        query,
        {"_id": 0, "arrival_proof_data": 0, "purchase_proof_data": 0},
    ).sort("created_at", -1).to_list(300)


def purchase_order_items(order: dict) -> list[dict]:
    if order.get("items"):
        return order["items"]
    if order.get("material_id"):
        return [{
            "material_id": order["material_id"],
            "material_name": order.get("material_name", "Bahan"),
            "unit": order.get("unit", ""),
            "qty": order.get("qty", 0),
            "unit_price": 0,
        }]
    return []


async def purchase_order_notification(
    *,
    title: str,
    body: str,
    po_id: str,
    for_role: Optional[str] = None,
    for_user: Optional[str] = None,
):
    notification = {
        "id": uid(),
        "type": "purchase_order",
        "title": title,
        "body": body[:240],
        "ref_id": po_id,
        "read": False,
        "created_at": now_iso(),
    }
    if for_role:
        notification["for_role"] = for_role
    if for_user:
        notification["for_user"] = for_user
    await db.notifications.insert_one(notification)


@api.post("/purchase-orders")
async def create_purchase_order(body: PurchaseOrderIn, u=Depends(STAFF)):
    request_items = list(body.items)
    if not request_items and body.material_id:
        if body.qty is None or body.qty <= 0:
            raise HTTPException(400, "Jumlah pesanan harus lebih dari nol")
        request_items = [PurchaseOrderItemIn(material_id=body.material_id, qty=body.qty)]
    if not request_items:
        raise HTTPException(400, "Tambahkan minimal satu bahan untuk PO")
    material_ids = [item.material_id for item in request_items]
    if len(set(material_ids)) != len(material_ids):
        raise HTTPException(400, "Bahan dalam PO tidak boleh duplikat")
    materials = {
        material["id"]: material
        for material in await db.materials.find({"id": {"$in": material_ids}}, NOID).to_list(200)
    }
    if len(materials) != len(material_ids):
        raise HTTPException(404, "Satu atau lebih bahan tidak ditemukan")
    items = [{
        "material_id": item.material_id,
        "material_name": materials[item.material_id]["name"],
        "unit": materials[item.material_id]["unit"],
        "qty": item.qty,
        "unit_price": item.unit_price,
        "subtotal": round(item.qty * item.unit_price),
    } for item in request_items]
    date = datetime.now(WIB).strftime("%Y-%m-%d")
    serial = await next_document_number("purchase-order", date)
    doc = {
        "id": uid(),
        "po_number": f"PO-{date.replace('-', '')}-{serial:03d}",
        "items": items,
        "total_estimate": sum(item["subtotal"] for item in items),
        "vendor_name": body.vendor_name.strip()[:120],
        "expected_date": body.expected_date,
        "note": body.note.strip()[:500],
        "status": "requested",
        "requested_by": u["id"],
        "requested_by_name": u["name"],
        "created_at": now_iso(),
        "reviewed_by": None,
        "reviewed_at": None,
        "owner_approved_by": None,
        "owner_approved_at": None,
        "decision_note": "",
        "status_notes": [],
        "shipped_at": None,
        "arrived_at": None,
        "arrival_proof": None,
    }
    await db.purchase_orders.insert_one(doc)
    item_count = len(items)
    await purchase_order_notification(
        for_role="admin",
        po_id=doc["id"],
        title=f"Review PO · {doc['po_number']}",
        body=f"{u['name']} mengajukan {item_count} bahan untuk ditinjau.",
    )
    doc.pop("_id", None)
    return doc


@api.post("/purchase-orders/{po_id}/share-intent")
async def record_purchase_order_share(po_id: str, u=Depends(STAFF)):
    query = {"id": po_id}
    if u["role"] == "barteam":
        query["requested_by"] = u["id"]
    order = await db.purchase_orders.find_one(query, NOID)
    if not order:
        raise HTTPException(404, "PO tidak ditemukan")
    await db.po_share_audit.insert_one({
        "id": uid(),
        "po_id": po_id,
        "user_id": u["id"],
        "recipient": "6281283578212",
        "channel": "wa.me",
        "created_at": now_iso(),
    })
    return {"ok": True, "recipient": "6281283578212"}


@api.post("/purchase-orders/{po_id}/purchase")
async def record_purchase(po_id: str, body: Dict[str, Any], u=Depends(REPORTS)):
    po = await db.purchase_orders.find_one({"id": po_id}, NOID)
    if not po:
        raise HTTPException(404, "PO tidak ditemukan")
    if po.get("status") in {"arrived", "rejected", "purchased"}:
        raise HTTPException(409, "PO pada status ini tidak dapat dicatat sebagai pembelian")
    vendor = str(body.get("vendor_name") or po.get("vendor_name") or "").strip()[:120]
    note = str(body.get("note") or "").strip()[:500]
    requested_items = body.get("items") if isinstance(body.get("items"), list) else purchase_order_items(po)
    actual_items_by_material = {}
    material_ids = []
    for item in requested_items:
        if not isinstance(item, dict):
            raise HTTPException(400, "Rincian bahan pembelian harus berupa objek")
        material_id = str(item.get("material_id") or "")
        try:
            price = float(item.get("unit_price") or 0)
            qty = float(item.get("qty") or 0)
        except (TypeError, ValueError) as error:
            raise HTTPException(400, "Jumlah atau harga bahan pembelian tidak valid") from error
        if not material_id or qty <= 0 or price < 0:
            raise HTTPException(400, "Rincian bahan pembelian tidak valid")
        material_ids.append(material_id)
        merged = actual_items_by_material.setdefault(material_id, {"qty": 0, "unit_price": price})
        merged["qty"] += qty
        merged["unit_price"] = price
    materials = {
        material["id"]: material
        for material in await db.materials.find({"id": {"$in": material_ids}}, NOID).to_list(200)
    }
    if len(materials) != len(set(material_ids)):
        raise HTTPException(404, "Satu atau lebih bahan pembelian tidak ditemukan")
    actual_items = []
    for material_id, item in actual_items_by_material.items():
        material = materials[material_id]
        actual_items.append({
            "material_id": material_id,
            "material_name": material["name"],
            "unit": material["unit"],
            "qty": item["qty"],
            "unit_price": item["unit_price"],
            "subtotal": round(item["qty"] * item["unit_price"]),
        })
    proof = body.get("proof")
    if proof:
        validate_expense_proof(proof)
    transition = await db.purchase_orders.update_one({"id": po_id, "status": po.get("status")}, {"$set": {
        "status": "purchased",
        "auto_approved_at_purchase": po.get("status") != "approved",
        "owner_approved_by": po.get("owner_approved_by") or u["name"],
        "owner_approved_at": po.get("owner_approved_at") or now_iso(),
        "purchased_by": u["name"],
        "purchased_at": now_iso(),
        "purchase_vendor": vendor,
        "purchase_note": note,
        "purchase_date": str(body.get("purchase_date") or datetime.now(WIB).strftime("%Y-%m-%d")),
        "purchase_items": actual_items,
        "purchase_proof_data": proof,
    }})
    if not transition.modified_count:
        raise HTTPException(409, "Status PO telah berubah. Muat ulang sebelum mencatat pembelian.")
    for item in actual_items:
        if item["unit_price"] > 0:
            material = materials[item["material_id"]]
            await db.materials.update_one(
                {"id": item["material_id"]},
                {"$set": {"pack_price": item["unit_price"] * material.get("pack_qty", 1)}},
            )
    return await db.purchase_orders.find_one({"id": po_id}, {"_id": 0, "arrival_proof_data": 0, "purchase_proof_data": 0})


@api.get("/purchase-orders/{po_id}/purchase-proof")
async def get_purchase_proof(po_id: str, u=Depends(STAFF)):
    query = {"id": po_id}
    if u["role"] == "barteam":
        query["requested_by"] = u["id"]
    po = await db.purchase_orders.find_one(query, {"_id": 0, "purchase_proof_data": 1})
    if not po or not po.get("purchase_proof_data"):
        raise HTTPException(404, "Bukti pembelian tidak ditemukan")
    content_type, raw = validate_expense_proof(po["purchase_proof_data"])
    return Response(content=raw, media_type=content_type, headers={"Cache-Control": "private, no-store"})


@api.post("/purchase-orders/{po_id}/action/{decision}")
async def decide_purchase_order(
    po_id: str,
    decision: str,
    body: PurchaseOrderDecisionIn,
    u=Depends(STAFF),
):
    if decision not in {"review", "approve", "reject", "ship"}:
        raise HTTPException(400, "Aksi PO tidak valid")
    po = await db.purchase_orders.find_one({"id": po_id}, NOID)
    if not po:
        raise HTTPException(404, "PO tidak ditemukan")
    status = "requested" if po.get("status") == "pending" else po.get("status")
    note = body.note.strip()[:500]
    updates = {}
    stage = decision
    if decision == "review":
        if u["role"] != "admin" or status != "requested":
            raise HTTPException(403, "Hanya Admin dapat meninjau PO yang baru diajukan")
        updates.update({
            "status": "reviewed",
            "reviewed_by": u["name"],
            "reviewed_at": now_iso(),
            "review_note": note,
        })
    elif decision == "approve":
        if u["role"] != "owner" or status != "reviewed":
            raise HTTPException(403, "PO harus ditinjau Admin sebelum disetujui Owner")
        updates.update({
            "status": "approved",
            "owner_approved_by": u["name"],
            "owner_approved_at": now_iso(),
            "approval_note": note,
        })
    elif decision == "ship":
        if u["role"] not in {"owner", "admin"} or status != "approved":
            raise HTTPException(403, "Hanya Owner/Admin dapat mengirim PO yang disetujui")
        updates.update({
            "status": "shipped",
            "shipped_by": u["name"],
            "shipped_at": now_iso(),
            "shipping_note": note,
        })
    else:
        allowed = (u["role"] == "admin" and status == "requested") or (
            u["role"] == "owner" and status == "reviewed"
        )
        if not allowed:
            raise HTTPException(403, "PO tidak dapat ditolak pada tahap ini")
        updates.update({
            "status": "rejected",
            "rejected_by": u["name"],
            "rejected_at": now_iso(),
            "rejection_note": note,
        })
    change = {"$set": updates}
    if note:
        change["$push"] = {
            "status_notes": {
                "stage": stage,
                "note": note,
                "by": u["name"],
                "at": now_iso(),
            }
        }
    transition = await db.purchase_orders.update_one(
        {"id": po_id, "status": po.get("status")},
        change,
    )
    if not transition.modified_count:
        raise HTTPException(409, "Status PO telah berubah. Muat ulang sebelum melanjutkan.")
    updated = await db.purchase_orders.find_one({"id": po_id}, NOID)
    status_label = {
        "reviewed": "ditinjau Admin",
        "approved": "disetujui Owner",
        "shipped": "ditandai dikirim",
        "rejected": "ditolak",
    }[updated["status"]]
    if decision == "review":
        await purchase_order_notification(
            for_role="owner",
            po_id=po_id,
            title=f"Persetujuan Owner · {po.get('po_number', 'PO')}",
            body=f"Admin {u['name']} sudah meninjau PO dan menunggu persetujuan Owner.",
        )
    await purchase_order_notification(
        for_user=po["requested_by"],
        po_id=po_id,
        title=f"PO {status_label} · {updated.get('po_number', 'PO')}",
        body=note or f"PO telah {status_label} oleh {u['name']}.",
    )
    return updated


async def store_purchase_order_proof(data_url: str, user_id: str, po_id: str) -> dict:
    validate_expense_proof(data_url)
    return {
        "arrival_proof": f"/api/purchase-orders/{po_id}/proof",
        "arrival_proof_data": data_url,
    }


@api.post("/purchase-orders/{po_id}/receive")
async def receive_purchase_order(po_id: str, body: PurchaseOrderReceiveIn, u=Depends(STAFF)):
    po = await db.purchase_orders.find_one({"id": po_id}, NOID)
    if not po:
        raise HTTPException(404, "PO tidak ditemukan")
    if po.get("status") not in {"shipped", "purchased"}:
        raise HTTPException(409, "PO harus sudah Dibeli atau Ditandai Dikirim sebelum Barang Datang dicatat")
    proof = await store_purchase_order_proof(body.photo, u["id"], po_id)
    items = po.get("purchase_items") or purchase_order_items(po)
    materials = {
        material["id"]: material
        for material in await db.materials.find(
            {"id": {"$in": [item["material_id"] for item in items]}},
            NOID,
        ).to_list(200)
    }
    if len(materials) != len(items):
        raise HTTPException(404, "Bahan PO tidak lagi tersedia")
    transition = await db.purchase_orders.update_one(
        {"id": po_id, "status": po.get("status")},
        {"$set": {
            **proof,
            "status": "arrived",
            "arrived_at": now_iso(),
            "arrived_by": u["name"],
            "received_note": body.received_note.strip()[:500],
        }},
    )
    if not transition.modified_count:
        raise HTTPException(409, "Barang Datang sudah pernah dicatat")
    for item in items:
        material = materials[item["material_id"]]
        previous = await db.materials.find_one_and_update(
            {"id": material["id"]},
            {"$inc": {"stock": item["qty"]}},
            projection=NOID,
            return_document=ReturnDocument.BEFORE,
        )
        if not previous:
            raise HTTPException(404, "Bahan PO tidak lagi tersedia")
        before = previous.get("stock", 0)
        after = before + item["qty"]
        await db.inventory_tx.insert_one({
            "id": uid(),
            "purchase_order_id": po_id,
            "material_id": material["id"],
            "material_name": material["name"],
            "unit": material["unit"],
            "type": "in",
            "qty": item["qty"],
            "before": before,
            "after": after,
            "cost": round(item.get("unit_price", 0) * item["qty"]),
            "note": f"Barang Datang {po.get('po_number', 'PO')}",
            "date": datetime.now(WIB).strftime("%Y-%m-%d"),
            "time": now_wib(),
            "item_name": material["name"],
            "supplier": po.get("purchase_vendor") or po.get("vendor_name", ""),
            "user": u["name"],
            "created_at": now_iso(),
        })
    await purchase_order_notification(
        for_user=po["requested_by"],
        po_id=po_id,
        title=f"Barang Datang · {po.get('po_number', 'PO')}",
        body=f"{len(items)} bahan telah diterima dan stok pusat diperbarui.",
    )
    return await db.purchase_orders.find_one(
        {"id": po_id},
        {"_id": 0, "arrival_proof_data": 0, "purchase_proof_data": 0},
    )


@api.get("/purchase-orders/{po_id}/proof")
async def get_purchase_order_proof(po_id: str, u=Depends(STAFF)):
    query = {"id": po_id}
    if u["role"] == "barteam":
        query["requested_by"] = u["id"]
    po = await db.purchase_orders.find_one(query, {"_id": 0, "arrival_proof_data": 1})
    if not po or not po.get("arrival_proof_data"):
        raise HTTPException(404, "Bukti Barang Datang tidak ditemukan")
    content_type, raw = validate_expense_proof(po["arrival_proof_data"])
    return Response(
        content=raw,
        media_type=content_type,
        headers={"Cache-Control": "private, no-store"},
    )


@api.post("/broadcast")
async def broadcast_message(body: BroadcastIn, u=Depends(SUPER)):
    roles = [role for role in body.roles if role in VALID_ROLES]
    if not roles or not body.message.strip():
        raise HTTPException(400, "Pilih penerima dan tulis pesan broadcast")
    users = await db.users.find({"role": {"$in": roles}, "active": {"$ne": False}}, NOID).to_list(500)
    if users:
        await db.notifications.insert_many([{
            "id": uid(), "for_user": recipient["id"], "type": "broadcast", "title": "Info dari Owner",
            "body": body.message.strip(), "ref_id": None, "read": False, "created_at": now_iso(),
        } for recipient in users])
    return {"recipients": [{"name": recipient["name"], "whatsapp": recipient.get("whatsapp", "")} for recipient in users]}


@api.get("/payment-accounts")
async def list_payment_accounts(u=Depends(SUPER)):
    return await db.payment_accounts.find({}, NOID).sort("created_at", -1).to_list(50)


@api.get("/payment-accounts/public")
async def list_public_payment_accounts(rider_id: Optional[str] = None, u=Depends(ANY)):
    if u["role"] == "rider":
        rider_id = u["id"]
    query = {"active": True, "qris_photo": {"$nin": [None, ""]}}
    if rider_id:
        query["rider_id"] = rider_id
    return await db.payment_accounts.find(
        query,
        {"_id": 0, "id": 1, "name": 1, "bank_name": 1, "qris_photo": 1},
    ).to_list(20)


@api.post("/payment-accounts")
async def create_payment_account(body: PaymentAccountIn, u=Depends(SUPER)):
    if body.qris_photo and (not body.qris_photo.startswith("data:image/") or len(body.qris_photo) > 3_000_000):
        raise HTTPException(400, "Gambar QRIS harus berupa foto maksimal 2 MB")
    if body.rider_id:
        rider = await db.users.find_one({"id": body.rider_id, "role": "rider", "active": {"$ne": False}}, NOID)
        if not rider:
            raise HTTPException(404, "Rider untuk QRIS tidak ditemukan")
    doc = {**body.model_dump(), "id": uid(), "created_by": u["id"], "created_at": now_iso()}
    if body.qris_photo:
        doc["qris_photo"] = await store_photo(body.qris_photo, "payment_accounts", u["id"])
    await db.payment_accounts.insert_one(doc)
    doc.pop("_id", None)
    return doc


@api.put("/payment-accounts/{account_id}")
async def update_payment_account(account_id: str, body: PaymentAccountUpdateIn, u=Depends(SUPER)):
    current = await db.payment_accounts.find_one({"id": account_id}, NOID)
    if not current:
        raise HTTPException(404, "Akun pembayaran tidak ditemukan")
    if body.qris_photo and (not body.qris_photo.startswith("data:image/") or len(body.qris_photo) > 3_000_000):
        raise HTTPException(400, "Gambar QRIS harus berupa foto maksimal 2 MB")
    update = body.model_dump()
    if body.qris_photo and body.qris_photo != current.get("qris_photo"):
        update["qris_photo"] = await store_photo(body.qris_photo, "payment_accounts", u["id"])
    await db.payment_accounts.update_one({"id": account_id}, {"$set": update})
    return await db.payment_accounts.find_one({"id": account_id}, NOID)


@api.delete("/payment-accounts/{account_id}")
async def delete_payment_account(account_id: str, u=Depends(SUPER)):
    result = await db.payment_accounts.delete_one({"id": account_id})
    if not result.deleted_count:
        raise HTTPException(404, "Akun pembayaran tidak ditemukan")
    return {"ok": True}


@api.put("/materials/{mid}")
async def update_material(mid: str, body: MaterialIn, u=Depends(STAFF)):
    await db.materials.update_one({"id": mid}, {"$set": body.model_dump()})
    return await db.materials.find_one({"id": mid}, NOID)


@api.get("/inventory/tx")
async def list_inv_tx(start: Optional[str] = None, end: Optional[str] = None, u=Depends(ANY)):
    q = {}
    if start and end:
        q["date"] = {"$gte": start, "$lte": end}
    return await db.inventory_tx.find(q, NOID).sort("created_at", -1).to_list(500)


@api.post("/inventory/tx")
async def create_inv_tx(body: InvTxIn, u=Depends(STAFF)):
    if body.type not in {"in", "out", "opname"}:
        raise HTTPException(400, "Tipe transaksi inventaris tidak valid")
    if body.type in {"in", "out"} and body.qty <= 0:
        raise HTTPException(400, "Jumlah harus lebih dari nol")

    async def transact(session):
        await pos_acquire_lock("inventory|" + body.material_id, session)
        await pos_acquire_lock("inventory-tx|" + body.date, session)
        query = {"id": body.material_id}

        if body.type == "out":
            query["stock"] = {"$gte": body.qty}
            update = {"$inc": {"stock": -body.qty}}
        elif body.type == "in":
            update = {"$inc": {"stock": body.qty}}
        else:
            update = {"$set": {"stock": body.qty}}

        previous = await db.materials.find_one_and_update(
            query,
            update,
            projection=NOID,
            return_document=ReturnDocument.BEFORE,
            session=session,
        )
        if not previous:
            material = await db.materials.find_one(
                {"id": body.material_id}, NOID, session=session
            )
            if not material:
                raise HTTPException(404, "Material tidak ditemukan")
            raise HTTPException(
                400,
                f"Stok {material['name']} tidak cukup "
                f"(tersedia {material.get('stock', 0)}, butuh {body.qty})",
            )

        before = previous.get("stock", 0)
        if body.type == "in":
            after = before + body.qty
            pack_qty = previous.get("pack_qty", 0)
            cost = (
                body.qty / pack_qty * previous.get("pack_price", 0)
                if pack_qty else 0
            )
        elif body.type == "out":
            after = before - body.qty
            cost = 0
        else:
            after = body.qty
            cost = 0

        doc = {
            "id": uid(),
            "material_id": previous["id"],
            "material_name": previous["name"],
            "unit": previous["unit"],
            "type": body.type,
            "qty": body.qty,
            "before": before,
            "after": after,
            "cost": round(cost),
            "note": body.note,
            "date": body.date,
            "time": now_wib(),
            "item_name": body.item_name,
            "supplier": body.supplier,
            "user": u["name"],
            "created_at": now_iso(),
        }
        await db.inventory_tx.insert_one(doc, session=session)
        doc.pop("_id", None)
        return doc

    doc = await pos_run_transaction(transact)
    await gs_sync("inventory", doc)
    return doc


# ---------- Menus & Menu stock ----------
async def menus_full():
    mats = {m["id"]: m for m in await db.materials.find({}, NOID).to_list(200)}
    menus = await db.menus.find({"active": {"$ne": False}}, NOID).sort("order", 1).to_list(100)
    for mn in menus:
        mn["cost"] = menu_cost(mn, mats)
        mn["margin"] = mn["price"] - mn["cost"]
        for r in mn["recipe"]:
            mt = mats.get(r["material_id"], {})
            r["name"] = mt.get("name")
            r["unit"] = mt.get("unit")
    return menus


@api.get("/menus")
async def list_menus(u=Depends(ANY)):
    return await menus_full()


class BundlingIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    components: Dict[str, int] = Field(min_length=1)
    price: int = Field(ge=0)
    active: bool = True

    @field_validator("name")
    @classmethod
    def valid_name(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Nama bundling wajib diisi")
        return value

    @field_validator("components")
    @classmethod
    def valid_components(cls, value):
        if any(not key.strip() or qty <= 0 for key, qty in value.items()):
            raise ValueError("Komponen dan jumlah harus valid")
        return dict(sorted(value.items()))


@api.get("/bundlings")
async def list_bundlings(u=Depends(SUPER)):
    return await db.bundlings.find({}, NOID).sort("created_at", 1).to_list(1000)


async def validate_bundling_components(components):
    menus = await db.menus.find({"id": {"$in": list(components)}, "active": {"$ne": False}}, NOID).to_list(len(components))
    if len(menus) != len(components):
        raise HTTPException(400, "Komponen harus berupa menu aktif")


@api.get("/bundlings/active")
async def active_bundlings(u=Depends(ANY)):
    return await db.bundlings.find({"active": True}, NOID).sort("created_at", 1).to_list(1000)


@api.post("/bundlings")
async def create_bundling(body: BundlingIn, u=Depends(SUPER)):
    await validate_bundling_components(body.components)
    doc = {**body.model_dump(), "id": uid(), "created_at": now_iso()}
    await db.bundlings.insert_one(doc)
    doc.pop("_id", None)
    return doc


@api.put("/bundlings/{bundle_id}")
async def update_bundling(bundle_id: str, body: BundlingIn, u=Depends(SUPER)):
    await validate_bundling_components(body.components)
    result = await db.bundlings.update_one({"id": bundle_id}, {"$set": body.model_dump()})
    if not result.matched_count:
        raise HTTPException(404, "Bundling tidak ditemukan")
    return await db.bundlings.find_one({"id": bundle_id}, NOID)


async def validate_menu_recipe(recipe):
    ids = [item.material_id for item in recipe]
    if len(ids) != len(set(ids)):
        raise HTTPException(400, "Bahan resep tidak boleh duplikat")
    if ids:
        materials = await db.materials.find({"id": {"$in": ids}}, {"_id": 0, "id": 1}).to_list(len(ids))
        if len(materials) != len(ids):
            raise HTTPException(400, "Bahan resep tidak ditemukan")


@api.post("/menus")
async def create_menu(body: MenuIn, u=Depends(roles("owner", "admin"))):
    await validate_menu_recipe(body.recipe)
    cnt = await db.menus.count_documents({})
    doc = {**body.model_dump(), "id": uid(), "stock": 0, "active": True, "created_at": now_iso()}
    doc["order"] = body.order or cnt + 1
    await db.menus.insert_one(doc)
    doc.pop("_id", None)
    return doc


@api.put("/menus/{mid}")
async def update_menu(mid: str, body: MenuIn, u=Depends(roles("owner", "admin"))):
    await validate_menu_recipe(body.recipe)
    upd = {k: v for k, v in body.model_dump().items() if v is not None}
    if upd.get("photo"):
        upd["photo"] = await store_photo(upd["photo"], "menus", u["id"])
    result = await db.menus.update_one({"id": mid}, {"$set": upd})
    if not result.matched_count:
        raise HTTPException(404, "Menu tidak ditemukan")
    return await db.menus.find_one({"id": mid}, NOID)


@api.delete("/menus/{mid}")
async def delete_menu(mid: str, u=Depends(SUPER)):
    await db.menus.update_one({"id": mid}, {"$set": {"active": False}})
    return {"ok": True}


@api.post("/menu-stock/produce")
async def produce(body: ProduceIn, u=Depends(STAFF)):
    if body.type not in {"produce", "adjust"}:
        raise HTTPException(400, "Tipe transaksi stok menu tidak valid")
    if body.type == "produce" and body.qty <= 0:
        raise HTTPException(400, "Jumlah produksi harus lebih dari nol")
    if body.type == "adjust" and body.qty < 0:
        raise HTTPException(400, "Stok hasil opname tidak boleh negatif")
    async def transact(session):
        await pos_acquire_lock("produce|" + body.menu_id, session)
        await pos_acquire_lock("inventory-tx|" + body.date, session)
        mn = await db.menus.find_one({"id": body.menu_id}, NOID, session=session)
        if not mn:
            raise HTTPException(404, "Menu not found")
        if body.type == "produce":
            mats = {m["id"]: m async for m in db.materials.find({}, NOID, session=session)}
            usage = []
            for r in mn["recipe"]:
                mt = mats.get(r["material_id"])
                if not mt:
                    raise HTTPException(400, f"Bahan resep {r['material_id']} tidak ditemukan")
                usage.append((mt, r["qty"] * body.qty))
            for mt, used in usage:
                if mt.get("stock", 0) < used:
                    raise HTTPException(
                        400,
                        f"Bahan {mt['name']} tidak cukup untuk produksi {body.qty} "
                        f"(tersedia {mt.get('stock', 0)}{mt['unit']}, butuh {used}{mt['unit']})",
                    )
            for mt, used in usage:
                prev_m = await db.materials.find_one_and_update(
                    {"id": mt["id"], "stock": {"$gte": used}},
                    {"$inc": {"stock": -used}},
                    projection=NOID,
                    return_document=ReturnDocument.BEFORE,
                    session=session,
                )
                if not prev_m:
                    raise HTTPException(
                        400,
                        f"Bahan {mt['name']} baru saja dipakai proses lain. Muat ulang dan coba lagi.",
                    )
                await db.inventory_tx.insert_one({"id": uid(), "material_id": mt["id"], "material_name": mt["name"], "unit": mt["unit"], "type": "out", "qty": used,
                                                  "before": prev_m["stock"], "after": prev_m["stock"] - used, "cost": 0, "note": f"Production {mn['name']} x{body.qty}",
                                                  "date": body.date, "user": u["name"], "created_at": now_iso()}, session=session)
        menu_update = {"$inc": {"stock": body.qty}} if body.type == "produce" else {"$set": {"stock": body.qty}}
        previous = await db.menus.find_one_and_update(
            {"id": mn["id"]}, menu_update, projection=NOID, return_document=ReturnDocument.BEFORE, session=session
        )
        if not previous:
            raise HTTPException(404, "Menu not found")
        before = previous.get("stock", 0)
        new_stock = before + body.qty if body.type == "produce" else body.qty
        doc = {"id": uid(), "menu_id": mn["id"], "menu_name": mn["name"], "type": body.type, "qty": body.qty, "before": before, "after": new_stock,
               "note": body.note, "date": body.date, "user": u["name"], "created_at": now_iso()}
        await db.menu_stock_tx.insert_one(doc, session=session)
        doc.pop("_id", None)
        return doc

    return await pos_run_transaction(transact)


@api.get("/menu-stock/tx")
async def menu_stock_tx(u=Depends(ANY)):
    return await db.menu_stock_tx.find({}, NOID).sort("created_at", -1).to_list(300)


# ---------- Attendance ----------
async def verify_attendance_pin(body: AttendanceIn, request: Request):
    enforce_rate_limit(request, "attendance-pin", 10, 60)
    key = await pin_attempt_key(body.rider_id)
    rider = await db.users.find_one(
        {"id": body.rider_id, "role": "rider", "active": {"$ne": False}, "pending_approval": {"$ne": True}}
    )
    if not rider or not re.fullmatch(r"[0-9]{6}", body.pin) or not check_pw(body.pin, rider.get("pin_hash", "")):
        await db.login_attempts.update_one({"identifier": key}, {"$inc": {"count": 1}, "$set": {"last": now_iso()}}, upsert=True)
        raise HTTPException(401, "PIN Rider salah atau akun tidak aktif")
    await db.login_attempts.delete_one({"identifier": key})
    return rider


@api.get("/attendance")
async def list_attendance(start: Optional[str] = None, end: Optional[str] = None, rider_id: Optional[str] = None, u=Depends(ANY)):
    if u["role"] == "rider":
        if rider_id and rider_id != u["id"]:
            raise HTTPException(403, "Rider hanya dapat melihat absensinya sendiri")
        rider_id = u["id"]
    q = {}
    if start or end:
        q["date"] = {}
        if start:
            q["date"]["$gte"] = start
        if end:
            q["date"]["$lte"] = end
    if rider_id:
        q["rider_id"] = rider_id
    return await db.attendance.find(q, NOID).sort("date", -1).to_list(500)


@api.post("/attendance/checkin")
async def checkin(body: AttendanceIn, request: Request, u=Depends(ANY)):
    if u["role"] == "rider" and body.rider_id != u["id"]:
        raise HTTPException(403, "Rider hanya dapat mencatat absensinya sendiri")
    rider = await verify_attendance_pin(body, request)
    photo_url = await store_photo(body.photo, "attendance", rider["id"])
    doc = {"id": uid(), "rider_id": rider["id"], "rider_name": rider["name"], "date": body.date, "checkin_at": now_iso(), "checkin_time": now_wib(), "checkin_photo": photo_url,
           "checkout_at": None, "checkout_time": None, "checkout_photo": None, "lat": body.lat, "lng": body.lng}

    async def transact(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        await assert_payroll_open(body.rider_id, body.date, session)
        if await db.attendance.find_one({"rider_id": body.rider_id, "date": body.date}, session=session):
            raise HTTPException(409, "Absen masuk hari ini sudah tercatat")
        await db.attendance.insert_one(dict(doc), session=session)
        if body.lat is not None:
            await db.gps.update_one({"rider_id": rider["id"]}, {"$set": {"rider_id": rider["id"], "lat": body.lat, "lng": body.lng, "updated_at": now_iso()}}, upsert=True, session=session)

    await pos_run_transaction(transact)
    await gs_sync("attendance", {**doc, "event": "checkin"}, body.photo, f"checkin_{rider['name']}_{body.date}.jpg")
    return doc


@api.post("/attendance/checkout")
async def checkout(body: AttendanceIn, request: Request, u=Depends(ANY)):
    if u["role"] == "rider" and body.rider_id != u["id"]:
        raise HTTPException(403, "Rider hanya dapat mencatat absensinya sendiri")
    rider = await verify_attendance_pin(body, request)
    photo_url = await store_photo(body.photo, "attendance", rider["id"])

    async def transact(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        await assert_payroll_open(body.rider_id, body.date, session)
        att = await db.attendance.find_one({"rider_id": body.rider_id, "date": body.date}, NOID, session=session)
        if not att:
            raise HTTPException(404, "Absen masuk hari ini belum ditemukan")
        if att.get("checkout_at"):
            raise HTTPException(409, "Absen pulang hari ini sudah tercatat")
        changes = {"checkout_at": now_iso(), "checkout_time": now_wib(), "checkout_photo": photo_url}
        await db.attendance.update_one({"id": att["id"]}, {"$set": changes}, session=session)
        return {**att, **changes}

    doc = await pos_run_transaction(transact)
    await gs_sync("attendance", {**doc, "event": "checkout"}, body.photo, f"checkout_{rider['name']}_{body.date}.jpg")
    return doc


# ---------- Rider stock ----------
@api.get("/rider-stock")
async def get_rider_stock(rider_id: str, date: str, u=Depends(ANY)):
    if u["role"] == "rider" and rider_id != u["id"]:
        raise HTTPException(403, "Rider hanya dapat melihat stock miliknya")
    return await db.rider_stock.find_one({"rider_id": rider_id, "date": date}, NOID)


@api.get("/rider-stock/history")
async def rider_stock_history(start: str, end: str, rider_id: Optional[str] = None, u=Depends(ANY)):
    if u["role"] == "rider":
        rider_id = u["id"]
    q = {"date": {"$gte": start, "$lte": end}}
    if rider_id:
        q["rider_id"] = rider_id
    return await db.rider_stock.find(q, NOID).sort("date", -1).to_list(300)


@api.post("/rider-stock")
async def save_rider_stock(body: RiderStockIn, u=Depends(STAFF)):
    rider = await db.users.find_one(
        {"id": body.rider_id, "role": "rider", "active": {"$ne": False}},
        NOID,
    )
    if not rider:
        raise HTTPException(404, "Rider not found")
    uploaded_photo = await store_photo(body.photo, "rider_stock", rider["id"]) if body.photo else None
    key = {"rider_id": body.rider_id, "date": body.date}

    async def allocate(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        await assert_payroll_open(body.rider_id, body.date, session)
        await db.operational_locks.update_one(
            {"_id": body.rider_id + "|" + body.date}, {"$inc": {"version": 1}},
            upsert=True, session=session,
        )
        prev = await db.rider_stock.find_one(key, NOID, session=session)
        photo = uploaded_photo or (prev or {}).get("photo")
        if not photo:
            raise HTTPException(400, "Photo evidence is required")
        if await db.eod.find_one(key, {"_id": 1}, session=session):
            raise HTTPException(409, "Stock tidak dapat diubah setelah tutup hari")
        if await db.sales.find_one(key, {"_id": 1}, session=session):
            raise HTTPException(409, "Stock tidak dapat diubah setelah penjualan")

        prev_items = (prev or {}).get("items", {})
        menus = {m["id"]: m for m in await db.menus.find({}, NOID, session=session).to_list(None)}
        for mid in sorted(set(prev_items) | set(body.items)):
            if mid not in menus:
                raise HTTPException(404, "Menu stock tidak ditemukan")
            delta = body.items.get(mid, 0) - prev_items.get(mid, 0)
            if delta > 0:
                updated = await db.menus.find_one_and_update(
                    {"id": mid, "stock": {"$gte": delta}}, {"$inc": {"stock": -delta}},
                    projection=NOID, return_document=ReturnDocument.BEFORE, session=session,
                )
                if not updated:
                    current = await db.menus.find_one({"id": mid}, NOID, session=session)
                    available = (current or {}).get("stock", 0)
                    raise HTTPException(400, f"Stock central {menus[mid]['name']} tidak mencukupi "
                                        f"(tersedia {available}, butuh {delta})")
            elif delta < 0:
                await db.menus.update_one({"id": mid}, {"$inc": {"stock": -delta}}, session=session)

        doc = {"id": prev["id"] if prev else uid(), "rider_id": rider["id"], "rider_name": rider["name"], "pic_id": u["id"], "pic_name": u["name"], "date": body.date,
               "time": now_wib(), "items": body.items, "detail": {menus[k]["name"]: v for k, v in body.items.items()}, "total": sum(body.items.values()), "photo": photo,
               "motivation": "🔥 Keep up the sales! 🚀☕", "created_by": u["name"], "updated_at": now_iso(),
               "verified_at": None, "verified_by": None, "verified_by_name": None, "verification_photo": None}
        await db.rider_stock.update_one(key, {"$set": doc}, upsert=True, session=session)
        return doc

    doc = await pos_run_transaction(allocate)
    await gs_sync("rider_stock", doc, body.photo, f"stock_{rider['name']}_{body.date}.jpg")
    return doc


@api.post("/rider-stock/{stock_id}/verify")
async def verify_rider_stock(stock_id: str, body: RiderStockVerifyIn, u=Depends(ANY)):
    if u["role"] != "rider":
        raise HTTPException(403, "Pengambilan hanya dapat diverifikasi Rider")
    stock = await db.rider_stock.find_one({"id": stock_id, "rider_id": u["id"]}, NOID)
    if not stock:
        raise HTTPException(404, "Stock awal tidak ditemukan")
    if not body.photo.startswith("data:image/") or len(body.photo) > 3_000_000:
        raise HTTPException(400, "Foto verifikasi harus berupa gambar maksimal 2 MB")
    if stock.get("verified_at"):
        return stock

    lock_id = u["id"] + "|" + stock["date"]
    lock = await db.operational_locks.find_one({"_id": lock_id})
    version = (lock or {}).get("version", 0)
    # Re-read after the version so any intervening allocation invalidates the photo.
    stock = await db.rider_stock.find_one({"id": stock_id, "rider_id": u["id"], "date": stock["date"]}, NOID)
    if not stock:
        raise HTTPException(404, "Stock awal tidak ditemukan")
    if stock.get("verified_at"):
        return stock
    verification_photo = await store_photo(body.photo, "rider_stock_verification", u["id"])

    async def verify(session):
        await pos_acquire_lock("payroll|" + u["id"], session)
        await assert_payroll_open(u["id"], stock["date"], session)
        previous_lock = await db.operational_locks.find_one_and_update(
            {"_id": lock_id}, {"$inc": {"version": 1}}, upsert=True,
            return_document=ReturnDocument.BEFORE, session=session,
        )
        current = await db.rider_stock.find_one(
            {"id": stock_id, "rider_id": u["id"], "date": stock["date"]}, NOID, session=session,
        )
        if not current:
            raise HTTPException(404, "Stock awal tidak ditemukan")
        if current.get("verified_at"):
            return current
        if (previous_lock or {}).get("version", 0) != version or current != stock:
            raise HTTPException(409, "Stock berubah. Periksa kembali sebelum verifikasi")
        verification = {
            "verified_at": now_iso(), "verified_by": u["id"],
            "verified_by_name": u["name"], "verification_photo": verification_photo,
        }
        await db.rider_stock.update_one(
            {"id": stock_id, "rider_id": u["id"], "date": stock["date"]},
            {"$set": verification}, session=session,
        )
        first_rider = await db.users.find_one(
            {"role": "rider"}, NOID, sort=[("created_at", 1)], session=session,
        )
        if first_rider and first_rider["id"] == current["rider_id"]:
            await db.users.update_many(
                {"role": "owner"},
                {"$set": {"settings.owner_onboarding_completed": True}}, session=session,
            )
        return {**current, **verification}

    return await pos_run_transaction(verify)


# ---------- POS / Sales ----------
class PosLockRace(Exception):
    pass


async def pos_acquire_lock(lock_id, session):
    from pymongo.errors import DuplicateKeyError
    try:
        await db.operational_locks.update_one(
            {"_id": lock_id}, {"$inc": {"version": 1}}, upsert=True, session=session)
    except DuplicateKeyError as exc:
        raise PosLockRace() from exc


async def assert_payroll_open(rider_id: str, date: str, session):
    ledger = await db.payroll_ledgers.find_one({"_id": rider_id}, session=session)
    if ledger and any(week.get("week_end", "") >= date for week in ledger.get("weeks", [])):
        raise HTTPException(409, "Payroll untuk tanggal ini atau sesudahnya sudah dikonfirmasi")


async def pos_run_transaction(callback):
    import asyncio
    from pymongo.errors import PyMongoError

    for attempt in range(5):
        try:
            async with await client.start_session() as session:
                return await session.with_transaction(callback)
        except (PosLockRace, PyMongoError) as exc:
            if isinstance(exc, PyMongoError) and (
                not exc.has_error_label("TransientTransactionError")
                or exc.has_error_label("UnknownTransactionCommitResult")
            ):
                raise
            if attempt == 4:
                raise HTTPException(503, "Operasi sedang sibuk. Coba lagi.") from exc
            await asyncio.sleep(min(0.01 * (2 ** attempt), 0.08))


def sale_payment_breakdown(sale: dict) -> Dict[str, float]:
    parts = sale.get("payment_parts") or []
    if parts:
        return {
            "cash": sum(float(part.get("amount", 0)) for part in parts if part.get("method") == "cash"),
            "qris": sum(float(part.get("amount", 0)) for part in parts if part.get("method") == "qris"),
        }
    return {
        "cash": float(sale.get("total", 0)) if sale.get("payment_method") == "cash" else 0,
        "qris": float(sale.get("total", 0)) if sale.get("payment_method") == "qris" else 0,
    }


async def pos_stock(rider_id: str, date: str, session=None):
    rs = await db.rider_stock.find_one({"rider_id": rider_id, "date": date}, NOID, session=session)
    initial = rs["items"] if rs and rs.get("verified_at") else {}
    sold: Dict[str, int] = {}
    historical = {}
    async for s in db.sales.find({"rider_id": rider_id, "date": date}, NOID, session=session):
        for it in s["items"]:
            components = it.get("components") or {it["menu_id"]: it["qty"]}
            for mid, q in components.items():
                sold[mid] = sold.get(mid, 0) + q
            if not it.get("components") and it.get("menu_id"):
                entry = historical.setdefault(it["menu_id"], {"names": set(), "prices": set()})
                if it.get("name"):
                    entry["names"].add(it["name"])
                if it.get("price") is not None:
                    entry["prices"].add(it["price"])
    mats = {m["id"]: m async for m in db.materials.find({}, NOID, session=session)}
    relevant = set(initial) | set(sold)
    menus = [m async for m in db.menus.find(
        {"$or": [{"active": {"$ne": False}}, {"id": {"$in": list(relevant)}}]},
        NOID, session=session).sort("order", 1)]
    found = {m["id"] for m in menus}
    for mid in sorted(relevant - found):
        history = historical.get(mid, {})
        names, prices = history.get("names", set()), history.get("prices", set())
        menus.append({"id": mid, "name": next(iter(names)) if len(names) == 1 else mid,
                      "price": next(iter(prices)) if len(prices) == 1 else None, "order": 0})
    out = []
    for m in menus:
        out.append({"menu_id": m["id"], "name": m["name"], "price": m.get("price"), "photo": m.get("photo"), "order": m.get("order", 0), "cost": menu_cost(m, mats),
                    "initial": initial.get(m["id"], 0), "sold": sold.get(m["id"], 0), "remaining": initial.get(m["id"], 0) - sold.get(m["id"], 0)})
    closed = await db.eod.find_one({"rider_id": rider_id, "date": date}, NOID, session=session)
    deposited = await db.deposits.find_one({"rider_id": rider_id, "date": date}, {"_id": 0, "id": 1}, session=session)
    bundles = await db.bundlings.find({"active": True}, NOID, session=session).sort("created_at", 1).to_list(1000)
    return {"has_stock": bool(rs and rs.get("verified_at")), "pending_stock": bool(rs and not rs.get("verified_at")), "closed": bool(closed), "deposited": bool(deposited), "items": out, "bundles": bundles}


@api.get("/pos/stock")
async def get_pos_stock(rider_id: str, date: str, u=Depends(ANY)):
    if u["role"] == "rider" and rider_id != u["id"]:
        raise HTTPException(403, "Rider hanya dapat melihat stock POS miliknya")
    return await pos_stock(rider_id, date)


@api.get("/rider-stock/remaining")
async def rider_stock_remaining(
    date: Optional[str] = None,
    start: Optional[str] = None,
    end: Optional[str] = None,
    rider_id: Optional[str] = None,
    u=Depends(ANY),
):
    if u["role"] == "rider":
        rider_id = u["id"]
    if not date and not (start and end):
        raise HTTPException(400, "Pilih tanggal atau rentang tanggal")
    query = {"date": date} if date else {"date": {"$gte": start, "$lte": end}}
    if rider_id:
        query["rider_id"] = rider_id
    stocks = await db.rider_stock.find(query, NOID).sort([("date", -1), ("rider_name", 1)]).to_list(500)
    rows = []
    for stock in stocks:
        current = await pos_stock(stock["rider_id"], stock["date"])
        rows.append({
            "stock_id": stock["id"],
            "rider_id": stock["rider_id"],
            "rider_name": stock["rider_name"],
            "date": stock["date"],
            "pic_name": stock.get("pic_name"),
            "photo": stock.get("photo"),
            "verified_at": stock.get("verified_at"),
            "pending": not bool(stock.get("verified_at")),
            "verified_by_name": stock.get("verified_by_name"),
            "verification_photo": stock.get("verification_photo"),
            "items": current["items"],
            "initial_total": stock.get("total", 0),
            "remaining_total": stock.get("total", 0) if not stock.get("verified_at") else sum(item["remaining"] for item in current["items"]),
            "sold_total": sum(item["sold"] for item in current["items"]),
            "difference_total": stock.get("total", 0) - sum(item["sold"] for item in current["items"]) - (stock.get("total", 0) if not stock.get("verified_at") else sum(item["remaining"] for item in current["items"])),
        })
    return rows


@api.post("/sales")
async def create_sale(body: SaleIn, u=Depends(ANY)):
    if u["role"] == "rider" and body.rider_id != u["id"]:
        raise HTTPException(403, "Riders can only sell for themselves")
    import hashlib
    from pymongo.errors import DuplicateKeyError

    fingerprint = hashlib.sha256(json.dumps(
        body.model_dump(exclude={"client_id"}), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()

    def retry_result(existing):
        if existing.get("payload_fingerprint") != fingerprint:
            raise HTTPException(409, "ID transaksi telah digunakan untuk transaksi lain atau tidak dapat diverifikasi")
        return existing

    async def transact(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        await pos_acquire_lock(body.rider_id + "|" + body.date, session)
        if body.client_id:
            existing = await db.sales.find_one({"client_id": body.client_id}, NOID, session=session)
            if existing:
                return retry_result(existing), False
        await assert_payroll_open(body.rider_id, body.date, session)
        st = await pos_stock(body.rider_id, body.date, session=session)
        if not st["has_stock"]:
            raise HTTPException(400, "No initial stock for today")
        if st["closed"] or st["deposited"]:
            raise HTTPException(400, "Sales are closed for today (EOD/deposit done)")
        stock = {i["menu_id"]: i for i in st["items"]}
        need: Dict[str, int] = {}
        items, total = [], 0
        for it in body.items:
            if it.bundle_id:
                if it.bundle is not None or it.menu_id is not None:
                    raise HTTPException(400, "Item bundling tidak valid")
                b = await db.bundlings.find_one({"id": it.bundle_id, "active": True}, NOID, session=session)
                if not b:
                    raise HTTPException(400, "Bundling tidak tersedia atau tidak aktif")
                expected = {mid: qty * it.qty for mid, qty in b["components"].items()}
                if it.components != expected or any(mid not in stock for mid in expected):
                    raise HTTPException(400, "Komponen bundling berubah atau tidak valid. Muat ulang POS.")
                if it.bundle_price is None or it.bundle_price != b["price"]:
                    raise HTTPException(400, "Harga bundling berubah. Hapus paket dari keranjang dan tambahkan kembali.")
                for mid, q in expected.items():
                    need[mid] = need.get(mid, 0) + q
                sub = b["price"] * it.qty
                items.append({"menu_id": None, "bundle": it.bundle_id, "name": b["name"], "qty": it.qty, "price": b["price"], "subtotal": sub,
                              "components": expected, "component_names": {stock[m]["name"]: q for m, q in expected.items()}})
            elif it.bundle is not None:
                raise HTTPException(400, "Paket bundling lama tidak lagi tersedia. Muat ulang POS.")
            else:
                s = stock.get(it.menu_id)
                if not s:
                    raise HTTPException(404, "Menu not found")
                need[it.menu_id] = need.get(it.menu_id, 0) + it.qty
                sub = s["price"] * it.qty
                items.append({"menu_id": it.menu_id, "name": s["name"], "qty": it.qty, "price": s["price"], "subtotal": sub})
            total += sub
        if total <= 0:
            raise HTTPException(400, "Pesanan harus memiliki total positif")
        for mid, q in need.items():
            if stock[mid]["remaining"] < q:
                raise HTTPException(400, f"Insufficient stock for {stock[mid]['name']} (remaining {stock[mid]['remaining']})")
        if body.order_type not in {"dine_in", "takeaway", "online"}:
            raise HTTPException(400, "Tipe pesanan tidak valid")
        if body.order_type == "dine_in" and not body.table_number.strip():
            raise HTTPException(400, "Nomor meja wajib dipilih untuk Dine In")

        allowed_payment_methods = {"cash", "qris"}
        payment_parts = [
            {"method": part.method, "amount": round(float(part.amount), 2)}
            for part in body.payment_parts
        ]
        if payment_parts:
            if any(part["method"] not in allowed_payment_methods or part["amount"] <= 0 for part in payment_parts):
                raise HTTPException(400, "Rincian pembayaran tidak valid")
            if round(sum(part["amount"] for part in payment_parts), 2) != round(total, 2):
                raise HTTPException(400, "Total pembayaran harus sama dengan total pesanan")
            payment_method = "split" if len(payment_parts) > 1 else payment_parts[0]["method"]
        else:
            if body.payment_method not in allowed_payment_methods:
                raise HTTPException(400, "Metode pembayaran tidak valid")
            payment_method = body.payment_method
            payment_parts = [{"method": payment_method, "amount": total}]

        cash_part = sum(part["amount"] for part in payment_parts if part["method"] == "cash")
        if cash_part and body.cash_received < cash_part:
            raise HTTPException(400, "Nominal tunai kurang dari total pembayaran tunai")

        await pos_acquire_lock("sale-counter|" + body.date, session)
        counters = await db.counters.find({"key": f"sale:{body.date}"}, {"_id": 1}, session=session).limit(2).to_list(2)
        if len(counters) > 1:
            raise HTTPException(503, "Nomor transaksi perlu direkonsiliasi sebelum penjualan dilanjutkan")
        counter = await db.counters.find_one_and_update(
            {"key": f"sale:{body.date}"}, {"$inc": {"value": 1}}, upsert=True,
            return_document=ReturnDocument.AFTER, projection=NOID, session=session)
        serial = counter["value"]
        receipt_no = f"S4-{body.date.replace('-', '')}-{serial:04d}"
        rider = await db.users.find_one({"id": body.rider_id}, NOID, session=session)
        cash_received = body.cash_received if cash_part else 0
        doc = {"id": uid(), "client_id": body.client_id or uid(), "receipt_no": receipt_no, "rider_id": body.rider_id, "rider_name": rider["name"] if rider else "", "date": body.date, "time": now_wib(),
               "customer_name": body.customer_name, "customer_phone": body.customer_phone, "items": items, "total": total, "cups": sum(need.values()),
               "payment_method": payment_method, "payment_parts": payment_parts,
               "cash_received": cash_received,
               "change": max(0, cash_received - cash_part) if cash_part else 0,
               "order_type": body.order_type,
               "table_number": body.table_number.strip() if body.order_type == "dine_in" else "",
               "payload_fingerprint": fingerprint, "created_at": now_iso()}
        await db.sales.insert_one(doc, session=session)
        if body.customer_phone or body.customer_name:
            key = {"phone": body.customer_phone} if body.customer_phone else {"name": body.customer_name}
            points = int(total // 10000)
            await db.customers.update_one(key, {"$set": {"name": body.customer_name, "phone": body.customer_phone, "last_visit": body.date},
                                                "$inc": {"points": points, "visits": 1, "total_spent": total}, "$setOnInsert": {"id": uid(), "created_at": now_iso()}}, upsert=True, session=session)
        doc.pop("_id", None)
        return doc, True

    try:
        doc, created = await pos_run_transaction(transact)
    except DuplicateKeyError:
        if body.client_id:
            existing = await db.sales.find_one({"client_id": body.client_id}, NOID)
            if existing:
                return retry_result(existing)
        raise
    if created:
        await gs_sync("sales", {**doc, "items": "; ".join(f"{i['name']} x{i['qty']}" for i in doc["items"])})
    return doc


@api.get("/sales")
async def list_sales(start: str, end: str, rider_id: Optional[str] = None, u=Depends(ANY)):
    q = {"date": {"$gte": start, "$lte": end}}
    if u["role"] == "rider":
        q["rider_id"] = u["id"]
    elif rider_id:
        q["rider_id"] = rider_id
    return await db.sales.find(q, NOID).sort("created_at", -1).to_list(1000)


async def eod_summary(rider_id: str, date: str, session=None):
    closed = await db.eod.find_one({"rider_id": rider_id, "date": date}, NOID, session=session)
    if closed:
        snapshot = closed.get("summary_snapshot")
        if (not isinstance(snapshot, dict) or snapshot.get("rider_id") != rider_id
                or snapshot.get("date") != date or snapshot.get("closed") is not True
                or not isinstance(snapshot.get("rows"), list)
                or not isinstance(snapshot.get("bundles"), list)
                or any(not isinstance(snapshot.get(key), (int, float)) or isinstance(snapshot.get(key), bool)
                       for key in ("transactions", "total_cups", "total_cash", "total_qris", "total"))
                or any(not isinstance(row, dict) or not isinstance(row.get("menu_id"), str)
                       for row in snapshot.get("rows", []))):
            raise HTTPException(409, "Snapshot EOD tidak lengkap; perlu rekonsiliasi manual")
        deposited = await db.deposits.find_one({"rider_id": rider_id, "date": date}, {"_id": 0, "id": 1}, session=session)
        return {**snapshot, "closed": True, "deposited": bool(deposited)}
    st = await pos_stock(rider_id, date, session=session)
    sales = [
        sale async for sale in db.sales.find(
            {"rider_id": rider_id, "date": date}, NOID, session=session
        )
    ]
    menus = {i["menu_id"]: {**i, "cash_qty": 0, "qris_qty": 0, "cash_amt": 0, "qris_amt": 0} for i in st["items"]}
    bundles = []
    historical = {}
    for sale in sales:
        for item in sale["items"]:
            if not item.get("components") and item.get("menu_id"):
                entry = historical.setdefault(item["menu_id"], {"names": set(), "prices": set()})
                if item.get("name"):
                    entry["names"].add(item["name"])
                if item.get("price") is not None:
                    entry["prices"].add(item["price"])
    for mid, entry in historical.items():
        if mid in menus:
            if len(entry["names"]) == 1:
                menus[mid]["name"] = next(iter(entry["names"]))
            if len(entry["prices"]) == 1:
                menus[mid]["price"] = next(iter(entry["prices"]))
    if any(item["price"] is None for item in menus.values()):
        raise HTTPException(409, "Harga menu historis tidak diketahui; perlu rekonsiliasi manual")
    for s in sales:
        payments = sale_payment_breakdown(s)
        cash_ratio = payments["cash"] / s["total"] if s["total"] else 0
        qris_ratio = payments["qris"] / s["total"] if s["total"] else 0
        for it in s["items"]:
            if it.get("bundle"):
                subtotal = it["subtotal"]
                bundles.append({
                    "bundle": it["bundle"],
                    "name": it.get("name", f"BUNDLING {it['bundle']}"),
                    "price": it.get("price"),
                    "amount": subtotal,
                    "method": s["payment_method"],
                    "qty": it["qty"],
                    "items": it["components"],
                    "cash_amount": subtotal * cash_ratio,
                    "qris_amount": subtotal * qris_ratio,
                })
                component_cups = sum(it["components"].values())
                cash_left = bundles[-1]["cash_amount"]
                qris_left = bundles[-1]["qris_amount"]
                cups_left = component_cups
                for mid, q in sorted(it["components"].items()):
                    if q == cups_left:
                        cash_share, qris_share = cash_left, qris_left
                    else:
                        cash_share = bundles[-1]["cash_amount"] * q / component_cups
                        qris_share = bundles[-1]["qris_amount"] * q / component_cups
                    cash_left -= cash_share
                    qris_left -= qris_share
                    cups_left -= q
                    if mid in menus:
                        cash_qty = min(q, max(0, round(q * cash_ratio)))
                        menus[mid]["cash_qty"] += cash_qty
                        menus[mid]["qris_qty"] += q - cash_qty
                        menus[mid]["cash_amt"] += cash_share
                        menus[mid]["qris_amt"] += qris_share
            else:
                m = menus.get(it["menu_id"])
                if m:
                    cash_qty = min(it["qty"], max(0, round(it["qty"] * cash_ratio)))
                    m["cash_qty"] += cash_qty
                    m["qris_qty"] += it["qty"] - cash_qty
                    m["cash_amt"] += it["subtotal"] * cash_ratio
                    m["qris_amt"] += it["subtotal"] * qris_ratio
    rows = list(menus.values())
    # Total uang berasal langsung dari metode pembayaran tiap transaksi.
    # Alokasi per menu hanya untuk tampilan, terutama pada split payment.
    total_cash = sum(sale_payment_breakdown(s)["cash"] for s in sales)
    total_qris = sum(sale_payment_breakdown(s)["qris"] for s in sales)
    return {"rider_id": rider_id, "date": date, "rows": rows, "bundles": bundles, "transactions": len(sales), "closed": st["closed"], "deposited": st["deposited"],
            "total_cups": sum(s.get("cups", 0) for s in sales),
            "total_cash": total_cash, "total_qris": total_qris,
            "total": total_cash + total_qris}


@api.get("/sales/eod")
async def end_of_day(rider_id: str, date: str, u=Depends(ANY)):
    if u["role"] == "rider" and rider_id != u["id"]:
        raise HTTPException(403, "Rider hanya dapat melihat EOD miliknya")
    return await eod_summary(rider_id, date)


class EodIn(BaseModel):
    rider_id: str
    date: str

    _valid_date = field_validator("date")(validate_iso_date)


@api.post("/sales/eod/close")
async def close_eod(body: EodIn, u=Depends(ANY)):
    if u["role"] == "rider" and body.rider_id != u["id"]:
        raise HTTPException(403, "Forbidden")
    async def transact(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        await pos_acquire_lock(body.rider_id + "|" + body.date, session)
        s = await eod_summary(body.rider_id, body.date, session=session)
        existing_eod = await db.eod.find_one({"rider_id": body.rider_id, "date": body.date}, NOID, session=session)
        if existing_eod:
            return s, existing_eod, None, False
        await assert_payroll_open(body.rider_id, body.date, session)
        snapshot = {**s, "closed": True}
        doc = {"rider_id": body.rider_id, "date": body.date, "time": now_wib(), "closed_by": u["name"], "total_cups": s["total_cups"], "total_cash": s["total_cash"], "total_qris": s["total_qris"], "closed_at": now_iso(), "summary_snapshot": snapshot}
        await db.eod.insert_one(doc, session=session)
        doc.pop("_id", None)
        session_ends_at = None
        if body.date == datetime.now(WIB).strftime("%Y-%m-%d"):
            session_ends_at = as_utc(doc["closed_at"]) + timedelta(hours=4)
            await db.sessions.update_many(
                {"user_id": body.rider_id, "revoked": {"$ne": True}},
                {"$set": {"expires_at": session_ends_at, "logout_policy": "rider_eod_plus_4h"}},
                session=session,
            )
        return s, doc, session_ends_at, True

    s, doc, session_ends_at, created = await pos_run_transaction(transact)
    if created:
        await gs_sync("eod", doc)
    return {**s, "closed": True, "session_ends_at": session_ends_at.isoformat() if session_ends_at else None}


@api.get("/customers")
async def list_customers(u=Depends(STAFF)):
    return await db.customers.find({}, NOID).sort("points", -1).to_list(500)


@api.get("/customers/lookup")
async def lookup_customer(phone: str, u=Depends(ANY)):
    p = phone.strip()
    if len(p) < 5:
        return {"customers": [], "unpaid_invoice": None}
    prefix = f"^{re.escape(p)}"
    if u["role"] == "rider":
        # POS hanya membutuhkan nama dari nomor lengkap; jangan ungkap poin, belanja, atau invoice.
        if not p.isascii() or not p.isdigit() or len(p) < 10:
            return {"customers": [], "unpaid_invoice": None}
        custs = await db.customers.find({"phone": p}, {"_id": 0, "name": 1}).to_list(1)
        return {"customers": custs, "unpaid_invoice": None}
    custs = await db.customers.find({"phone": {"$regex": prefix}}, NOID).to_list(10)
    inv = await db.invoices.find({"customer_phone": {"$regex": prefix}, "status": "unpaid"}, NOID).sort("created_at", -1).limit(1).to_list(1)
    if not custs and inv:
        custs = [{"name": inv[0]["customer_name"], "phone": inv[0]["customer_phone"]}]
    return {"customers": custs, "unpaid_invoice": inv[0] if inv else None}


# ---------- Deposits ----------
async def verified_debt_account(rider_id, session):
    from decimal import Decimal
    import math

    def number(value):
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)

    def invalid():
        raise HTTPException(409, "Jurnal hutang tidak konsisten atau memerlukan migrasi terverifikasi")

    account = await db.debt_accounts.find_one({"_id": rider_id}, session=session)
    entries = await db.debt_entries.find({"rider_id": rider_id}, session=session).to_list(None)
    deposits = await db.deposits.find({"rider_id": rider_id}, session=session).to_list(None)
    ledger = await db.payroll_ledgers.find_one({"_id": rider_id}, session=session)
    if account is None:
        if entries or deposits or ledger:
            invalid()
        return None
    balance = account.get("balance")
    sequence = account.get("sequence")
    if (account.get("ledger_schema") != 2 or not number(balance) or balance < 0
            or not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 0
            or len(entries) != sequence):
        invalid()
    if any(not isinstance(entry.get("sequence"), int) or isinstance(entry.get("sequence"), bool) for entry in entries):
        invalid()
    entries.sort(key=lambda entry: entry["sequence"])
    total = Decimal(0)
    by_id = {}
    for index, entry in enumerate(entries, 1):
        delta, before, after = entry.get("delta"), entry.get("balance_before"), entry.get("balance_after")
        if (entry["sequence"] != index or not all(number(v) for v in (delta, before, after))
                or before < 0 or after < 0 or Decimal(str(before)) != total
                or total + Decimal(str(delta)) != Decimal(str(after))):
            invalid()
        total = Decimal(str(after))
        by_id[entry["_id"]] = entry
    if total != Decimal(str(balance)):
        invalid()
    expected = set()
    for deposit in deposits:
        did, revision = deposit.get("id"), deposit.get("ledger_revision")
        debt = deposit.get("new_debt")
        if not did or not isinstance(revision, int) or isinstance(revision, bool) or revision < 1 or not number(debt) or debt < 0:
            invalid()
        subtotal = Decimal(0)
        for rev in range(1, revision + 1):
            key = f"deposit|{did}|{rev}"
            entry = by_id.get(key)
            if key in expected or not entry or entry.get("source") != "deposit" or entry.get("source_id") != did or entry.get("revision") != rev or entry.get("date") != deposit.get("date"):
                invalid()
            expected.add(key)
            subtotal += Decimal(str(entry["delta"]))
        if subtotal != Decimal(str(debt)) or entry["balance_after"] != deposit.get("remaining_debt"):
            invalid()
    weeks = ledger.get("weeks") if ledger else []
    if not isinstance(weeks, list):
        invalid()
    for week in weeks:
        if not isinstance(week, dict):
            invalid()
        key = f"payroll|{rider_id}|{week.get('week_start')}"
        entry = by_id.get(key)
        payment = week.get("debt_payment")
        before = week.get("carried_debt")
        after = week.get("remaining_debt")
        if (key in expected or not entry or entry.get("source") != "payroll"
                or not all(number(v) for v in (payment, before, after)) or min(payment, before, after) < 0
                or entry.get("date") != week.get("week_end") or entry.get("delta") != -payment
                or entry.get("balance_before") != before or entry.get("balance_after") != after
                or Decimal(str(before)) - Decimal(str(payment)) != Decimal(str(after))):
            invalid()
        expected.add(key)
    if expected != set(by_id):
        invalid()
    return account


async def rider_debt(rider_id: str, before_date: str, session=None) -> float:
    if session is None:
        from pymongo.read_concern import ReadConcern

        async def read(snapshot_session):
            return await rider_debt(rider_id, before_date, session=snapshot_session)

        async with await client.start_session() as snapshot_session:
            return await snapshot_session.with_transaction(read, read_concern=ReadConcern("snapshot"))

    account = await verified_debt_account(rider_id, session)
    if account is None:
        return 0
    if (await db.deposits.find_one({"rider_id": rider_id, "date": {"$gte": before_date}}, {"_id": 1}, session=session)
            or await db.debt_entries.find_one({"rider_id": rider_id, "date": {"$gte": before_date}}, {"_id": 1}, session=session)):
        raise HTTPException(409, "Saldo historis tidak tersedia dari buku hutang")
    return account["balance"]


@api.get("/deposits/debt")
async def get_debt(rider_id: str, date: str, u=Depends(ANY)):
    if u["role"] == "rider" and rider_id != u["id"]:
        raise HTTPException(403, "Rider hanya dapat melihat hutang miliknya")
    return {"debt": await rider_debt(rider_id, date)}


@api.get("/deposits")
async def list_deposits(start: str, end: str, rider_id: Optional[str] = None, u=Depends(ANY)):
    q = {"date": {"$gte": start, "$lte": end}}
    if u["role"] == "rider":
        q["rider_id"] = u["id"]
    elif rider_id:
        q["rider_id"] = rider_id
    return await db.deposits.find(q, NOID).sort("date", -1).to_list(500)


@api.post("/deposits")
async def save_deposit(body: DepositIn, u=Depends(STAFF)):
    import math

    async def transact(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        await pos_acquire_lock("deposit-rider|" + body.rider_id, session)
        await pos_acquire_lock(body.rider_id + "|" + body.date, session)
        if await db.deposits.find_one({"rider_id": body.rider_id, "date": {"$gt": body.date}}, {"_id": 1}, session=session):
            raise HTTPException(409, "Setoran yang lebih baru sudah ada; perubahan akan membuat hutang tidak konsisten")
        ledger = await db.payroll_ledgers.find_one({"_id": body.rider_id}, session=session)
        if ledger and any(week.get("week_end", "") >= body.date for week in ledger.get("weeks", [])):
            raise HTTPException(409, "Payroll untuk tanggal ini atau sesudahnya sudah dikonfirmasi")
        rider = await db.users.find_one(
            {"id": body.rider_id, "role": "rider", "active": {"$ne": False}},
            NOID, session=session,
        )
        if not rider:
            raise HTTPException(404, "Rider tidak ditemukan")
        pic = await db.users.find_one({"id": body.pic_id}, NOID, session=session) if body.pic_id else u
        if not pic:
            raise HTTPException(404, "PIC tidak ditemukan")
        menus = {m["id"]: m for m in await db.menus.find({}, NOID, session=session).to_list(None)}
        summary = await eod_summary(body.rider_id, body.date, session=session)
        if not summary["closed"]:
            raise HTTPException(400, "Rider harus menutup EOD sebelum setoran dibuat")

        input_rows = {}
        for row in body.rows:
            if row.menu_id in input_rows:
                raise HTTPException(400, "Menu setoran tidak boleh duplikat")
            if row.menu_id not in menus:
                raise HTTPException(400, "Menu setoran tidak ditemukan")
            if any(quantity < 0 for quantity in (row.stock, row.remaining, row.cash, row.qris, row.wastage)):
                raise HTTPException(400, "Jumlah setoran tidak boleh bernilai negatif")
            input_rows[row.menu_id] = row
        eod_rows = {row["menu_id"]: row for row in summary["rows"]}
        if set(eod_rows) - set(menus):
            raise HTTPException(400, "Menu pada EOD tidak ditemukan")
        required = {mid for mid, row in eod_rows.items() if row.get("initial", 0) or row.get("sold", 0)}
        if required - set(input_rows):
            raise HTTPException(400, "Semua menu dengan stok atau penjualan harus dicatat")
        if set(input_rows) - set(eod_rows):
            raise HTTPException(400, "Menu setoran tidak tersedia pada EOD")
        rows, wastage_lines, minus, wastage_total = [], [], 0, 0
        for menu_id, eod_row in eod_rows.items():
            m = menus[menu_id]
            submitted = input_rows.get(menu_id, DepositRow(menu_id=menu_id))
            stock = eod_row.get("initial", 0)
            cash_qty = eod_row.get("cash_qty", 0)
            qris_qty = eod_row.get("qris_qty", 0)
            sold = eod_row.get("sold", 0)
            accounted = sold + submitted.remaining + submitted.wastage
            if accounted > stock:
                raise HTTPException(400, f"Jumlah {m['name']} melebihi stok")
            diff = stock - (sold + submitted.remaining + submitted.wastage)
            price = eod_row["price"]
            row_minus = max(0, diff) * price
            rows.append({
                "menu_id": m["id"],
                "name": eod_row["name"],
                "price": price,
                "stock": stock,
                "remaining": submitted.remaining,
                "cash": cash_qty,
                "qris": qris_qty,
                "wastage": submitted.wastage,
                "total_sold": sold,
                "diff": diff,
                # Alokasi nominal menu sudah mencakup bundling.
                "cash_amt": eod_rows.get(menu_id, {}).get("cash_amt", 0),
                "qris_amt": eod_rows.get(menu_id, {}).get("qris_amt", 0),
                "minus": row_minus,
            })
            minus += row_minus
            wastage_total += submitted.wastage
            if submitted.wastage:
                wastage_lines.append((m, submitted.wastage))
        cups = sum(row["total_sold"] for row in rows)
        # Nominal setoran berasal dari transaksi POS, bukan jumlah cup x harga menu.
        # Dengan demikian harga bundling dan split payment tetap mengikuti transaksi.
        cash = summary["total_cash"]
        qris = summary["total_qris"]
        bundles_out = summary["bundles"]
        prev = await db.deposits.find_one({"rider_id": body.rider_id, "date": body.date}, NOID, session=session)
        account = await verified_debt_account(body.rider_id, session)
        balance = account["balance"] if account else 0
        if prev and (not isinstance(prev.get("ledger_revision"), int) or isinstance(prev.get("ledger_revision"), bool) or prev["ledger_revision"] < 1 or not isinstance(prev.get("new_debt"), (int, float)) or isinstance(prev.get("new_debt"), bool) or not math.isfinite(prev["new_debt"]) or prev["new_debt"] < 0 or not prev.get("id") or not prev.get("receipt_no")):
            raise HTTPException(409, "Setoran lama memerlukan migrasi terverifikasi")
        if prev:
            entry = await db.debt_entries.find_one({"_id": f"deposit|{prev['id']}|{prev['ledger_revision']}"}, session=session)
            if (not entry or entry.get("rider_id") != body.rider_id
                    or entry.get("source") != "deposit" or entry.get("source_id") != prev["id"]
                    or entry.get("revision") != prev["ledger_revision"] or entry.get("date") != body.date
                    or entry.get("balance_after") != prev.get("remaining_debt")
                    or not isinstance(entry.get("delta"), (int, float)) or isinstance(entry.get("delta"), bool)
                    or not math.isfinite(entry["delta"])
                    or (prev["ledger_revision"] == 1 and entry["delta"] != prev["new_debt"])):
                raise HTTPException(409, "Jurnal setoran belum diverifikasi")
            entries = await db.debt_entries.find({"source": "deposit", "source_id": prev["id"], "rider_id": body.rider_id}, session=session).to_list(None)
            if (len(entries) != prev["ledger_revision"]
                    or any(not isinstance(e.get("delta"), (int, float)) or isinstance(e.get("delta"), bool) or not math.isfinite(e["delta"]) for e in entries)
                    or sum(e["delta"] for e in entries) != prev["new_debt"]):
                raise HTTPException(409, "Jurnal setoran belum diverifikasi")
        previous_debt = prev["new_debt"] if prev else 0
        delta = minus - previous_debt
        remaining_debt = balance + delta
        if remaining_debt < 0:
            raise HTTPException(409, "Perubahan setoran membuat saldo hutang negatif")
        initial_debt = balance - previous_debt
        debt_payment = 0
        expenses = 0
        expense_note = ""
        commission = ALLOWANCE if cups > 0 else 0
        net_cash = cash
        if cups <= 30:
            motiv = "Keep up the spirit! Let's tackle tomorrow's route with full energy! 💪🔥"
        elif cups <= 49:
            motiv = "Alhamdulillah, that's amazing! You're almost at the target, let's go all out tomorrow! 🚀📈"
        else:
            motiv = "🎉 Congratulations! Target smashed! Keep up your performance! 🏆☕"
        if not prev:
            await pos_acquire_lock("deposit-counter|" + body.date, session)
        serial = await next_document_number("deposit", body.date, session=session) if not prev else None
        doc = {"id": prev["id"] if prev else uid(), "receipt_no": prev["receipt_no"] if prev else f"DEP-{body.date.replace('-', '')}-{serial:03d}",
               "rider_id": body.rider_id, "rider_name": rider["name"], "pic_id": pic["id"], "pic_name": pic["name"], "date": body.date, "time": now_wib(), "rows": rows, "bundles": bundles_out,
               "total_cups": cups, "total_cash": cash, "total_qris": qris, "total_income": cash + qris, "minus": minus, "total_wastage": wastage_total,
               "initial_debt": initial_debt, "new_debt": minus, "debt_payment": debt_payment, "remaining_debt": remaining_debt, "commission": commission,
               "expenses": expenses, "expense_note": expense_note, "net_cash": net_cash, "motivation": motiv, "updated_at": now_iso()}
        revision = (prev["ledger_revision"] if prev else 0) + (1 if not prev or delta else 0)
        doc["ledger_revision"] = revision
        if not prev or delta:
            await db.debt_entries.insert_one({
                "_id": f"deposit|{doc['id']}|{revision}", "rider_id": body.rider_id,
                "source": "deposit", "source_id": doc["id"], "revision": revision,
                "date": body.date, "delta": delta, "balance_before": balance,
                "balance_after": remaining_debt, "sequence": (account["sequence"] if account else 0) + 1,
                "created_at": now_iso(),
            }, session=session)
            await db.debt_accounts.update_one(
                {"_id": body.rider_id}, {"$set": {"balance": remaining_debt, "ledger_schema": 2,
                                                   "sequence": (account["sequence"] if account else 0) + 1}},
                upsert=True, session=session,
            )
        await db.deposits.update_one({"rider_id": body.rider_id, "date": body.date}, {"$set": doc}, upsert=True, session=session)
        await db.menu_stock_tx.delete_many({
            "type": "wastage",
            "source": "deposit",
            "rider_id": body.rider_id,
            "date": body.date,
        }, session=session)
        for menu, quantity in wastage_lines:
            await db.menu_stock_tx.insert_one({
                "id": uid(),
                "menu_id": menu["id"],
                "menu_name": menu["name"],
                "type": "wastage",
                "source": "deposit",
                "rider_id": body.rider_id,
                "deposit_id": doc["id"],
                "qty": quantity,
                "before": menu["stock"],
                "after": menu["stock"],
                "note": f"Wastage rider {rider['name']}",
                "date": body.date,
                "user": u["name"],
                "created_at": now_iso(),
            }, session=session)
        notification = {
            "for_role": "owner",
            "type": "deposit",
            "title": f"Setoran · {rider['name']}",
            "body": (
                f"{cups} cups · Cash Rp {int(cash):,} · QRIS Rp {int(qris):,} · "
                f"Net Rp {int(net_cash):,}"
            ).replace(",", "."),
            "ref_id": doc["id"],
            "read": False,
            "created_at": now_iso(),
        }
        await db.notifications.update_one(
            {"for_role": "owner", "type": "deposit", "ref_id": doc["id"]},
            {"$set": notification, "$setOnInsert": {"id": uid()}},
            upsert=True, session=session,
        )
        return doc

    doc = await pos_run_transaction(transact)
    await gs_sync("deposits", {**doc, "rows": "; ".join(f"{r['name']}: stock {r['stock']} sisa {r['remaining']} cash {r['cash']} qris {r['qris']} waste {r['wastage']}" for r in doc["rows"]), "bundles": str(doc["bundles"])})
    return doc


# ---------- Invoices ----------
@api.get("/invoices")
async def list_invoices(u=Depends(SUPER)):
    return await db.invoices.find({}, NOID).sort("created_at", -1).to_list(300)


@api.post("/invoices")
async def create_invoice(body: InvoiceIn, u=Depends(SUPER)):
    fingerprint = hashlib.sha256(json.dumps(body.model_dump(exclude={"client_id"}), sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()

    async def transact(session):
        if body.client_id:
            await pos_acquire_lock("invoice-client|" + body.client_id, session)
            existing = await db.invoices.find_one({"client_id": body.client_id}, NOID, session=session)
            if existing:
                if existing.get("created_by_id") != u["id"] or existing.get("request_fingerprint") != fingerprint:
                    raise HTTPException(409, "ID invoice telah digunakan untuk permintaan lain")
                return existing, False
        menus = {m["id"]: m async for m in db.menus.find({}, NOID, session=session)}
        rows, subtotal = [], 0
        for r in body.rows:
            m = menus.get(r.menu_id)
            if not m or r.qty <= 0:
                continue
            price = r.price if r.price is not None else m["price"]
            rows.append({"menu_id": m["id"], "name": m["name"], "qty": r.qty, "price": price, "subtotal": price * r.qty})
            subtotal += price * r.qty
        if not rows:
            raise HTTPException(400, "Pilih minimal satu produk untuk invoice")
        if body.discount > subtotal:
            raise HTTPException(400, "Diskon tidak boleh melebihi subtotal")
        total = subtotal - body.discount
        if body.down_payment > total:
            raise HTTPException(400, "Uang muka tidak boleh melebihi total invoice")
        remaining = max(0, total - body.down_payment)
        serial = await next_document_number("invoice", body.date, session=session)
        doc = {"id": uid(), "client_id": body.client_id or uid(), "created_by_id": u["id"], "request_fingerprint": fingerprint, "invoice_no": f"INV-{body.date.replace('-', '')}-{serial:03d}", "customer_name": body.customer_name, "customer_phone": body.customer_phone,
               "date": body.date, "time": now_wib(), "rows": rows, "subtotal": subtotal, "discount": body.discount, "total": total, "down_payment": body.down_payment, "paid": body.down_payment,
               "remaining": remaining, "status": "paid" if remaining <= 0 else "unpaid", "payments": ([{"date": body.date, "amount": body.down_payment, "method": body.payment_method}] if body.down_payment else []),
               "cups": sum(r["qty"] for r in rows), "payment_method": body.payment_method, "note": body.note, "created_by": u["name"], "created_at": now_iso()}
        await db.invoices.insert_one(doc, session=session)
        await db.notifications.insert_one({"id": uid(), "for_role": "owner", "type": "order", "title": f"Pesanan Barang · {doc['customer_name'] or '-'}",
                                           "body": f"{doc['invoice_no']} · {doc['cups']} item · Rp {int(total):,}".replace(",", "."), "ref_id": doc["id"], "read": False, "created_at": now_iso()}, session=session)
        doc.pop("_id", None)
        return doc, True

    doc, created = await pos_run_transaction(transact)
    if created:
        await gs_sync("invoices", {**doc, "rows": "; ".join(f"{r['name']} x{r['qty']}" for r in doc["rows"]), "payments": str(doc["payments"])})
    return doc


class _PaymentIdConflict(Exception):
    pass


@api.post("/invoices/{iid}/pay")
async def pay_invoice(iid: str, body: PayIn, request: Request, u=Depends(SUPER)):
    async def transact(session):
        inv = await db.invoices.find_one({"id": iid}, session=session)
        if not inv:
            raise HTTPException(404, "Invoice not found")
        if body.payment_id:
            existing_payment = next((p for p in inv.get("payments", []) if p.get("payment_id") == body.payment_id), None)
            if existing_payment:
                if existing_payment.get("amount") != body.amount or existing_payment.get("method") != body.method:
                    # Raised so the aborted transaction rolls the audit back; the denied
                    # audit is written below, outside the transaction.
                    raise _PaymentIdConflict()
                inv.pop("_id", None)
                await audit_event(
                    "invoice.pay", request, u["id"], outcome="duplicate",
                    detail=f"invoice={iid} payment_id={body.payment_id} idempotent replay",
                    session=session,
                )
                return inv
        remaining_before = inv.get("remaining", 0)
        if body.amount > remaining_before:
            raise HTTPException(400, "Pembayaran melebihi sisa invoice")
        payment = {"payment_id": body.payment_id or uid(), "date": datetime.now(WIB).strftime("%Y-%m-%d"), "amount": body.amount, "method": body.method}
        paid = inv.get("paid", 0) + body.amount
        remaining = max(0, inv["total"] - paid)
        # The remaining guard in the filter makes the conditional atomic update fail closed
        # if a concurrent payment consumed the balance between the read and the write.
        result = await db.invoices.update_one(
            {"id": iid, "remaining": remaining_before},
            {"$set": {"paid": paid, "remaining": remaining, "status": "paid" if remaining <= 0 else "unpaid"},
             "$push": {"payments": payment}},
            session=session,
        )
        if result.matched_count == 0:
            raise HTTPException(409, "Invoice berubah saat pembayaran diproses. Coba lagi.")
        await audit_event(
            "invoice.pay", request, u["id"], outcome="allowed",
            detail=f"invoice={iid} payment_id={payment['payment_id']} amount={body.amount} method={body.method} remaining={remaining}",
            session=session,
        )
        doc = await db.invoices.find_one({"id": iid}, NOID, session=session)
        doc.pop("_id", None)
        return doc

    try:
        return await pos_run_transaction(transact)
    except _PaymentIdConflict:
        await audit_event(
            "invoice.pay", request, u["id"], outcome="denied",
            detail=f"invoice={iid} payment_id={body.payment_id} reused with different payload",
        )
        raise HTTPException(409, "ID pembayaran telah digunakan untuk pembayaran lain")


# ---------- Expenses / Handover ----------
def validate_expense_proof(data_url: str) -> tuple[str, bytes]:
    match = re.match(r"^data:(image/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=\s]+)$", data_url)
    if not match:
        raise HTTPException(400, "Bukti harus berupa foto JPEG, PNG, atau WEBP.")
    try:
        raw = base64.b64decode(match.group(2), validate=True)
    except ValueError as error:
        raise HTTPException(400, "Format bukti foto tidak valid.") from error
    if not 200 < len(raw) <= 3_000_000:
        raise HTTPException(400, "Ukuran bukti foto harus di bawah 3 MB.")
    try:
        image = Image.open(BytesIO(raw))
        if image.format not in {"JPEG", "PNG", "WEBP"}:
            raise HTTPException(400, "Format bukti foto tidak sesuai dengan content-type.")
        image.verify()
        image = Image.open(BytesIO(raw)).convert("L")
        if image.width < 40 or image.height < 40:
            raise HTTPException(400, "Foto bukti terlalu kecil untuk dibaca.")
        sample = image.resize((48, 48))
        if ImageStat.Stat(sample).var[0] < 4:
            raise HTTPException(400, "Foto bukti tampak kosong. Gunakan gambar struk yang jelas.")
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(400, "Bukti bukan gambar yang dapat dibaca.") from error
    return match.group(1), raw


def receipt_json(text: str) -> dict:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.I)
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as error:
        raise HTTPException(
            424,
            "AI belum dapat membaca bukti ini. Isi data secara manual.",
        ) from error
    if not isinstance(payload, dict):
        raise HTTPException(424, "Hasil AI tidak dapat digunakan. Isi data secara manual.")
    return payload


def receipt_draft(payload: dict) -> dict:
    fallback_date = datetime.now(WIB).strftime("%Y-%m-%d")
    date = str(payload.get("date") or fallback_date)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        date = fallback_date
    category = str(payload.get("category") or "Other")
    if category not in EXPENSE_CATEGORIES:
        category = "Other"
    try:
        amount = float(payload.get("amount") or 0)
    except (TypeError, ValueError):
        amount = 0
    account = "bank" if str(payload.get("account", "")).lower() == "bank" else "cash"
    merchant = str(payload.get("merchant") or "").strip()[:120]
    note = str(payload.get("note") or merchant).strip()[:400]
    items = payload.get("items") if isinstance(payload.get("items"), list) else []
    try:
        confidence = max(0, min(1, float(payload.get("confidence", 0))))
    except (TypeError, ValueError):
        confidence = 0
    purchase_mode = str(payload.get("purchase_mode") or "").strip().lower()
    if purchase_mode not in {"online", "offline"}:
        purchase_mode = ""
    payment_method = str(payload.get("payment_method") or account).strip().lower()
    return {
        "date": date,
        "category": category,
        "amount": max(0, round(amount)),
        "account": account,
        "note": note,
        "merchant": merchant,
        "purchase_mode": purchase_mode,
        "payment_method": payment_method,
        "items": [str(item).strip()[:120] for item in items[:12] if str(item).strip()],
        "confidence": confidence,
    }


@api.post("/expenses/extract")
async def extract_expense_receipt(
    body: ExpenseExtractIn,
    request: Request,
    u=Depends(STAFF),
):
    enforce_rate_limit(request, "expense-extract", 8, 300)
    validate_expense_proof(body.proof)
    from groq import AsyncGroq

    prompt = (
        "Baca foto struk atau bukti pembayaran Indonesia ini. Balas HANYA JSON valid tanpa markdown "
        "dengan key date (YYYY-MM-DD), merchant, amount (angka Rupiah tanpa pemisah), category, "
        "account (cash atau bank), note, items (array string), merchant (nama toko atau marketplace), "
        "purchase_mode (online atau offline), payment_method (cash, qris, transfer, debit, credit, atau ewallet). Kategori WAJIB salah satu dari: "
        "Raw Material, Packaging, Fuel / Transport, Salary, Rent, Utilities, Marketing, "
        "Equipment, Other. "
        "Tambahkan confidence sebagai angka 0 sampai 1 untuk tingkat keyakinan pembacaan. "
        "Jika data tidak terbaca, gunakan amount 0, category Other, account cash, confidence 0, dan note singkat. "
        "Jangan pernah membuat nominal jika tidak terlihat jelas."
    )
    groq_client = AsyncGroq(api_key=os.environ.get("GROQ_API_KEY"))
    try:
        completion = await groq_client.chat.completions.create(
            model="meta-llama/llama-4-scout-17b-16e-instruct",
            messages=[
                {"role": "system", "content": "Kamu adalah asisten ekstraksi struk yang teliti."},
                {"role": "user", "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url", "image_url": {"url": body.proof}},
                ]},
            ],
            temperature=0.2,
            max_tokens=800,
        )
        result = completion.choices[0].message.content
        draft = receipt_draft(receipt_json(result))
        draft["model"] = "llama-4-scout"
    except Exception as error:
        logger.exception("Expense receipt extraction failed")
        raise HTTPException(
            424,
            "AI tidak dapat membaca bukti saat ini. Isi data secara manual.",
        ) from error
    return draft


async def store_expense_proof(data_url: str, user_id: str, expense_id: str) -> dict:
    validate_expense_proof(data_url)
    proof_url = await store_photo(data_url, "expenses", user_id)
    if proof_url and proof_url.startswith("/api/files/"):
        return {"proof": proof_url}
    return {
        "proof": f"/api/expenses/{expense_id}/proof",
        "proof_data": data_url,
    }


@api.get("/expenses")
async def list_expenses(start: str, end: str, u=Depends(SUPER)):
    return await db.expenses.find(
        {"date": {"$gte": start, "$lte": end}},
        {"_id": 0, "proof_data": 0},
    ).sort("date", -1).to_list(500)


@api.post("/expenses")
async def create_expense(body: ExpenseIn, u=Depends(STAFF)):
    if body.category not in EXPENSE_CATEGORIES:
        raise HTTPException(400, "Kategori pengeluaran tidak valid")
    if body.account not in {"cash", "bank"}:
        raise HTTPException(400, "Akun pembayaran tidak valid")
    if body.type not in {"expense", "income"}:
        raise HTTPException(400, "Tipe transaksi tidak valid")
    if body.purchase_mode not in {"", "online", "offline"}:
        raise HTTPException(400, "Jenis pembelian tidak valid")
    doc = {**body.model_dump(), "id": uid(), "user": u["name"], "created_at": now_iso()}
    if body.proof:
        doc.update(await store_expense_proof(body.proof, u["id"], doc["id"]))
    if body.extraction:
        extracted_items = body.extraction.get("items")
        doc["extraction"] = {
            "merchant": str(body.extraction.get("merchant") or "")[:120],
            "items": extracted_items[:12] if isinstance(extracted_items, list) else [],
            "source": "gemini-3.1-pro-preview",
        }
    await db.expenses.insert_one(doc)
    doc.pop("_id", None)
    doc.pop("proof_data", None)
    return doc


@api.get("/expenses/{eid}/proof")
async def get_expense_proof(eid: str, u=Depends(STAFF)):
    expense = await db.expenses.find_one({"id": eid}, {"_id": 0, "proof_data": 1})
    if not expense or not expense.get("proof_data"):
        raise HTTPException(404, "Bukti pengeluaran tidak ditemukan")
    content_type, raw = validate_expense_proof(expense["proof_data"])
    return Response(
        content=raw,
        media_type=content_type,
        headers={"Cache-Control": "private, no-store"},
    )


@api.delete("/expenses/{eid}")
async def delete_expense(eid: str, u=Depends(SUPER)):
    expense = await db.expenses.find_one({"id": eid}, NOID)
    if not expense:
        raise HTTPException(404, "Pengeluaran tidak ditemukan")
    proof = expense.get("proof") or ""
    if proof.startswith("/api/files/"):
        await db.files.update_one(
            {"storage_path": proof.removeprefix("/api/files/")},
            {"$set": {"is_deleted": True, "deleted_at": now_iso()}},
        )
    await db.expenses.delete_one({"id": eid})
    return {"ok": True}


@api.get("/handovers")
async def list_handovers(start: str, end: str, u=Depends(SUPER)):
    return await db.handovers.find({"date": {"$gte": start, "$lte": end}}, NOID).sort("created_at", -1).to_list(500)


@api.get("/handovers/expected")
async def handover_expected(start: str, end: str, u=Depends(SUPER)):
    deps = await db.deposits.find({"date": {"$gte": start, "$lte": end}}, NOID).to_list(2000)
    prev = await db.handovers.find({"period_start": start, "period_end": end}, NOID).to_list(100)
    return {"expected_cash": sum(d["net_cash"] for d in deps), "deposits": [{"date": d["date"], "rider_name": d["rider_name"], "net_cash": d["net_cash"], "pic_name": d["pic_name"]} for d in deps],
            "already_received": sum(h["received_cash"] for h in prev)}


@api.post("/handovers")
async def create_handover(body: HandoverIn, u=Depends(SUPER)):
    if body.client_id:
        ex = await db.handovers.find_one({"client_id": body.client_id}, NOID)
        if ex:
            return ex
    g = await db.users.find_one({"id": body.giver_id}, NOID)
    r = await db.users.find_one({"id": body.receiver_id}, NOID)
    total_exp = sum(e.amount for e in body.expenses)
    hid = uid()
    for e in body.expenses:
        if e.amount:
            await db.expenses.insert_one({"id": uid(), "date": body.date, "category": "Handover Expense", "amount": e.amount, "note": e.name, "account": "cash", "type": "expense",
                                          "handover_id": hid, "user": u["name"], "created_at": now_iso()})
    doc = {**body.model_dump(), "id": hid, "client_id": body.client_id or hid, "time": now_wib(), "giver_name": g["name"] if g else "", "receiver_name": r["name"] if r else "",
           "total_expenses": total_exp, "difference": body.expected_cash - body.received_cash - total_exp, "created_by": u["name"], "created_at": now_iso()}
    await db.handovers.insert_one(doc)
    doc.pop("_id", None)
    await gs_sync("handovers", {**doc, "expenses": "; ".join(f"{e.name}: {e.amount}" for e in body.expenses)})
    return doc


# ---------- Withdrawals (allowance / incentive) ----------
@api.get("/withdrawals")
async def list_withdrawals(start: str, end: str, rider_id: Optional[str] = None, u=Depends(ANY)):
    q: Dict[str, Any] = {"date": {"$gte": start, "$lte": end}}
    if u["role"] == "rider":
        q["rider_id"] = u["id"]
    elif rider_id:
        q["rider_id"] = rider_id
    return await db.withdrawals.find(q, NOID).sort("created_at", -1).to_list(500)


@api.post("/withdrawals")
async def create_withdrawal(body: WithdrawalIn, start: str, end: str, u=Depends(ANY)):
    if u["role"] == "rider" and body.rider_id != u["id"]:
        raise HTTPException(403, "Forbidden")
    import math
    try:
        first = datetime.strptime(start, "%Y-%m-%d").date()
        last = datetime.strptime(end, "%Y-%m-%d").date()
        day = datetime.strptime(body.date, "%Y-%m-%d").date()
        if first.isoformat() != start or last.isoformat() != end or day.isoformat() != body.date or first.weekday() != 0 or last != first + timedelta(days=6) or not first <= day <= last:
            raise ValueError
    except ValueError:
        raise HTTPException(400, "Periode penarikan harus satu minggu Senin sampai Minggu dan mencakup tanggal penarikan")
    if body.type not in {"allowance", "incentive"} or body.method not in {"cash", "bank"} or not math.isfinite(body.amount):
        raise HTTPException(400, "Penarikan tidak valid")

    async def transact(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        await assert_payroll_open(body.rider_id, start, session)
        sal = await calculate_salary(start, end, body.rider_id, u, session=session)
        rs = sal["riders"][0] if sal["riders"] else None
        if not rs:
            raise HTTPException(404, "Rider not found")
        avail = rs["allowance_available"] if body.type == "allowance" else rs["incentive_available"]
        if body.amount <= 0 or body.amount > avail + 0.01:
            raise HTTPException(400, f"Amount exceeds available balance ({avail:.0f})")
        rider_user = await db.users.find_one({"id": body.rider_id}, NOID, session=session)
        withdrawal = {**body.model_dump(), "id": uid(), "rider_name": rs["rider_name"], "time": now_wib(), "period_start": start, "period_end": end, "approved_by": u["name"],
                      "bank_name": body.bank_name or (rider_user or {}).get("bank_name"), "bank_account": body.bank_account or (rider_user or {}).get("bank_account"), "bank_holder": body.bank_holder or (rider_user or {}).get("bank_holder"),
                      "status": "pending", "created_at": now_iso()}
        await db.withdrawals.insert_one(dict(withdrawal), session=session)
        await db.notifications.insert_one({"id": uid(), "for_role": "owner", "type": "withdrawal", "title": f"{'Uang Harian' if body.type == 'allowance' else 'Insentif'} · {rs['rider_name']}",
                                           "body": f"Rp {body.amount:,.0f} via {body.method.upper()} · {body.date} {withdrawal['time']}", "ref_id": withdrawal["id"], "read": False, "created_at": now_iso()}, session=session)
        return withdrawal

    doc = await pos_run_transaction(transact)
    await gs_sync("withdrawals", doc)
    return doc


@api.post("/withdrawals/{wid}/accept")
async def accept_withdrawal(wid: str, u=Depends(SUPER)):
    existing = await db.withdrawals.find_one({"id": wid}, NOID)
    if not existing:
        raise HTTPException(404, "Withdrawal not found")

    async def transact(session):
        await pos_acquire_lock("payroll|" + existing["rider_id"], session)
        w = await db.withdrawals.find_one({"id": wid}, NOID, session=session)
        if not w:
            raise HTTPException(404, "Withdrawal not found")
        if w.get("status") == "diterima":
            return w
        if w.get("status") == "ditolak":
            raise HTTPException(409, "Withdrawal yang sudah ditolak tidak dapat diterima")
        if w.get("status") != "pending":
            raise HTTPException(409, "Status withdrawal tidak dikenal; perlu rekonsiliasi manual")
        await assert_payroll_open(w["rider_id"], w["date"], session)
        changes = {"status": "diterima", "accepted_by": u["name"], "accepted_at": now_iso()}
        await db.withdrawals.update_one({"id": wid}, {"$set": changes}, session=session)
        return {**w, **changes}

    return await pos_run_transaction(transact)


@api.post("/withdrawals/{wid}/reject")
async def reject_withdrawal(wid: str, u=Depends(SUPER)):
    existing = await db.withdrawals.find_one({"id": wid}, NOID)
    if not existing:
        raise HTTPException(404, "Withdrawal not found")

    async def transact(session):
        await pos_acquire_lock("payroll|" + existing["rider_id"], session)
        w = await db.withdrawals.find_one({"id": wid}, NOID, session=session)
        if not w:
            raise HTTPException(404, "Withdrawal not found")
        if w.get("status") == "ditolak":
            return w
        if w.get("status") == "diterima":
            raise HTTPException(409, "Withdrawal yang sudah diterima tidak dapat ditolak")
        if w.get("status") != "pending":
            raise HTTPException(409, "Status withdrawal tidak dikenal; perlu rekonsiliasi manual")
        await assert_payroll_open(w["rider_id"], w["date"], session)
        changes = {"status": "ditolak", "rejected_by": u["name"], "rejected_at": now_iso()}
        await db.withdrawals.update_one({"id": wid}, {"$set": changes}, session=session)
        return {**w, **changes}

    return await pos_run_transaction(transact)


@api.get("/notifications")
async def list_notifications(u=Depends(ANY)):
    query = {"$or": [{"for_user": u["id"]}]}
    if u["role"] in {"owner", "admin"}:
        query["$or"].append({"for_role": u["role"]})
    return await db.notifications.find(query, NOID).sort("created_at", -1).limit(30).to_list(30)


@api.post("/notifications/read")
async def read_notifications(u=Depends(ANY)):
    query = {"$or": [{"for_user": u["id"]}]}
    if u["role"] in {"owner", "admin"}:
        query["$or"].append({"for_role": u["role"]})
    await db.notifications.update_many({**query, "read": False}, {"$set": {"read": True}})
    return {"ok": True}


@api.post("/notifications/clear")
async def clear_notifications(u=Depends(ANY)):
    query = {"$or": [{"for_user": u["id"]}]}
    if u["role"] in {"owner", "admin"}:
        query["$or"].append({"for_role": u["role"]})
    await db.notifications.update_many({**query, "read": False}, {"$set": {"read": True}})
    return {"ok": True}


class PhotoIn(BaseModel):
    photo: str


@api.put("/users/{uid}/photo")
async def update_user_photo(uid: str, body: PhotoIn, request: Request, u=Depends(SUPER)):
    url = await store_photo(body.photo, "profiles", uid)
    await db.users.update_one({"id": uid}, {"$set": {"photo": url}})
    await audit_event("users.photo_update", request, u["id"], detail=f"target={uid}")
    return {"photo": url}


class UserUpdateIn(BaseModel):
    name: Optional[str] = None
    username: Optional[str] = None
    email: Optional[str] = None
    whatsapp: Optional[str] = None
    banks: Optional[list] = None
    password: Optional[str] = None
    pin: Optional[str] = None
    role: Optional[str] = None
    active: Optional[bool] = None
    photo: Optional[str] = None


@api.put("/users/{uid}")
async def admin_update_user(uid: str, body: UserUpdateIn, request: Request, u=Depends(SUPER)):
    target = await db.users.find_one({"id": uid}, NOID)
    if not target:
        raise HTTPException(404, "Akun tidak ditemukan")
    if uid == u["id"] and (body.active is False or (body.role and body.role != "owner")):
        raise HTTPException(400, "Owner tidak dapat menonaktifkan atau menurunkan role akunnya sendiri")
    upd = {}
    if body.photo and (not body.photo.startswith("data:image/") or len(body.photo) > 3_000_000):
        raise HTTPException(400, "Foto harus berupa gambar inline maksimal 2 MB")
    if body.banks and len(body.banks) > 3:
        raise HTTPException(400, "Maksimal tiga rekening bank")
    for k in ("name", "username", "email", "whatsapp", "banks", "role", "active", "photo"):
        v = getattr(body, k)
        if v is not None or (k == "photo" and k in body.model_fields_set):
            if k == "role" and v not in VALID_ROLES:
                raise HTTPException(400, "Role tidak valid")
            if k == "username":
                v = v.strip().lower()
                existing = await db.users.find_one({"username": v, "id": {"$ne": uid}})
                if existing:
                    raise HTTPException(409, "Username sudah digunakan")
            upd[k] = v.lower() if k == "email" else v
    if body.password:
        upd["password_hash"] = hash_pw(body.password)
    if body.pin:
        if len(body.pin) != 6 or not body.pin.isdigit():
            raise HTTPException(400, "PIN harus berisi 6 angka")
        upd["pin_hash"] = hash_pw(body.pin)
    if upd:
        await db.users.update_one({"id": uid}, {"$set": upd})
        if {"role", "active", "password_hash", "pin_hash"}.intersection(upd):
            session_filter = {"user_id": uid, "revoked": {"$ne": True}}
            # A self-service owner update must not revoke the session carrying the request.
            # Other sessions are still revoked after credential/privilege changes.
            if uid == u["id"] and u.get("session_id"):
                session_filter["id"] = {"$ne": u["session_id"]}
            await db.sessions.update_many(
                session_filter,
                {"$set": {"revoked": True, "revoked_at": now_iso()}},
            )
        await audit_event("users.update", request, u["id"], detail=f"target={uid}")
    return public_user(await db.users.find_one({"id": uid}))


class WastageIn(BaseModel):
    menu_id: str
    qty: int = Field(gt=0)
    photo: str
    note: str = ""


@api.post("/inventory/wastage")
async def inventory_wastage(body: WastageIn, u=Depends(ANY)):
    if u["role"] == "rider":
        raise HTTPException(403, "Forbidden")
    if not body.photo:
        raise HTTPException(400, "Photo required")
    m = await db.menus.find_one({"id": body.menu_id})
    if not m:
        raise HTTPException(404, "Menu not found")
    url = await store_photo(body.photo, "wastage", uid())
    async def transact(session):
        prev_m = await db.menus.find_one_and_update(
            {"id": body.menu_id, "stock": {"$gte": body.qty}},
            {"$inc": {"stock": -body.qty}},
            projection=NOID,
            return_document=ReturnDocument.BEFORE,
            session=session,
        )
        if not prev_m:
            raise HTTPException(400, f"Stok {m['name']} tidak cukup untuk wastage {body.qty}")
        before = prev_m.get("stock", 0)
        after = before - body.qty
        doc = {"id": uid(), "menu_id": prev_m["id"], "menu_name": prev_m["name"], "type": "wastage", "qty": body.qty, "before": before, "after": after,
               "photo_url": url, "note": body.note, "date": datetime.now(WIB).strftime("%Y-%m-%d"), "time": now_wib(), "user": u["name"], "created_at": now_iso()}
        await db.menu_stock_tx.insert_one(doc, session=session)
        doc.pop("_id", None)
        return doc

    return await pos_run_transaction(transact)


# ---------- AI Sales Coach ----------
class CoachIn(BaseModel):
    message: str
    lat: Optional[float] = None
    lng: Optional[float] = None
    provider: Optional[str] = "llama"
    session_id: Optional[str] = None


class CoachSessionIn(BaseModel):
    provider: Optional[str] = "llama"


class CoachSessionRenameIn(BaseModel):
    title: str = Field(min_length=1, max_length=80)


def _overpass(lat: float, lng: float):
    q = f"""[out:json][timeout:8];(node(around:1500,{lat},{lng})[amenity~"school|university|college|hospital|marketplace|bus_station|place_of_worship|office|food_court"];node(around:1500,{lat},{lng})[shop~"mall|supermarket|department_store"];node(around:1500,{lat},{lng})[leisure~"park|sports_centre|stadium"];node(around:1500,{lat},{lng})[railway=station];node(around:1500,{lat},{lng})[public_transport=station];);out 25;"""
    hdr = {"User-Agent": "SIFOURAM/1.0"}
    for url in ("https://overpass-api.de/api/interpreter", "https://overpass.private.coffee/api/interpreter", "https://overpass.kumi.systems/api/interpreter"):
        try:
            r = requests.post(url, data={"data": q}, timeout=8, headers=hdr)
            if r.status_code != 200:
                continue
            out = []
            for e in r.json().get("elements", []):
                t = e.get("tags", {})
                if t.get("name"):
                    out.append({"name": t["name"], "type": t.get("amenity") or t.get("shop") or t.get("leisure") or t.get("railway") or t.get("public_transport"), "lat": e["lat"], "lng": e["lon"]})
            return out[:15]
        except Exception:
            continue
    return []


def _area_name(lat: float, lng: float) -> str:
    try:
        r = requests.get("https://nominatim.openstreetmap.org/reverse", params={"lat": lat, "lon": lng, "format": "json", "zoom": 16}, timeout=6, headers={"User-Agent": "SIFOURAM/1.0"}).json()
        a = r.get("address", {})
        return ", ".join(x for x in [a.get("neighbourhood") or a.get("suburb"), a.get("city_district") or a.get("village"), a.get("city") or a.get("county")] if x)
    except Exception:
        return ""


@api.get("/coach/sessions")
async def coach_sessions(u=Depends(ANY)):
    return await db.coach_sessions.find(
        {"user_id": u["id"]},
        NOID,
    ).sort("updated_at", -1).limit(50).to_list(50)


@api.post("/coach/sessions")
async def create_coach_session(body: CoachSessionIn, u=Depends(ANY)):
    session = {
        "id": uid(),
        "user_id": u["id"],
        "title": "Chat baru",
        "provider": body.provider or "gpt",
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    await db.coach_sessions.insert_one(session.copy())
    return session


@api.get("/coach/sessions/{session_id}/messages")
async def coach_session_messages(session_id: str, u=Depends(ANY)):
    session = await db.coach_sessions.find_one({"id": session_id, "user_id": u["id"]}, NOID)
    if not session:
        raise HTTPException(404, "Sesi chat tidak ditemukan")
    messages = await db.coach_chats.find(
        {"user_id": u["id"], "session_id": session_id},
        NOID,
    ).sort("created_at", -1).limit(100).to_list(100)
    return list(reversed(messages))


@api.put("/coach/sessions/{session_id}")
async def rename_coach_session(session_id: str, body: CoachSessionRenameIn, u=Depends(ANY)):
    result = await db.coach_sessions.update_one(
        {"id": session_id, "user_id": u["id"]},
        {"$set": {"title": body.title.strip(), "updated_at": now_iso()}},
    )
    if not result.matched_count:
        raise HTTPException(404, "Sesi chat tidak ditemukan")
    return {"ok": True}


@api.delete("/coach/sessions/{session_id}")
async def delete_coach_session(session_id: str, u=Depends(ANY)):
    result = await db.coach_sessions.delete_one({"id": session_id, "user_id": u["id"]})
    if not result.deleted_count:
        raise HTTPException(404, "Sesi chat tidak ditemukan")
    await db.coach_chats.delete_many({"user_id": u["id"], "session_id": session_id})
    return {"ok": True}


@api.get("/coach/history")
async def coach_history(session_id: Optional[str] = None, u=Depends(ANY)):
    if not session_id:
        raise HTTPException(400, "Pilih sesi chat terlebih dahulu")
    session = await db.coach_sessions.find_one({"id": session_id, "user_id": u["id"]}, NOID)
    if not session:
        raise HTTPException(404, "Sesi chat tidak ditemukan")
    return await db.coach_chats.find(
        {"user_id": u["id"], "session_id": session_id},
        NOID,
    ).sort("created_at", -1).limit(100).to_list(100)


@api.post("/coach/chat")
async def coach_chat(body: CoachIn, u=Depends(ANY)):
    models = {
        "llama": "llama-3.3-70b-versatile",
        "llama-70b": "llama-3.3-70b-versatile",
        "mixtral": "mixtral-8x7b-32768",
        "gemma": "gemma2-9b-it",
    }
    provider = body.provider or "llama"
    if provider not in models:
        raise HTTPException(400, "Model yang dipilih tidak tersedia di penyedia AI ini.")
    if not body.message.strip():
        raise HTTPException(400, "Pesan tidak boleh kosong.")
    if len(body.message) > 4000:
        raise HTTPException(400, "Pesan terlalu panjang (maksimal 4000 karakter).")
    if ((body.lat is None) != (body.lng is None) or
            (body.lat is not None and not (-90 <= body.lat <= 90 and -180 <= body.lng <= 180))):
        raise HTTPException(400, "Koordinat lokasi tidak valid.")
    if not os.environ.get("GROQ_API_KEY", "").strip():
        raise HTTPException(503, "AI Coach belum dikonfigurasi. Hubungi administrator.")
    d = datetime.now(WIB).strftime("%Y-%m-%d")
    st = await pos_stock(u["id"], d) if u["role"] == "rider" else {"items": []}
    sold = sum(i["sold"] for i in st["items"])
    remaining = ", ".join(f"{i['name']} {i['remaining']}" for i in st["items"] if i["remaining"] > 0) or "-"
    pois = await run_in_threadpool(_overpass, body.lat, body.lng) if body.lat is not None else []
    area = await run_in_threadpool(_area_name, body.lat, body.lng) if body.lat is not None else ""
    poi_txt = "\n".join(f"- {p['name']} ({p['type']})" for p in pois) or "(daftar POI tidak tersedia; jangan menyebut lokasi tertentu sebagai terdekat)"
    session_id = body.session_id
    session = None
    created_session = False
    if session_id:
        session = await db.coach_sessions.find_one(
            {"id": session_id, "user_id": u["id"]},
            NOID,
        )
        if not session:
            raise HTTPException(404, "Sesi chat tidak ditemukan")
    else:
        session = {
            "id": uid(),
            "user_id": u["id"],
            "title": "Chat baru",
            "provider": provider,
            "created_at": now_iso(),
            "updated_at": now_iso(),
        }
        await db.coach_sessions.insert_one(session.copy())
        session_id = session["id"]
        created_session = True
    hist = await db.coach_chats.find(
        {"user_id": u["id"], "session_id": session_id},
        NOID,
    ).sort("created_at", -1).limit(6).to_list(6)
    hist_txt = "\n".join(f"Rider: {h['message']}\nCoach: {h['reply'][:300]}" for h in reversed(hist))
    system = ("Kamu adalah Coach SI FOUR A.M, asisten untuk tim kopi gerobak. Bantu pengguna berdasarkan peran dan informasi yang tersedia, tanpa mengaku telah melakukan tindakan atau mengakses data yang tidak diberikan. "
              "Jawab dengan bahasa yang digunakan pengguna, ringkas, dan jujur bila informasi belum tersedia. Untuk riset kompetitor, jangan mengarang fakta terkini atau sumber; sarankan verifikasi. "
              "Berikan saran penjualan praktis. Gunakan lokasi hanya dari daftar POI yang tersedia, jangan mengarang lokasi atau jaraknya. "
              "Untuk motivasi Islami, boleh merujuk Al-Qur'an atau hadis jika yakin sumbernya; sebutkan rujukan yang tepat, jangan mengarang kutipan atau mengklaim kepastian apabila tidak yakin. Hormati pilihan dan keyakinan pengguna. "
              "Kamu hanya memberikan saran, bukan menyimpan transaksi, menjadwalkan publikasi, mengirim pesan, atau melakukan deployment. "
              f"\nKONTEKS: waktu {datetime.now(WIB).strftime('%A %H:%M')} WIB. Lokasi rider: {area or 'tidak diketahui'}. User: {u['name']} ({u['role']}). Terjual hari ini {sold} cup (target 50). Sisa stok: {remaining}.\nPOI radius 1,5 km:\n{poi_txt}\n\nRiwayat:\n{hist_txt}")
    try:
        from groq import AsyncGroq
        groq_client = AsyncGroq(api_key=os.environ["GROQ_API_KEY"].strip(), timeout=30.0, max_retries=0)
        completion = await groq_client.chat.completions.create(
            model=models[provider],
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": body.message},
            ],
            temperature=0.8,
            max_tokens=600,
        )
        reply = completion.choices[0].message.content
        if not isinstance(reply, str) or not reply.strip():
            raise ValueError("Empty model response")
    except Exception as error:
        if created_session:
            await db.coach_sessions.delete_one({"id": session_id, "user_id": u["id"]})
        logger.warning("Coach model request failed (%s)", type(error).__name__)
        raise HTTPException(502, "AI Coach tidak dapat merespons saat ini. Coba lagi nanti.") from error
    title = session["title"]
    if title == "Chat baru":
        title = body.message.strip().replace("\n", " ")[:48] or "Chat baru"
    await db.coach_sessions.update_one(
        {"id": session_id, "user_id": u["id"]},
        {"$set": {"title": title, "provider": provider, "updated_at": now_iso()}},
    )
    doc = {"id": uid(), "user_id": u["id"], "session_id": session_id, "message": body.message, "reply": reply, "provider": provider, "pois": pois, "area": area, "sold": sold, "created_at": now_iso()}
    await db.coach_chats.insert_one(doc)
    doc.pop("_id", None)
    return doc


class PromoIn(BaseModel):
    theme: Optional[str] = None


@api.post("/promo/idea")
async def promo_idea(body: PromoIn, u=Depends(SUPER)):
    from groq import AsyncGroq
    system = ("Kamu copywriter promosi WhatsApp untuk 'SI FOUR AM', kopi gerobak keliling (Rp5.000–12.000/cup, ada bundling 4 cup Rp45.000 & 10 cup Rp110.000). "
              "Buat 1 pesan promo WhatsApp Bahasa Indonesia yang singkat (maks 60 kata), hangat, persuasif, pakai emoji secukupnya, sebut nama toko SI FOUR AM, ada ajakan beli & sebut bundling. "
              "Boleh pakai token {nama} sebagai sapaan nama pelanggan. Jangan pakai placeholder kurung siku lain. Balas HANYA teks pesannya saja.")
    groq_client = AsyncGroq(api_key=os.environ.get("GROQ_API_KEY"))
    try:
        completion = await groq_client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": body.theme or "promo menarik hari ini untuk menarik pelanggan"},
            ],
            temperature=0.9,
            max_tokens=200,
        )
        text = completion.choices[0].message.content
    except Exception as error:
        logger.exception("Promo generation failed")
        raise HTTPException(424, "AI promo belum dapat merespons. Coba lagi.") from error
    return {"text": text}


# ---------- Aggregations ----------
async def daily_summaries(start: str, end: str, rider_id: Optional[str] = None, session=None):
    """One record per (rider, date): deposit wins over POS sales."""
    q: Dict[str, Any] = {"date": {"$gte": start, "$lte": end}}
    if rider_id:
        q["rider_id"] = rider_id
    recs: Dict[str, dict] = {}
    async for d in db.deposits.find(q, NOID, session=session):
        recs[f"{d['rider_id']}|{d['date']}"] = {"rider_id": d["rider_id"], "rider_name": d["rider_name"], "date": d["date"], "cups": d["total_cups"],
                                                 "cash": d["total_cash"], "qris": d["total_qris"], "source": "deposit",
                                                 "menu": {r["name"]: r["total_sold"] for r in d["rows"]}}
    async for s in db.sales.find(q, NOID, session=session):
        k = f"{s['rider_id']}|{s['date']}"
        if k in recs and recs[k]["source"] == "deposit":
            continue
        r = recs.setdefault(k, {"rider_id": s["rider_id"], "rider_name": s["rider_name"], "date": s["date"], "cups": 0, "cash": 0, "qris": 0, "source": "pos", "menu": {}})
        r["cups"] += s["cups"]
        payments = sale_payment_breakdown(s)
        r["cash"] += payments["cash"]
        r["qris"] += payments["qris"]
        for it in s["items"]:
            r["menu"][it["name"]] = r["menu"].get(it["name"], 0) + it["qty"]
    return list(recs.values())


DEFAULT_RIDER_RANKS = [
    ("Herald", 0, 1750000, 20000, 0.00),
    ("Warriors", 1750000, 2520000, 30000, 0.05),
    ("Masters", 2520000, 3220000, 35000, 0.07),
    ("Divine", 3220000, 4000000, 40000, 0.10),
    ("Immortal", 4000000, None, 50000, 0.15),
]


def serialize_rank_revision(doc: dict) -> dict:
    return {
        "revision": doc["revision"],
        "created_at": doc["created_at"],
        "created_by": doc["created_by"],
        "ranks": [
            {"name": name, "minimum": minimum, "maximum": maximum, "attendance_benefit": attendance, "commission_pct": commission}
            for name, minimum, maximum, attendance, commission in doc["ranks"]
        ],
    }


async def create_rank_revision(ranks: List[tuple], created_by: str, session=None, created_at=None):
    last = await db.rank_revisions.find({}, NOID, session=session).sort("revision", -1).limit(1).to_list(1)
    revision = (last[0]["revision"] + 1) if last else 1
    doc = {
        "id": uid(),
        "revision": revision,
        "ranks": [list(rank) for rank in ranks],
        "created_by": created_by,
        "created_at": created_at or now_iso(),
    }
    await db.rank_revisions.insert_one(doc, session=session)
    return {**doc, "ranks": list(ranks)}


async def current_rank_revision(session=None) -> dict:
    current = await db.rank_revisions.find_one(
        {"revision": {"$exists": True}}, NOID, session=session, sort=[("revision", -1)]
    )
    if current:
        current["ranks"] = [tuple(rank) for rank in current["ranks"]]
        return current

    legacy = await db.system_settings.find_one({"key": "rider_ranks"}, NOID, session=session)
    if legacy and isinstance(legacy.get("value"), list):
        try:
            ranks = [tuple(rank) for rank in legacy["value"]]
            if len(ranks) != len(DEFAULT_RIDER_RANKS) or [rank[0] for rank in ranks] != [rank[0] for rank in DEFAULT_RIDER_RANKS]:
                raise ValueError
            return {"revision": 0, "created_at": legacy.get("updated_at", "1970-01-01"), "created_by": legacy.get("updated_by", "system"), "ranks": ranks}
        except (TypeError, ValueError):
            raise HTTPException(409, "Konfigurasi rank lama perlu migrasi sebelum payroll dihitung")
    return {"revision": 0, "created_at": "1970-01-01", "created_by": "system", "ranks": list(DEFAULT_RIDER_RANKS)}


async def rank_revision_for_date(date: str, session=None) -> dict:
    revisions = await db.rank_revisions.find({}, NOID, session=session).sort("revision", -1).to_list(None)
    if revisions:
        selected = next((rev for rev in revisions if rev["created_at"][:10] <= date), None)
        if not selected:
            raise HTTPException(409, "Revisi rank untuk periode ini tidak tersedia; perlu migrasi historis")
        return {**selected, "ranks": [tuple(rank) for rank in selected["ranks"]]}
    revision = await current_rank_revision(session=session)
    if revision["created_at"][:10] > date:
        raise HTTPException(409, "Revisi rank untuk periode ini tidak tersedia; perlu migrasi historis")
    return revision


@api.get("/rider-ranks")
async def get_rider_ranks(u=Depends(ANY)):
    revision = await current_rank_revision()
    return serialize_rank_revision(revision)["ranks"]


@api.put("/rider-ranks")
async def update_rider_ranks(body: List[Dict[str, Any]], u=Depends(SUPER)):
    current = await current_rank_revision()
    import math
    expected = [rank[0] for rank in current["ranks"]]
    if len(body) != len(expected) or [str(rank.get("name")) for rank in body] != expected:
        raise HTTPException(400, "Urutan rank tidak valid")
    normalized = []
    last_minimum = -1
    for index, rank in enumerate(body):
        values = [rank.get("minimum", -1), rank.get("maximum"), rank.get("attendance_benefit", -1), rank.get("commission_pct", -1)]
        if any(isinstance(value, bool) for value in values):
            raise HTTPException(400, "Nilai target rank tidak valid")
        try:
            minimum = float(values[0])
            maximum = float(values[1]) if values[1] is not None else None
            attendance = float(values[2])
            commission = float(values[3])
        except (TypeError, ValueError, OverflowError):
            raise HTTPException(400, "Nilai target rank tidak valid")
        if not all(math.isfinite(value) for value in (minimum, attendance, commission)) or (maximum is not None and not math.isfinite(maximum)):
            raise HTTPException(400, "Nilai target rank tidak valid")
        if minimum < 0 or attendance < 0 or not 0 <= commission <= 1 or minimum < last_minimum:
            raise HTTPException(400, "Nilai target rank tidak valid")
        if (index < len(body) - 1 and (maximum is None or maximum <= minimum)) or (index == len(body) - 1 and maximum is not None) or (index == 0 and minimum != 0) or (index > 0 and normalized[-1][2] != minimum):
            raise HTTPException(400, "Batas maksimum rank tidak valid")
        normalized.append((expected[index], minimum, maximum, attendance, commission))
        last_minimum = minimum

    async def transact(session):
        await pos_acquire_lock("rider-ranks", session)
        latest = await current_rank_revision(session=session)
        if latest["ranks"] != current["ranks"]:
            raise HTTPException(409, "Konfigurasi rank sedang diperbarui, coba lagi")
        if latest["revision"] == 0:
            await create_rank_revision(latest["ranks"], latest["created_by"], session=session, created_at=latest["created_at"])
        return await create_rank_revision(normalized, u["id"], session=session)

    revision = await pos_run_transaction(transact)
    return serialize_rank_revision(revision)["ranks"]


def rider_rank_for(gross: float, ranks: Optional[List[tuple]] = None) -> dict:
    for index, (name, minimum, maximum, attendance, commission) in enumerate(ranks or DEFAULT_RIDER_RANKS):
        if maximum is None or gross < maximum:
            rank_list = ranks or DEFAULT_RIDER_RANKS
            next_rank = rank_list[index + 1] if index + 1 < len(rank_list) else None
            return {
                "name": name,
                "minimum": minimum,
                "maximum": maximum,
                "attendance_benefit": attendance,
                "commission_pct": commission,
                "next": {
                    "name": next_rank[0],
                    "minimum": next_rank[1],
                } if next_rank else None,
            }
    return {}


def tier_for(gross: float, days: int, ranks: Optional[List[tuple]] = None):
    del days
    rank = rider_rank_for(gross, ranks)
    return rank.get("name", "Herald"), rank.get("commission_pct", 0.0)


@api.get("/rider-rank")
async def rider_rank(start: str, end: str, rider_id: Optional[str] = None, u=Depends(ANY)):
    target_id = u["id"] if u["role"] == "rider" else rider_id
    if not target_id:
        raise HTTPException(400, "Pilih rider")
    async with await client.start_session() as session:
        async with session.start_transaction(read_concern=ReadConcern("snapshot")):
            recs = await daily_summaries(start, end, target_id, session=session)
            gross = sum(item["cash"] + item["qris"] for item in recs)
            attendance_days = await db.attendance.count_documents(
                {"rider_id": target_id, "date": {"$gte": start, "$lte": end}}, session=session
            )
            revision = await rank_revision_for_date(end, session=session)
    rank = rider_rank_for(gross, revision["ranks"])
    next_minimum = rank.get("next", {}).get("minimum") if rank.get("next") else None
    return {
        "rider_id": target_id,
        "start": start,
        "end": end,
        "gross": gross,
        "attendance_days": attendance_days,
        "rank": rank,
        "tiers": [{"name": name, "minimum": minimum, "attendance_benefit": attendance, "commission_pct": commission}
                  for name, minimum, _maximum, attendance, commission in revision["ranks"]],
        "attendance_total": rank.get("attendance_benefit", 0) * attendance_days,
        "commission": round(gross * rank.get("commission_pct", 0)),
        "main_estimated_commission": round(
            rank.get("attendance_benefit", 0) * attendance_days
            + gross * rank.get("commission_pct", 0)
        ),
        "progress": 100 if not next_minimum else round(min(100, gross / next_minimum * 100), 1),
        "remaining": 0 if not next_minimum else max(0, next_minimum - gross),
    }


@api.get("/reports/sales")
async def sales_report(
    start: str,
    end: str,
    payment_method: Optional[str] = None,
    order_type: Optional[str] = None,
    sale_kind: Optional[str] = None,
    service_type: Optional[str] = None,
    rider_id: Optional[str] = None,
    u=Depends(REPORTS),
):
    try:
        start_date = datetime.strptime(validate_iso_date(start), "%Y-%m-%d").date()
        end_date = datetime.strptime(validate_iso_date(end), "%Y-%m-%d").date()
    except ValueError:
        raise HTTPException(400, "Format tanggal harus YYYY-MM-DD")
    if start_date > end_date:
        raise HTTPException(400, "Tanggal mulai tidak boleh setelah tanggal akhir")
    if payment_method not in (None, "all", "cash", "qris"):
        raise HTTPException(400, "Metode pembayaran tidak valid")
    if (sale_kind or order_type) not in (None, "all", "regular", "bundling"):
        raise HTTPException(400, "Jenis pesanan tidak valid")
    if service_type not in (None, "all", "takeaway", "dine_in", "online"):
        raise HTTPException(400, "Layanan pesanan tidak valid")
    query: Dict[str, Any] = {"date": {"$gte": start, "$lte": end}}
    if rider_id and rider_id != "all":
        query["rider_id"] = rider_id
    rows = await db.sales.find(query, NOID).sort([("date", 1), ("time", 1)]).to_list(5000)
    menu_info = {menu["id"]: menu for menu in await menus_full()}
    menu_costs = {menu_id: menu.get("cost", 0) for menu_id, menu in menu_info.items()}
    filtered = []
    for sale in rows:
        current_sale_kind = "bundling" if any(item.get("bundle") for item in sale["items"]) else "regular"
        requested_sale_kind = sale_kind or order_type
        if requested_sale_kind and requested_sale_kind != "all" and current_sale_kind != requested_sale_kind:
            continue
        current_service_type = sale.get("order_type") or "takeaway"
        if service_type and service_type != "all" and current_service_type != service_type:
            continue
        payments = sale_payment_breakdown(sale)
        if payment_method and payment_method != "all" and not payments.get(payment_method, 0):
            continue
        sale["sale_kind"] = current_sale_kind
        sale["service_type"] = current_service_type
        sale["report_amount"] = payments.get(payment_method, 0) if payment_method and payment_method != "all" else sale["total"]
        sale["payment_breakdown"] = payments
        sale["report_payment_breakdown"] = {
            method: value if payment_method in (None, "all", method) else 0
            for method, value in payments.items()
        }
        filtered.append(sale)
    by_date: Dict[str, float] = {}
    by_payment: Dict[str, float] = {}
    by_type: Dict[str, float] = {}
    by_service: Dict[str, float] = {}
    by_hour: Dict[str, dict] = {}
    products: Dict[str, dict] = {}
    transactions = []
    for sale in filtered:
        amount = sale["report_amount"]
        allocation = amount / sale["total"] if sale["total"] else 0
        by_date[sale["date"]] = by_date.get(sale["date"], 0) + amount
        for method, value in sale["report_payment_breakdown"].items():
            if value:
                by_payment[method] = by_payment.get(method, 0) + value
        kind = sale["sale_kind"]
        by_type[kind] = by_type.get(kind, 0) + amount
        service = sale["service_type"]
        by_service[service] = by_service.get(service, 0) + amount
        hour = (sale.get("time") or "00:00")[:2]
        hour_row = by_hour.setdefault(hour, {"hour": f"{hour}:00", "transactions": 0, "revenue": 0})
        hour_row["transactions"] += 1
        hour_row["revenue"] += amount
        transactions.append({
            "id": sale["id"],
            "date": sale["date"],
            "time": sale.get("time", "-"),
            "rider_id": sale.get("rider_id", ""),
            "rider_name": sale.get("rider_name", "-"),
            "receipt_no": sale.get("receipt_no", "-"),
            "cups": round(sale.get("cups", 0) * allocation, 1),
            "payment_method": sale.get("payment_method", "-"),
            "order_type": service,
            "sale_kind": kind,
            "cash": sale["report_payment_breakdown"]["cash"],
            "qris": sale["report_payment_breakdown"]["qris"],
            "total": amount,
        })
        for item in sale["items"]:
            if item.get("bundle"):
                names = item.get("component_names", {})
                cup_total = sum(names.values()) or 1
                components = item.get("components", {})
                for menu_id, quantity in components.items():
                    name = menu_info.get(menu_id, {}).get("name", menu_id)
                    item_row = products.setdefault(
                        name,
                        {"name": name, "qty": 0, "revenue": 0, "hpp": 0},
                    )
                    item_row["qty"] += quantity * allocation
                    item_row["revenue"] += item["subtotal"] * quantity / cup_total * allocation
                    item_row["hpp"] += menu_costs.get(menu_id, 0) * quantity * allocation
            else:
                item_row = products.setdefault(
                    item["name"],
                    {"name": item["name"], "qty": 0, "revenue": 0, "hpp": 0},
                )
                item_row["qty"] += item["qty"] * allocation
                item_row["revenue"] += item["subtotal"] * allocation
                item_row["hpp"] += menu_costs.get(item.get("menu_id"), 0) * item["qty"] * allocation
    total_revenue = sum(sale["report_amount"] for sale in filtered)
    for item in products.values():
        item["qty"] = round(item["qty"], 1)
        item["revenue"] = round(item["revenue"])
        item["hpp"] = round(item["hpp"])
        item["profit"] = item["revenue"] - item["hpp"]
        item["share"] = round(item["revenue"] / total_revenue * 100, 1) if total_revenue else 0
    product_rows = sorted(products.values(), key=lambda item: (-item["revenue"], -item["qty"]))
    for index, item in enumerate(product_rows, start=1):
        item["rank"] = index
    return {
        "filters": {
            "start": start,
            "end": end,
            "payment_method": payment_method,
            "sale_kind": sale_kind or order_type,
            "service_type": service_type,
            "rider_id": rider_id,
        },
        "transactions": len(filtered),
        "total_cups": round(sum(row["cups"] for row in transactions), 1),
        "revenue": total_revenue,
        "average_order": round(total_revenue / len(filtered)) if filtered else 0,
        "discount": round(sum(sale.get("discount", 0) for sale in filtered)),
        "daily_revenue": [{"date": key, "revenue": value} for key, value in sorted(by_date.items())],
        "payment_distribution": [{"name": key.upper(), "value": value} for key, value in by_payment.items()],
        "order_distribution": [{"name": key, "value": value} for key, value in by_type.items()],
        "service_distribution": [{"name": key, "value": value} for key, value in by_service.items()],
        "hourly": [by_hour[key] for key in sorted(by_hour)],
        "products": product_rows,
        "top_product": product_rows[0] if product_rows else None,
        "transaction_rows": transactions,
    }


@api.get("/reports/operations")
async def operations_report(kind: str, start: str, end: str, u=Depends(REPORTS)):
    date_query = {"date": {"$gte": start, "$lte": end}}
    if kind == "wastage":
        rows = await db.menu_stock_tx.find({**date_query, "type": "wastage"}, NOID).to_list(2000)
        menus = {menu["id"]: menu for menu in await db.menus.find({}, NOID).to_list(500)}
        output = []
        reasons: Dict[str, float] = {}
        for row in rows:
            menu = menus.get(row.get("menu_id"), {})
            value = round(row.get("qty", 0) * menu.get("cost", menu.get("price", 0)))
            reason = row.get("note") or "Tanpa alasan"
            reasons[reason] = reasons.get(reason, 0) + value
            output.append({**row, "value": value, "reason": reason})
        output.sort(key=lambda row: -row["value"])
        largest_reason = max(reasons, key=reasons.get) if reasons else "—"
        return {
            "kind": kind,
            "rows": output,
            "summary": {
                "total_value": sum(row["value"] for row in output),
                "count": len(output),
                "largest_reason": largest_reason,
                "largest_reason_value": reasons.get(largest_reason, 0),
            },
        }
    if kind == "purchases":
        rows = await db.inventory_tx.find({**date_query, "type": "in"}, NOID).to_list(2000)
        rows.sort(key=lambda row: (row.get("date", ""), row.get("time", "")), reverse=True)
        suppliers = {row.get("supplier") or "Tanpa supplier" for row in rows}
        return {
            "kind": kind,
            "rows": rows,
            "summary": {
                "total_cost": sum(row.get("cost", 0) for row in rows),
                "count": len(rows),
                "supplier_count": len(suppliers) if rows else 0,
            },
        }
    if kind == "opname":
        rows = await db.inventory_tx.find({**date_query, "type": "opname"}, NOID).to_list(2000)
        materials = {item["id"]: item for item in await db.materials.find({}, NOID).to_list(500)}
        output = []
        for row in rows:
            material = materials.get(row["material_id"], {})
            unit_cost = material.get("pack_price", 0) / (material.get("pack_qty") or 1)
            difference = row.get("after", 0) - row.get("before", 0)
            output.append({**row, "difference": difference, "difference_value": round(difference * unit_cost)})
        positive = sum(row["difference_value"] for row in output if row["difference_value"] > 0)
        negative = abs(sum(row["difference_value"] for row in output if row["difference_value"] < 0))
        return {
            "kind": kind,
            "rows": output,
            "summary": {
                "count": len(output),
                "positive_value": positive,
                "negative_value": negative,
                "accuracy": max(0, round(100 - (sum(abs(row["difference"]) for row in output) / sum(max(row.get("before", 0), 1) for row in output) * 100), 1)) if output else None,
            },
        }
    if kind == "inventory":
        materials = await db.materials.find({}, NOID).to_list(500)
        menus = await menus_full()
        material_rows = [{
            "name": material["name"],
            "category": material.get("category", "raw"),
            "type": "Bahan baku",
            "qty": material.get("stock", 0),
            "unit": material.get("unit", ""),
            "unit_cost": round(material.get("pack_price", 0) / (material.get("pack_qty") or 1)),
            "value": round(material.get("stock", 0) / material.get("pack_qty") * material.get("pack_price", 0)) if material.get("pack_qty") else 0,
        } for material in materials]
        menu_rows = [{
            "name": menu["name"],
            "category": "Produk",
            "type": "Produk",
            "qty": menu.get("stock", 0),
            "unit": "cup",
            "unit_cost": menu.get("cost", 0),
            "value": round(menu.get("stock", 0) * menu.get("cost", 0)),
        } for menu in menus]
        rows = sorted(material_rows + menu_rows, key=lambda row: -row["value"])
        return {
            "kind": kind,
            "rows": rows,
            "summary": {
                "total_value": sum(row["value"] for row in rows),
                "product_value": sum(row["value"] for row in menu_rows),
                "material_value": sum(row["value"] for row in material_rows),
                "item_count": len(rows),
            },
        }
    raise HTTPException(400, "Jenis laporan tidak valid")


@api.get("/dashboard/summary")
async def dashboard_summary(start: str, end: str, rider_id: Optional[str] = None, u=Depends(ANY)):
    if u["role"] == "rider":
        rider_id = u["id"]
    recs = await daily_summaries(start, end, rider_id)
    by_rider: Dict[str, dict] = {}
    by_date: Dict[str, dict] = {}
    by_menu: Dict[str, int] = {}
    for r in recs:
        br = by_rider.setdefault(r["rider_id"], {"rider_id": r["rider_id"], "rider_name": r["rider_name"], "cups": 0, "cash": 0, "qris": 0, "days": 0})
        br["cups"] += r["cups"]; br["cash"] += r["cash"]; br["qris"] += r["qris"]; br["days"] += 1
        bd = by_date.setdefault(r["date"], {"date": r["date"], "cups": 0, "cash": 0, "qris": 0})
        bd["cups"] += r["cups"]; bd["cash"] += r["cash"]; bd["qris"] += r["qris"]
        for k, v in r["menu"].items():
            by_menu[k] = by_menu.get(k, 0) + v
    exp_q = {"date": {"$gte": start, "$lte": end}}
    expenses = await db.expenses.find(exp_q, NOID).to_list(1000) if u["role"] != "rider" else []
    purchases = await db.inventory_tx.find({**exp_q, "type": "in"}, NOID).to_list(1000) if u["role"] != "rider" else []
    invoices = await db.invoices.find(exp_q, NOID).to_list(1000) if u["role"] == "owner" else []
    total_exp = sum(e["amount"] for e in expenses if e.get("type", "expense") == "expense") + sum(p["cost"] for p in purchases)
    inv_income = sum(i["total"] for i in invoices)
    for bd in by_date.values():
        bd["expenses"] = sum(e["amount"] for e in expenses if e["date"] == bd["date"] and e.get("type", "expense") == "expense") + sum(p["cost"] for p in purchases if p["date"] == bd["date"])
    return {"cups": sum(r["cups"] for r in recs), "cash": sum(r["cash"] for r in recs), "qris": sum(r["qris"] for r in recs), "invoice_income": inv_income,
            "expenses": total_exp, "transactions": await db.sales.count_documents({**exp_q, **({"rider_id": rider_id} if rider_id else {})}),
            "by_rider": sorted(by_rider.values(), key=lambda x: -(x["cash"] + x["qris"])), "by_date": sorted(by_date.values(), key=lambda x: x["date"]),
            "by_menu": sorted([{"name": k, "qty": v} for k, v in by_menu.items()], key=lambda x: -x["qty"]), "days": len(set(r["date"] for r in recs))}


@api.get("/salary")
async def salary(start: str, end: str, rider_id: Optional[str] = None, u=Depends(ANY)):
    return await calculate_salary(start, end, rider_id, u)


async def calculate_salary(start: str, end: str, rider_id: Optional[str], u: dict, session=None, payroll_history=False):
    if u["role"] == "rider":
        rider_id = u["id"]
    rider_query = {"role": "rider", "active": {"$ne": False}, "pending_approval": {"$ne": True}, **({"id": rider_id} if rider_id else {})}
    if payroll_history:
        rider_query.pop("active")
    projection = {"_id": 0, "password_hash": 0, "pin_hash": 0}
    att_q = {"date": {"$gte": start, "$lte": end}}
    if rider_id:
        att_q["rider_id"] = rider_id
    if session is not None:
        riders = await db.users.find(rider_query, projection, session=session).to_list(None)
        recs = await daily_summaries(start, end, rider_id, session=session)
        atts = await db.attendance.find(att_q, NOID, session=session).to_list(2000)
        wds = await db.withdrawals.find(att_q, NOID, session=session).to_list(2000)
        revision = await rank_revision_for_date(end, session=session)
    else:
        async with await client.start_session() as read_session:
            async def calculate(snapshot):
                snapshot_riders = await db.users.find(rider_query, projection, session=snapshot).to_list(None)
                snapshot_recs = await daily_summaries(start, end, rider_id, session=snapshot)
                snapshot_atts = await db.attendance.find(att_q, NOID, session=snapshot).to_list(2000)
                snapshot_wds = await db.withdrawals.find(att_q, NOID, session=snapshot).to_list(2000)
                snapshot_revision = await rank_revision_for_date(end, session=snapshot)
                return snapshot_riders, snapshot_recs, snapshot_atts, snapshot_wds, snapshot_revision
            async with read_session.start_transaction(read_concern=ReadConcern("snapshot")):
                riders, recs, atts, wds, revision = await calculate(read_session)
    ranks = revision["ranks"]
    out = []
    for r in riders:
        if payroll_history and r.get("active") is False:
            activity_query = {"rider_id": r["id"], "date": {"$gte": start, "$lte": end}}
            if not any([await db[name].find_one(activity_query, {"_id": 1}, session=session) for name in ("attendance", "sales", "eod", "deposits", "withdrawals")]):
                continue
        mine = [x for x in recs if x["rider_id"] == r["id"]]
        gross = sum(x["cash"] + x["qris"] for x in mine)
        cups = sum(x["cups"] for x in mine)
        att_days = len([a for a in atts if a["rider_id"] == r["id"]])
        rank = rider_rank_for(gross, ranks)
        sale_days = set(x["date"] for x in mine)
        allowance_days = att_days
        allowance = rank.get("attendance_benefit", 0) * allowance_days
        tier, pct = tier_for(gross, att_days, ranks)
        incentive = round(gross * pct)
        aw = sum(w["amount"] for w in wds if w["rider_id"] == r["id"] and w["type"] == "allowance" and w.get("status") != "ditolak")
        iw = sum(w["amount"] for w in wds if w["rider_id"] == r["id"] and w["type"] == "incentive" and w.get("status") != "ditolak")
        next_rank = rank.get("next")
        next_details = next(
            (
                (name, minimum, commission)
                for name, minimum, _maximum, _attendance, commission in ranks
                if next_rank and name == next_rank["name"]
            ),
            None,
        )
        out.append({"rider_id": r["id"], "rider_name": r["name"], "photo": r.get("photo"), "joined_at": r.get("joined_at"), "placement": r.get("placement"),
                    "banks": r.get("banks") or ([{"bank_name": r.get("bank_name"), "bank_account": r.get("bank_account"), "bank_holder": r.get("bank_holder")}] if r.get("bank_name") else []),
                    "gross": gross, "cups": cups, "attendance_days": att_days, "sales_days": len(sale_days), "allowance_days": allowance_days,
                    "allowance": allowance, "allowance_withdrawn": aw, "allowance_available": allowance - aw, "tier": tier, "incentive_pct": pct, "incentive": incentive,
                    "incentive_withdrawn": iw, "incentive_available": incentive - iw, "total_income": allowance + incentive,
                    "rank_revision": revision["revision"],
                    "next_tier": {
                        "name": next_details[0],
                        "threshold": next_details[1],
                        "pct": next_details[2],
                        "min_days": 0,
                        "remaining": max(0, next_details[1] - gross),
                        "progress": round(min(100, gross / next_details[1] * 100), 1),
                    } if next_details else None})
    return {
        "riders": out,
        "tiers": [
            {
                "name": name,
                "threshold": minimum,
                "maximum": maximum,
                "pct": commission,
                "attendance_benefit": attendance,
                "min_days": 0,
            }
            for name, minimum, maximum, attendance, commission in ranks
        ],
        "rank_revision": revision["revision"],
        "rider_count": len(out),
    }


class WeeklyPayrollConfirmIn(BaseModel):
    rider_id: str
    week_start: str
    expense_deductions: Dict[str, float] = Field(default_factory=dict)
    deduction: int = Field(default=0, ge=0, le=1000000000)
    note: str = Field(default="", max_length=500)

    @field_validator("expense_deductions")
    @classmethod
    def validate_expense_deductions(cls, value: Dict[str, float]):
        import math
        normalized = {}
        for key, amount in value.items():
            name = key.strip()
            if not name or len(name) > 80 or not math.isfinite(amount) or amount < 0 or amount > 1000000000:
                raise ValueError("Potongan operasional tidak valid")
            if name in normalized:
                raise ValueError("Nama potongan operasional tidak boleh duplikat")
            normalized[name] = amount
        return normalized


def payroll_deduction_preview(income, withdrawn, debt_balance, debt_payment, expense_deductions):
    """Calculate a payroll settlement; callers must supply a verified debt balance."""
    from decimal import Decimal, InvalidOperation

    def money(value):
        try:
            result = Decimal(str(value))
            if not result.is_finite() or result < 0:
                raise ValueError()
            return result
        except (InvalidOperation, ValueError):
            raise HTTPException(400, "Nominal payroll tidak valid")

    income, withdrawn, debt_balance, debt_payment = map(money, (income, withdrawn, debt_balance, debt_payment))
    expenses = sum((money(amount) for amount in expense_deductions.values()), Decimal(0))
    available = income - withdrawn
    if available < 0 or debt_payment > debt_balance or debt_payment + expenses > available:
        raise HTTPException(400, "Potongan melebihi saldo utang atau pendapatan tersedia")
    return {"available": float(available), "debt_payment": float(debt_payment),
            "expenses": float(expenses), "remaining_debt": float(debt_balance - debt_payment),
            "net_pay": float(available - debt_payment - expenses)}


def payroll_week(week_start: str):
    try:
        start = datetime.strptime(week_start, "%Y-%m-%d").date()
        if start.isoformat() != week_start or start.weekday() != 0:
            raise ValueError()
    except ValueError:
        raise HTTPException(400, "Tanggal awal harus hari Senin (YYYY-MM-DD)")
    return start, start + timedelta(days=6)


async def weekly_payroll_readiness(rider_id: str, start: str, end: str, session=None):
    query = {"rider_id": rider_id, "date": {"$gte": start, "$lte": end}}
    dates = {}
    for name in ("attendance", "sales", "eod", "deposits"):
        docs = await db[name].find(query, {"_id": 0, "date": 1}, session=session).to_list(None)
        dates[name] = {doc["date"] for doc in docs if doc.get("date")}
    active = dates["attendance"] | dates["sales"] | dates["eod"] | dates["deposits"]
    return {"missing_eod": sorted(active - dates["eod"]),
            "missing_deposit": sorted(active - dates["deposits"])}


@api.get("/payroll/weekly")
async def weekly_payroll(week_start: str, u=Depends(ANY)):
    if u["role"] not in {"owner", "admin", "rider"}:
        raise HTTPException(403, "Forbidden")
    start, end = payroll_week(week_start)
    data = await calculate_salary(start.isoformat(), end.isoformat(), None, u, payroll_history=True)
    rows = []
    for rider in data["riders"]:
        ledger = await db.payroll_ledgers.find_one({"_id": rider["rider_id"]}) or {}
        records = ledger.get("weeks", [])
        confirmed = next((item for item in records if item["week_start"] == week_start), None)
        later = any(item["week_start"] > week_start for item in records)
        readiness = await weekly_payroll_readiness(rider["rider_id"], start.isoformat(), end.isoformat())
        carried_debt = None
        if not later:
            try:
                carried_debt = await rider_debt(
                    rider["rider_id"], (end + timedelta(days=1)).isoformat())
            except HTTPException as exc:
                if exc.status_code != 409:
                    raise
        if confirmed:
            rider = confirmed.get("rider_snapshot") or {
                "rider_id": confirmed["rider_id"], "rider_name": confirmed["rider_name"],
                "tier": confirmed["tier"], "gross": confirmed["gross"],
                "rank_revision": confirmed.get("rank_revision"), "total_income": confirmed["income"],
            }
            carried_debt = confirmed.get("carried_debt")
        rows.append({"rider": rider, "confirmed": confirmed, "readiness": readiness,
                     "carried_debt": carried_debt,
                     "has_later_confirmation": later})
    return {"week_start": start.isoformat(), "week_end": end.isoformat(),
            "confirmation_enabled": True, "rows": rows}


async def settle_weekly_payroll(body, user, rider, end, session):
    """Write a verified settlement inside the caller's guarded transaction."""
    import math

    account = await db.debt_accounts.find_one({"_id": body.rider_id}, session=session)
    if account is None:
        raise HTTPException(503, "Saldo utang belum dimigrasi dan diverifikasi")
    balance = account.get("balance")
    if account.get("ledger_schema") != 2 or not isinstance(account.get("sequence"), int) or isinstance(account.get("sequence"), bool) or account["sequence"] < 0 or isinstance(balance, bool) or not isinstance(balance, (int, float)) or not math.isfinite(balance) or balance < 0:
        raise HTTPException(409, "Saldo utang belum diverifikasi")
    income = rider["total_income"]
    withdrawn = rider["allowance_withdrawn"] + rider["incentive_withdrawn"]
    amounts = payroll_deduction_preview(income, withdrawn, balance, body.deduction, body.expense_deductions)
    key = f"payroll|{body.rider_id}|{body.week_start}"
    record = {"week_start": body.week_start, "week_end": end, "rider_id": body.rider_id,
              "rider_name": rider["rider_name"], "tier": rider["tier"], "gross": rider["gross"],
              "rider_snapshot": rider,
              "rank_revision": rider.get("rank_revision"), "income": income, "withdrawn": withdrawn,
              "carried_debt": balance, "debt_payment": body.deduction,
              "expense_deductions": body.expense_deductions, "expenses": amounts["expenses"],
              "remaining_debt": amounts["remaining_debt"], "net_pay": amounts["net_pay"],
              "note": body.note, "confirmed_by": user["id"], "confirmed_at": now_iso()}
    await db.debt_entries.insert_one({"_id": key, "rider_id": body.rider_id, "source": "payroll",
                                      "date": end, "delta": -body.deduction,
                                      "balance_before": balance, "balance_after": amounts["remaining_debt"],
                                      "sequence": account["sequence"] + 1,
                                      "created_at": record["confirmed_at"], "created_by": user["id"]}, session=session)
    result = await db.debt_accounts.update_one({"_id": body.rider_id, "balance": balance, "sequence": account["sequence"]},
                                                {"$set": {"balance": amounts["remaining_debt"], "sequence": account["sequence"] + 1}}, session=session)
    if result.matched_count != 1:
        raise HTTPException(409, "Saldo utang berubah; coba lagi")
    await db.payroll_ledgers.update_one({"_id": body.rider_id}, {"$push": {"weeks": record}, "$inc": {"version": 1}},
                                        upsert=True, session=session)
    return record


@api.post("/payroll/weekly/confirm")
async def confirm_weekly_payroll(body: WeeklyPayrollConfirmIn, u=Depends(REPORTS)):
    start, end = payroll_week(body.week_start)
    if end >= datetime.now(WIB).date():
        raise HTTPException(400, "Payroll hanya dapat dikonfirmasi setelah minggu berakhir")
    async def transact(session):
        await pos_acquire_lock("payroll|" + body.rider_id, session)
        ledger = await db.payroll_ledgers.find_one({"_id": body.rider_id}, session=session)
        account = await verified_debt_account(body.rider_id, session)
        weeks = ledger.get("weeks", []) if ledger else []
        existing = next((item for item in weeks if item.get("week_start") == body.week_start), None)
        if existing:
            account = await db.debt_accounts.find_one({"_id": body.rider_id}, session=session)
            entry = await db.debt_entries.find_one({"_id": f"payroll|{body.rider_id}|{body.week_start}", "rider_id": body.rider_id, "source": "payroll"}, session=session)
            if (not account or account.get("ledger_schema") != 2 or not entry
                    or not isinstance(existing.get("debt_payment"), (int, float)) or isinstance(existing.get("debt_payment"), bool)
                    or entry.get("delta") != -existing["debt_payment"]
                    or entry.get("balance_before") != existing.get("carried_debt")
                    or entry.get("balance_after") != existing.get("remaining_debt")
                    or entry.get("date") != existing.get("week_end")
                    or entry.get("balance_before", 0) + entry.get("delta", 0) != entry.get("balance_after")):
                raise HTTPException(409, "Payroll lama memerlukan migrasi terverifikasi")
            if (existing.get("debt_payment") != body.deduction
                    or existing.get("expense_deductions") != body.expense_deductions
                    or existing.get("note", "") != body.note):
                raise HTTPException(409, "Payroll sudah dikonfirmasi dengan rincian berbeda")
            return existing
        if any(item.get("week_start", "") > body.week_start for item in weeks):
            raise HTTPException(409, "Payroll minggu yang lebih baru sudah dikonfirmasi")
        if await db.withdrawals.find_one({"rider_id": body.rider_id, "date": {"$gte": body.week_start, "$lte": end.isoformat()}, "status": {"$nin": ["diterima", "ditolak"]}}, {"_id": 1}, session=session):
            raise HTTPException(409, "Penarikan belum diterima untuk periode payroll")
        readiness = await weekly_payroll_readiness(body.rider_id, body.week_start, end.isoformat(), session=session)
        if readiness["missing_eod"] or readiness["missing_deposit"]:
            raise HTTPException(409, "EOD dan setoran harus lengkap untuk setiap hari aktif sebelum payroll dikonfirmasi")
        if await db.deposits.find_one({"rider_id": body.rider_id, "date": {"$gt": end.isoformat()}}, {"_id": 1}, session=session):
            raise HTTPException(409, "Setoran setelah minggu ini sudah ada; saldo hutang historis tidak tersedia")
        if account is None:
            await db.debt_accounts.insert_one({"_id": body.rider_id, "balance": 0, "ledger_schema": 2, "sequence": 0}, session=session)
        data = await calculate_salary(start.isoformat(), end.isoformat(), body.rider_id, u, session=session, payroll_history=True)
        if not data["riders"]:
            raise HTTPException(404, "Rider dengan aktivitas payroll tidak ditemukan")
        return await settle_weekly_payroll(body, u, data["riders"][0], end.isoformat(), session)

    return await pos_run_transaction(transact)


@api.get("/finance/summary")
async def finance_summary(start: str, end: str, u=Depends(REPORTS)):
    recs = await daily_summaries(start, end)
    expenses = await db.expenses.find({"date": {"$gte": start, "$lte": end}}, NOID).to_list(2000)
    purchases = await db.inventory_tx.find({"date": {"$gte": start, "$lte": end}, "type": "in"}, NOID).to_list(2000)
    invoices = await db.invoices.find({"date": {"$gte": start, "$lte": end}}, NOID).to_list(1000)
    handovers = await db.handovers.find({"date": {"$gte": start, "$lte": end}}, NOID).to_list(1000)
    ledger = []
    for r in recs:
        if r["cash"]:
            ledger.append({"date": r["date"], "type": "in", "account": "cash", "category": "Rider Sales (Cash)", "desc": r["rider_name"], "amount": r["cash"]})
        if r["qris"]:
            ledger.append({"date": r["date"], "type": "in", "account": "bank", "category": "Rider Sales (QRIS)", "desc": r["rider_name"], "amount": r["qris"]})
    for i in invoices:
        ledger.append({"date": i["date"], "type": "in", "account": "cash" if i["payment_method"] == "cash" else "bank", "category": "Order Invoice", "desc": f"{i['invoice_no']} {i['customer_name']}", "amount": i["total"]})
    for p in purchases:
        if p["cost"]:
            ledger.append({"date": p["date"], "type": "out", "account": "cash", "category": "Purchase", "desc": f"{p.get('item_name') or p['material_name']} → {p['material_name']} +{p['qty']}{p['unit']}" + (f" ({p['supplier']})" if p.get("supplier") else ""), "amount": p["cost"], "item_name": p.get("item_name", ""), "material_name": p["material_name"]})
    for e in expenses:
        ledger.append({
            "date": e["date"],
            "type": "in" if e.get("type") == "income" else "out",
            "account": e.get("account", "cash"),
            "category": e["category"],
            "desc": e.get("note", ""),
            "amount": e["amount"],
            "id": e["id"],
            "proof": e.get("proof"),
        })
    for w in await db.withdrawals.find({"date": {"$gte": start, "$lte": end}, "status": "diterima"}, NOID).to_list(2000):
        ledger.append({"date": w["date"], "type": "out", "account": w["method"], "category": "Rider Allowance" if w["type"] == "allowance" else "Rider Incentive", "desc": w["rider_name"], "amount": w["amount"]})
    ledger.sort(key=lambda x: x["date"])
    bal = {"cash": 0, "bank": 0}
    for l in ledger:
        bal[l["account"]] += l["amount"] if l["type"] == "in" else -l["amount"]
        l["balance_cash"], l["balance_bank"] = bal["cash"], bal["bank"]
    income = sum(l["amount"] for l in ledger if l["type"] == "in")
    outgo = sum(l["amount"] for l in ledger if l["type"] == "out")
    cat: Dict[str, float] = {}
    for l in ledger:
        if l["type"] == "out":
            cat[l["category"]] = cat.get(l["category"], 0) + l["amount"]
    mats = {m["id"]: m for m in await db.materials.find({}, NOID).to_list(200)}
    menus = await db.menus.find({}, NOID).to_list(100)
    cogs = 0
    menu_cost_map = {m["name"]: menu_cost(m, mats) for m in menus}
    for r in recs:
        for name, qty in r["menu"].items():
            cogs += menu_cost_map.get(name, 0) * qty
    return {"income": income, "outgo": outgo, "net": income - outgo, "cash_balance": bal["cash"], "bank_balance": bal["bank"], "cogs": cogs,
            "gross_profit": income - cogs, "handover_total": sum(h.get("received_cash", h.get("amount", 0)) for h in handovers), "ledger": list(reversed(ledger)),
            "by_category": [{"name": k, "amount": v} for k, v in cat.items()], "inventory_value": sum(m["stock"] / m["pack_qty"] * m["pack_price"] for m in mats.values() if m["pack_qty"])}


# ---------- GPS ----------
@api.post("/gps")
async def post_gps(body: GpsIn, u=Depends(ANY)):
    if u["role"] != "rider":
        raise HTTPException(403, "GPS hanya untuk rider")
    date = datetime.now(WIB).strftime("%Y-%m-%d")
    attendance = await db.attendance.find_one({"rider_id": u["id"], "date": date, "checkout_at": None})
    if not attendance:
        raise HTTPException(403, "GPS hanya dikirim saat rider sedang bertugas")
    await db.gps.update_one({"rider_id": u["id"]}, {"$set": {"rider_id": u["id"], "rider_name": u["name"], "lat": body.lat, "lng": body.lng, "updated_at": now_iso()}}, upsert=True)
    return {"ok": True}


@api.get("/attendance/on-duty")
async def attendance_on_duty(u=Depends(ANY)):
    if u["role"] != "rider":
        return {"on_duty": False}
    date = datetime.now(WIB).strftime("%Y-%m-%d")
    record = await db.attendance.find_one({"rider_id": u["id"], "date": date, "checkout_at": None})
    return {"on_duty": bool(record), "date": date}


@api.get("/gps/active")
async def gps_active(date: str, u=Depends(REPORTS)):
    atts = await db.attendance.find({"date": date, "checkout_at": None}, NOID).to_list(100)
    ids = [a["rider_id"] for a in atts]
    pts = await db.gps.find({"rider_id": {"$in": ids}}, NOID).to_list(100)
    names = {a["rider_id"]: a["rider_name"] for a in atts}
    for p in pts:
        p["rider_name"] = names.get(p["rider_id"], p.get("rider_name"))
    return pts


@api.get("/config")
async def get_config(u=Depends(STAFF)):
    return {"apps_script_url": await gs_url() or ""}


@api.put("/config")
async def put_config(body: ConfigIn, u=Depends(SUPER)):
    await db.config.update_one({"key": "apps_script_url"}, {"$set": {"key": "apps_script_url", "value": body.apps_script_url.strip()}}, upsert=True)
    return {"apps_script_url": body.apps_script_url.strip()}


HOLIDAYS_ID = {"2026-01-01", "2026-01-16", "2026-02-17", "2026-03-19", "2026-03-20", "2026-03-21", "2026-04-03", "2026-05-01", "2026-05-14", "2026-05-27", "2026-05-31", "2026-06-01", "2026-06-16", "2026-08-17", "2026-12-25"}


@api.get("/forecast")
async def forecast(rider_id: str, date: str, u=Depends(ANY)):
    target = datetime.strptime(date, "%Y-%m-%d")
    start = (target - timedelta(days=56)).strftime("%Y-%m-%d")
    recs = await daily_summaries(start, (target - timedelta(days=1)).strftime("%Y-%m-%d"), rider_id)
    menus = await db.menus.find({"active": {"$ne": False}}, NOID).sort("order", 1).to_list(100)
    same_wd = [r for r in recs if datetime.strptime(r["date"], "%Y-%m-%d").weekday() == target.weekday()]
    recent = [r for r in recs if r["date"] >= (target - timedelta(days=14)).strftime("%Y-%m-%d")]
    factor = 1.2 if (date in HOLIDAYS_ID or target.weekday() >= 5) else 1.0
    out, basis = [], "history"
    for m in menus:
        a = [r["menu"].get(m["name"], 0) for r in same_wd]
        b = [r["menu"].get(m["name"], 0) for r in recent]
        avg_a = sum(a) / len(a) if a else 0
        avg_b = sum(b) / len(b) if b else 0
        base = 0.6 * avg_a + 0.4 * avg_b if (a or b) else 0
        if not (a or b):
            basis = "default"
            base = 10 if m["price"] == 12000 else 8
        sug = min(m["max_stock"], max(3, int(round(base * factor * 1.1 + 0.5))))
        out.append({"menu_id": m["id"], "name": m["name"], "suggested": sug, "avg_same_weekday": round(avg_a, 1), "avg_recent": round(avg_b, 1)})
    return {"date": date, "rider_id": rider_id, "factor": factor, "holiday": date in HOLIDAYS_ID, "weekend": target.weekday() >= 5, "basis": basis, "days_of_history": len(recs), "items": out, "total": sum(i["suggested"] for i in out)}


@api.get("/")
async def root():
    return {"app": "SI FOUR AM", "status": "ok"}


@api.get("/health/ready")
async def readiness():
    try:
        await asyncio.wait_for(db.command("ping"), timeout=3)
    except Exception:
        raise HTTPException(status_code=503, detail="Database unavailable")
    return {"status": "ready"}


app.include_router(api)
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=sorted(CORS_ORIGINS),
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Si4am-Request"],
)


@app.on_event("shutdown")
async def shutdown():
    client.close()