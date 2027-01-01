from flask import Flask, request, render_template_string, send_from_directory, redirect, url_for, session, abort
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from functools import wraps
import os
import json
import uuid
import re
import hashlib
import hmac
import threading
try:
    import fcntl  # Linux: coordinate Gunicorn workers sharing the same data volume.
except ImportError:  # pragma: no cover - non-Linux development environments
    fcntl = None
import zipfile
import mimetypes
import tempfile
import time
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone


app = Flask(__name__)
# Belmo/Cloudflare reverse proxy: use forwarded HTTPS/host headers for secure callback URLs.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

BASE_DIR = os.environ.get("KALAMOD_DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

FILES = {
    "listings": os.path.join(BASE_DIR, "listings.json"),
    "messages": os.path.join(BASE_DIR, "messages.json"),
    "favorites": os.path.join(BASE_DIR, "favorites.json"),
    "reports": os.path.join(BASE_DIR, "reports.json"),
    "users": os.path.join(BASE_DIR, "users.json"),
    "notifications": os.path.join(BASE_DIR, "notifications.json"),
    "ratings": os.path.join(BASE_DIR, "ratings.json"),
    "blocks": os.path.join(BASE_DIR, "blocks.json"),
    "promotions": os.path.join(BASE_DIR, "promotions.json"),
    "payments": os.path.join(BASE_DIR, "payments.json"),
    "homepage_ads": os.path.join(BASE_DIR, "homepage_ads.json"),
    "admin_audit": os.path.join(BASE_DIR, "admin_audit.json"),
    "view_events": os.path.join(BASE_DIR, "view_events.json"),
    "bank_notifications": os.path.join(BASE_DIR, "bank_notifications.json"),
    "admin_messages": os.path.join(BASE_DIR, "admin_messages.json"),
}

USERS_FILE = FILES["users"]
DATA_FILE = FILES["listings"]

ADMIN_USERNAME = "admin"
# تنها شناسه مجاز برای مرکز مدیریت؛ در صورت نیاز از Environment قابل تغییر است.
ADMIN_USER_ID = os.environ.get("KALAMOD_ADMIN_USER_ID", "5855e2782e9042d1b84824031cb50ffb").strip()
ADMIN_PASSWORD = os.environ.get("KALAMOD_ADMIN_PASSWORD", "")
try:
    PROFILE_SCHEMA_VERSION = max(1, int(os.environ.get("KALAMOD_PROFILE_VERSION", "1")))
except (TypeError, ValueError):
    PROFILE_SCHEMA_VERSION = 1

# Supabase: کلید محرمانه فقط باید در Environment هاست قرار بگیرد.
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SECRET_KEY = os.environ.get("SUPABASE_SECRET_KEY", "").strip()
SUPABASE_TABLE = os.environ.get("SUPABASE_TABLE", "kalamod_state").strip()
SUPABASE_BUCKET = os.environ.get("SUPABASE_BUCKET", "kala-mod-media").strip()
SUPABASE_PAYMENT_BUCKET = os.environ.get("SUPABASE_PAYMENT_BUCKET", "kala-mod-payment-receipts").strip()
PAYMENT_RECEIPT_FOLDER = os.path.join(BASE_DIR, "payment_receipts")
SUPABASE_ENABLED = bool(SUPABASE_URL and SUPABASE_SECRET_KEY)
SUPABASE_LAST_ERROR = ""

# پرداخت کارت‌به‌کارت با بررسی دستی مدیر؛ اطلاعات حساب فقط از Environment هاست خوانده می‌شود.
PAYMENT_BANK_CARD = os.environ.get("KALAMOD_BANK_CARD", "").strip()
PAYMENT_BANK_NAME = os.environ.get("KALAMOD_BANK_NAME", "").strip()
PAYMENT_BANK_HOLDER = os.environ.get("KALAMOD_BANK_HOLDER", "").strip()
PAYMENT_INSTRUCTIONS = os.environ.get("KALAMOD_PAYMENT_INSTRUCTIONS", "پس از واریز، تصویر واضح رسید را بارگذاری کن. سفارش فقط بعد از بررسی و تأیید مدیر فعال می‌شود.").strip()
PAYMENT_RECEIPT_MAX_BYTES = 5 * 1024 * 1024
PAYMENT_RECEIPT_EXT = {"jpg", "jpeg", "png", "webp"}
PAYMENT_REVIEW_LOCK = threading.RLock()

# Message487: فقط یک دریافت‌کننده اعلان؛ توکن باید در Environment هاست تنظیم شود.
MESSAGE487_BEARER_TOKEN = os.environ.get("KALAMOD_MESSAGE487_TOKEN", "").strip()
MESSAGE487_DEVICE_CODE = os.environ.get("KALAMOD_MESSAGE487_DEVICE_CODE", "kala-mod-poco-x3").strip()
MESSAGE487_SOURCE_PACKAGE = os.environ.get("KALAMOD_MESSAGE487_SOURCE_PACKAGE", "").strip().lower()
MESSAGE487_MAX_BODY_BYTES = 64 * 1024
MESSAGE487_LOCK = threading.RLock()

# برای حفظ نشست‌ها در زمان Restart، SECRET_KEY باید در هاست ثابت باشد.
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)
app.config["MAX_CONTENT_LENGTH"] = 80 * 1024 * 1024
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("KALAMOD_COOKIE_SECURE", "1").strip().lower() not in {"0", "false", "no"}
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=14)

os.makedirs(BASE_DIR, exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(PAYMENT_RECEIPT_FOLDER, exist_ok=True)


def _supabase_request(method, endpoint, payload=None, headers=None):
    if not SUPABASE_ENABLED:
        raise RuntimeError("تنظیمات Supabase کامل نیست.")
    url = SUPABASE_URL + endpoint
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {
        "apikey": SUPABASE_SECRET_KEY,
        "Accept": "application/json",
    }
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=15) as response:
        raw = response.read()
        return json.loads(raw.decode("utf-8")) if raw else None


def _supabase_state_key(path):
    return os.path.basename(path)


def _supabase_load(path):
    key = _supabase_state_key(path)
    query = urllib.parse.urlencode({"state_key": "eq." + key, "select": "payload"})
    rows = _supabase_request("GET", f"/rest/v1/{SUPABASE_TABLE}?{query}")
    if rows:
        return rows[0].get("payload"), True
    return None, False


def _supabase_save(path, data):
    key = _supabase_state_key(path)
    _supabase_request(
        "POST",
        f"/rest/v1/{SUPABASE_TABLE}?on_conflict=state_key",
        [{"state_key": key, "payload": data, "updated_at": datetime.now(timezone.utc).isoformat()}],
        {"Prefer": "resolution=merge-duplicates,return=minimal"},
    )


def _storage_upload(bucket, object_key, raw, mime, *, public, file_size_limit):
    """Upload to Supabase Storage with bounded retries and safe bucket recovery."""
    if not SUPABASE_ENABLED:
        raise RuntimeError("تنظیمات Supabase کامل نیست؛ بارگذاری ابری در دسترس نیست.")
    encoded_bucket = urllib.parse.quote(bucket, safe="")
    encoded_key = urllib.parse.quote(object_key, safe="/")
    endpoint = "/storage/v1/object/" + encoded_bucket + "/" + encoded_key
    headers = {
        "apikey": SUPABASE_SECRET_KEY,
        "Authorization": "Bearer " + SUPABASE_SECRET_KEY,
        "Content-Type": mime or "application/octet-stream",
        "x-upsert": "true",
    }
    for attempt in range(3):
        req = urllib.request.Request(SUPABASE_URL + endpoint, data=raw, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=75) as response:
                response.read()
            return
        except urllib.error.HTTPError as exc:
            # A missing bucket is recoverable when the configured key has bucket-management rights.
            if exc.code == 404 and attempt == 0:
                bucket_payload = json.dumps({
                    "id": bucket,
                    "name": bucket,
                    "public": bool(public),
                    "file_size_limit": int(file_size_limit),
                    "allowed_mime_types": ["image/jpeg", "image/png", "image/webp", "video/mp4"],
                }).encode("utf-8")
                create_req = urllib.request.Request(
                    SUPABASE_URL + "/storage/v1/bucket",
                    data=bucket_payload,
                    headers={"apikey": SUPABASE_SECRET_KEY, "Authorization": "Bearer " + SUPABASE_SECRET_KEY,
                             "Content-Type": "application/json", "Accept": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(create_req, timeout=20) as created:
                        created.read()
                except urllib.error.HTTPError as create_exc:
                    # 409 means another request created it between our upload and create attempt.
                    if create_exc.code != 409:
                        raise RuntimeError("ساخت فضای ذخیره‌سازی «" + bucket + "» ناموفق بود (HTTP " + str(create_exc.code) + ").") from create_exc
                continue
            if exc.code not in (408, 425, 429, 500, 502, 503, 504) or attempt == 2:
                detail = ""
                try:
                    detail = exc.read(500).decode("utf-8", "replace")
                except Exception:
                    pass
                app.logger.error("Supabase Storage HTTP %s for bucket %s: %s", exc.code, bucket, detail[:500])
                raise RuntimeError("فضای ذخیره‌سازی فایل را نپذیرفت (HTTP " + str(exc.code) + "). نام و دسترسی Bucket و کلید Supabase را بررسی کن.") from exc
            time.sleep(0.6 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == 2:
                app.logger.exception("Supabase Storage upload timed out for bucket %s", bucket)
                raise RuntimeError("اتصال به فضای ذخیره‌سازی پایدار نبود؛ اینترنت یا وضعیت Supabase را بررسی و دوباره تلاش کن.") from exc
            time.sleep(0.6 * (attempt + 1))


def store_media(file_storage, filename):
    """Store validated listing media; never trust the browser-provided MIME type."""
    ext = os.path.splitext(filename)[1].lower().lstrip(".")
    mime = image_mime_for_extension(ext) if ext in EXT else ("video/mp4" if ext == "mp4" else None)
    if not mime:
        raise RuntimeError("فرمت فایل برای ذخیره‌سازی مجاز نیست.")
    raw = file_storage.read((MAX_IMAGE_BYTES if ext in EXT else MAX_VIDEO_BYTES) + 1)
    file_storage.stream.seek(0)
    limit = MAX_IMAGE_BYTES if ext in EXT else MAX_VIDEO_BYTES
    if not raw or len(raw) > limit:
        raise RuntimeError("حجم فایل از حد مجاز بیشتر است یا فایل خالی است.")
    if ext in EXT and not image_signature_matches(raw[:16], ext):
        raise RuntimeError("محتوای فایل با فرمت تصویر انتخاب‌شده مطابقت ندارد.")
    if SUPABASE_ENABLED:
        object_key = uuid.uuid4().hex + "." + ext
        _storage_upload(SUPABASE_BUCKET, object_key, raw, mime, public=True, file_size_limit=20 * 1024 * 1024)
        return "sb:" + object_key
    local_path = os.path.join(UPLOAD_FOLDER, os.path.basename(filename))
    with open(local_path, "wb") as target:
        target.write(raw)
    return os.path.basename(filename)


def delete_media(reference):
    if not reference:
        return
    if str(reference).startswith("sb:") and SUPABASE_ENABLED:
        object_key = str(reference)[3:]
        endpoint = "/storage/v1/object/" + urllib.parse.quote(SUPABASE_BUCKET + "/" + object_key, safe="/")
        try:
            req = urllib.request.Request(
                SUPABASE_URL + endpoint,
                headers={"apikey": SUPABASE_SECRET_KEY, "Authorization": "Bearer " + SUPABASE_SECRET_KEY},
                method="DELETE",
            )
            with urllib.request.urlopen(req, timeout=20) as response:
                response.read()
        except Exception:
            app.logger.exception("Supabase Storage delete failed")
    else:
        local_path = os.path.join(UPLOAD_FOLDER, os.path.basename(str(reference)))
        try:
            if os.path.isfile(local_path):
                os.remove(local_path)
        except OSError:
            app.logger.exception("Local media delete failed")


def cleanup_staged_media(references):
    """Best-effort cleanup for files uploaded before a listing is committed."""
    for reference in list(references or []):
        try:
            delete_media(reference)
        except Exception:
            app.logger.exception("Staged media cleanup failed")


def media_url(reference):
    if str(reference or "").startswith("sb:"):
        key = str(reference)[3:]
        return SUPABASE_URL + "/storage/v1/object/public/" + urllib.parse.quote(SUPABASE_BUCKET + "/" + key, safe="/")
    return None


CATEGORIES = ["همه", "موبایل", "لوازم دیجیتال", "خودرو", "املاک", "لوازم خانه", "پوشاک", "ورزش", "کتاب", "سایر"]

IRAN_CITIES = {
 "آذربایجان شرقی": ["تبریز", "مراغه", "مرند", "میانه", "اهر", "بناب"],
 "آذربایجان غربی": ["ارومیه", "خوی", "مهاباد", "بوکان", "میاندوآب", "سلماس"],
 "اردبیل": ["اردبیل", "پارس‌آباد", "مشگین‌شهر", "خلخال"],
 "اصفهان": ["اصفهان", "کاشان", "خمینی‌شهر", "نجف‌آباد", "شاهین‌شهر", "فلاورجان"],
 "البرز": ["کرج", "فردیس", "نظرآباد", "هشتگرد"],
 "ایلام": ["ایلام", "دهلران", "آبدانان", "ایوان"],
 "بوشهر": ["بوشهر", "برازجان", "گناوه", "کنگان", "جم"],
 "تهران": ["تهران", "شهریار", "اسلامشهر", "قدس", "ملارد", "ورامین", "پاکدشت", "پردیس", "دماوند", "ری"],
 "چهارمحال و بختیاری": ["شهرکرد", "بروجن", "فارسان", "لردگان"],
 "خراسان جنوبی": ["بیرجند", "قائن", "طبس", "فردوس"],
 "خراسان رضوی": ["مشهد", "نیشابور", "سبزوار", "تربت حیدریه", "کاشمر", "قوچان"],
 "خراسان شمالی": ["بجنورد", "شیروان", "اسفراین", "جاجرم"],
 "خوزستان": ["اهواز", "دزفول", "آبادان", "خرمشهر", "ماهشهر", "بهبهان", "اندیمشک"],
 "زنجان": ["زنجان", "ابهر", "خرمدره", "قیدار"],
 "سمنان": ["سمنان", "شاهرود", "دامغان", "گرمسار"],
 "سیستان و بلوچستان": ["زاهدان", "چابهار", "زابل", "ایرانشهر", "خاش"],
 "فارس": ["شیراز", "مرودشت", "کازرون", "جهرم", "فسا", "لار", "داراب"],
 "قزوین": ["قزوین", "تاکستان", "الوند", "آبیک"],
 "قم": ["قم"],
 "کردستان": ["سنندج", "سقز", "مریوان", "بانه", "قروه"],
 "کرمان": ["کرمان", "سیرجان", "رفسنجان", "جیرفت", "بم", "زرند"],
 "کرمانشاه": ["کرمانشاه", "اسلام‌آباد غرب", "هرسین", "کنگاور", "جوانرود", "سنقر"],
 "کهگیلویه و بویراحمد": ["یاسوج", "گچساران", "دهدشت"],
 "گلستان": ["گرگان", "گنبدکاووس", "علی‌آباد کتول", "بندرترکمن"],
 "گیلان": ["رشت", "بندرانزلی", "لاهیجان", "لنگرود", "رودسر", "آستارا"],
 "لرستان": ["خرم‌آباد", "بروجرد", "دورود", "الیگودرز", "کوهدشت"],
 "مازندران": ["ساری", "بابل", "آمل", "قائم‌شهر", "بابلسر", "نوشهر", "چالوس"],
 "مرکزی": ["اراک", "ساوه", "خمین", "محلات", "دلیجان"],
 "هرمزگان": ["بندرعباس", "قشم", "کیش", "میناب", "بندرلنگه"],
 "همدان": ["همدان", "ملایر", "نهاوند", "تویسرکان", "کبودرآهنگ"],
 "یزد": ["یزد", "میبد", "اردکان", "بافق"]
}
ALL_CITY_NAMES = sorted({c for values in IRAN_CITIES.values() for c in values})

def chat_key(listing_id, buyer_id):
    return f"{int(listing_id)}:{str(buyer_id)}"

def split_chat_key(key):
    try:
        lid, buyer_id = str(key).split(":", 1)
        return int(lid), buyer_id
    except Exception:
        return None, None

EXT = {"jpg", "jpeg", "png", "webp"}
VIDEO_EXT = {"mp4", "webm", "mov"}
MAX_VIDEO_BYTES = 20 * 1024 * 1024
MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_IMAGES = 5
TEHRAN = timezone(timedelta(hours=3, minutes=30))  # ایران: UTC+03:30، بدون نیاز به کتابخانه tzdata
BAD = ["فحش", "احمق", "بی شعور", "بی‌شعور", "کثافت"]
PROMOTE_DAYS = 3
LADDER_DAYS = 1
LISTING_DAYS = 30

# قیمت خدمات ارتقای آگهی - تومان
FEATURED_PRICE = 59000
LADDER_PRICE = 49000
HOMEPAGE_AD_PRICE = 150000
HOMEPAGE_AD_HOURS = 6


def load_json(path, default):
    global SUPABASE_LAST_ERROR
    if SUPABASE_ENABLED:
        try:
            remote_data, found = _supabase_load(path)
            if found:
                return remote_data
            # مهاجرت امن: فقط وقتی ردیف ابری وجود ندارد، نسخه محلی وارد می‌شود.
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as source:
                    local_data = json.load(source)
            else:
                local_data = default
            _supabase_save(path, local_data)
            return local_data
        except Exception as exc:
            SUPABASE_LAST_ERROR = str(exc)
            app.logger.exception("Supabase state load failed; using local fallback")
    try:
        if not os.path.exists(path):
            return default
        with open(path, "r", encoding="utf-8") as source:
            return json.load(source)
    except Exception:
        app.logger.exception("Local JSON load failed: %s", path)
        return default


def save_json(path, data):
    global SUPABASE_LAST_ERROR
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as target:
        json.dump(data, target, ensure_ascii=False, indent=2)
        target.flush()
        os.fsync(target.fileno())
    os.replace(tmp, path)
    if SUPABASE_ENABLED:
        try:
            _supabase_save(path, data)
            SUPABASE_LAST_ERROR = ""

        except Exception as exc:
            SUPABASE_LAST_ERROR = str(exc)
            app.logger.exception("Supabase state save failed; local copy was retained")


listings = load_json(FILES["listings"], [])
messages = load_json(FILES["messages"], {})
favorites = load_json(FILES["favorites"], {})
reports = load_json(FILES["reports"], [])
users = load_json(FILES["users"], [])
notifications = load_json(FILES["notifications"], [])
ratings = load_json(FILES["ratings"], [])
blocks = load_json(FILES["blocks"], {})
promotions = load_json(FILES["promotions"], [])
payments = load_json(FILES["payments"], [])
homepage_ads = load_json(FILES["homepage_ads"], [])
admin_audit = load_json(FILES["admin_audit"], [])
view_events = load_json(FILES["view_events"], [])
bank_notifications = load_json(FILES["bank_notifications"], [])
admin_messages = load_json(FILES["admin_messages"], [])

if not isinstance(promotions, list):
    promotions = []
if not isinstance(payments, list):
    payments = []
if not isinstance(homepage_ads, list):
    homepage_ads = []
if not isinstance(admin_audit, list):
    admin_audit = []
if not isinstance(view_events, list):
    view_events = []
if not isinstance(bank_notifications, list):
    bank_notifications = []
if not isinstance(admin_messages, list):
    admin_messages = []
    save_json(FILES["admin_messages"], admin_messages)

if not isinstance(ratings, list):
    ratings = []
    save_json(FILES["ratings"], ratings)

if not isinstance(blocks, dict):
    blocks = {}
    save_json(FILES["blocks"], blocks)

if not isinstance(listings, list):
    listings = []

if not isinstance(messages, dict):
    messages = {}

if isinstance(favorites, list):
    favorites = {"legacy": favorites}

if not isinstance(favorites, dict):
    favorites = {}

if not isinstance(reports, list):
    reports = []

if not isinstance(users, list):
    users = []

if not isinstance(notifications, list):
    notifications = []


def iran_now():
    return datetime.now(timezone.utc).astimezone(TEHRAN).replace(tzinfo=None)


def gregorian_to_jalali(gy, gm, gd):
    g_days = [0,31,59,90,120,151,181,212,243,273,304,334]
    gy2 = gy + 1 if gm > 2 else gy
    days = 355666 + 365*gy + (gy2+3)//4 - (gy2+99)//100 + (gy2+399)//400 + gd + g_days[gm-1]
    jy = -1595 + 33*(days//12053)
    days %= 12053
    jy += 4*(days//1461)
    days %= 1461
    if days > 365:
        jy += (days-1)//365
        days = (days-1)%365
    if days < 186:
        jm = 1 + days//31
        jd = 1 + days%31
    else:
        jm = 7 + (days-186)//30
        jd = 1 + (days-186)%30
    return jy, jm, jd


def jalali_date(value):
    jy, jm, jd = gregorian_to_jalali(value.year, value.month, value.day)
    return f"{jy:04d}/{jm:02d}/{jd:02d}"


def now_text():
    n = iran_now()
    return f"{jalali_date(n)} - {n:%H:%M}"


def normalize_iran_phone(value):
    """Normalize Persian/Arabic digits and preserve the leading zero of Iranian mobiles."""
    digits_map = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
    value = str(value or "").translate(digits_map)
    value = re.sub(r"[\s\-()\u200c]", "", value)
    if value.startswith("+98"):
        value = "0" + value[3:]
    elif value.startswith("0098"):
        value = "0" + value[4:]
    return value


def valid_iran_mobile(value):
    return not value or bool(re.fullmatch(r"09[0-9]{9}", value))



def payment_status_label(status):
    return {"awaiting_receipt":"در انتظار واریز و ارسال رسید","pending_review":"رسید ارسال شد؛ در انتظار بررسی مدیر","paid":"تأیید و فعال شد","rejected":"رد شده","gateway_error":"خطای درگاه قدیمی","created":"ثبت‌شده"}.get(str(status or ""),str(status or "نامشخص"))

def store_payment_receipt(file_storage, filename):
    """Store bank receipts in a private bucket, never in public listing media."""
    raw = file_storage.read()
    file_storage.stream.seek(0)
    if SUPABASE_ENABLED:
        object_key = uuid.uuid4().hex + os.path.splitext(filename)[1].lower()
        mime = image_mime_for_extension(os.path.splitext(filename)[1].lower().lstrip(".")) or "application/octet-stream"
        _storage_upload(SUPABASE_PAYMENT_BUCKET, object_key, raw, mime, public=False, file_size_limit=PAYMENT_RECEIPT_MAX_BYTES)
        return "private:" + object_key
    local_path = os.path.join(PAYMENT_RECEIPT_FOLDER, os.path.basename(filename))
    with open(local_path, "wb") as target:
        target.write(raw)
    return "local:" + os.path.basename(filename)


def private_receipt_url(reference):
    if not str(reference).startswith("private:") or not SUPABASE_ENABLED:
        return None
    object_key = str(reference)[8:]
    endpoint = "/storage/v1/object/sign/" + urllib.parse.quote(SUPABASE_PAYMENT_BUCKET + "/" + object_key, safe="/")
    payload = json.dumps({"expiresIn": 300}).encode("utf-8")
    req = urllib.request.Request(
        SUPABASE_URL + endpoint,
        data=payload,
        headers={
            "apikey": SUPABASE_SECRET_KEY,
            "Authorization": "Bearer " + SUPABASE_SECRET_KEY,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as response:
        result = json.loads(response.read().decode("utf-8"))
    signed = result.get("signedURL") or result.get("signedUrl")
    if not signed:
        raise RuntimeError("لینک امن رسید از فضای ابری دریافت نشد.")
    if signed.startswith("/object/"):
        return SUPABASE_URL + "/storage/v1" + signed
    if signed.startswith("/"):
        return SUPABASE_URL + signed
    return signed


_PERSIAN_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")

def parse_bank_notification_amount(text):
    """Return a conservative amount in toman; None when currency/amount is unclear."""
    value = str(text or "").translate(_PERSIAN_DIGITS)
    # Normalize Persian/Arabic thousands separators and non-breaking spaces.
    value = value.replace("٬", ",").replace(" ", " ").replace(" ", " ")
    match = re.search(r"(?<!\d)(\d{1,3}(?:[,، ]\d{3})+|\d+)(?!\d)\s*(ریال|ريال|تومان|تومن)", value, re.IGNORECASE)
    if not match:
        return None
    try:
        amount = int(re.sub(r"[,، ]", "", match.group(1)))
    except (TypeError, ValueError):
        return None
    currency = match.group(2).replace("ي", "ی")
    if currency == "ریال":
        if amount % 10:
            return None
        amount //= 10
    return amount if 0 < amount <= 10_000_000_000 else None

def is_allowed_bank_notification(payload):
    source = str(payload.get("source") or "").strip().lower()
    source_name = str(payload.get("source_name") or "").strip().lower()
    title = str(payload.get("title") or "").strip().lower()
    # در صورت تنظیم شناسه بسته، تطبیق دقیق آن اجباری است. در غیر این صورت فقط نام شناخته‌شده بلو پذیرفته می‌شود.
    if MESSAGE487_SOURCE_PACKAGE:
        return source == MESSAGE487_SOURCE_PACKAGE
    identity = " ".join((source, source_name, title))
    return any(token in identity for token in ("بلو", "بلوبانک", "blue", "blu.bank", "blu_bank"))

def parse_bank_notification_reference(text):
    value = str(text or "").translate(_PERSIAN_DIGITS)
    match = re.search(r"(?:شماره\s*(?:پیگیری|مرجع)|کد\s*پیگیری|شناسه\s*تراکنش|trace(?:\s*no)?|reference)\s*[:：#-]?\s*([A-Za-z0-9-]{5,40})", value, re.IGNORECASE)
    return match.group(1) if match else ""

def store_message487_event(record):
    """Persist one webhook event with cross-worker deduplication on a shared Linux volume.

    The in-process RLock alone is insufficient when Gunicorn runs multiple workers:
    each worker has its own Python memory. This lock refreshes the latest persisted
    list before checking event_id, preventing ordinary same-host worker races.
    """
    global bank_notifications
    lock_path = os.path.join(BASE_DIR, ".message487-events.lock")
    with MESSAGE487_LOCK:
        with open(lock_path, "a+", encoding="utf-8") as process_lock:
            if fcntl is not None:
                fcntl.flock(process_lock.fileno(), fcntl.LOCK_EX)
            try:
                latest = None
                if SUPABASE_ENABLED:
                    try:
                        remote_data, found = _supabase_load(FILES["bank_notifications"])
                        if found and isinstance(remote_data, list):
                            latest = remote_data
                    except Exception:
                        app.logger.exception("Message487 latest-state refresh from Supabase failed")
                if latest is None:
                    try:
                        with open(FILES["bank_notifications"], "r", encoding="utf-8") as source:
                            local_data = json.load(source)
                        latest = local_data if isinstance(local_data, list) else []
                    except FileNotFoundError:
                        latest = []
                    except Exception:
                        app.logger.exception("Message487 latest local-state refresh failed")
                        latest = bank_notifications if isinstance(bank_notifications, list) else []
                bank_notifications = [item for item in latest if isinstance(item, dict)]
                event_id = str(record.get("event_id") or "")
                if any(str(item.get("event_id") or "") == event_id for item in bank_notifications):
                    return False
                bank_notifications.append(record)
                bank_notifications[:] = bank_notifications[-500:]
                save_json(FILES["bank_notifications"], bank_notifications)
                return True
            finally:
                if fcntl is not None:
                    fcntl.flock(process_lock.fileno(), fcntl.LOCK_UN)


def get_payment_order(order_id):
    return next((p for p in payments if str(p.get("id")) == str(order_id)), None)

def activate_manual_payment_order(order):
    kind=order.get("kind")
    if kind=="listing_promotion":
        promotion=next((p for p in promotions if str(p.get("id"))==str(order.get("reference_id"))),None)
        if not promotion: raise ValueError("درخواست ارتقای مرتبط با این پرداخت پیدا نشد.")
        if str(promotion.get("user_id")) != str(order.get("user_id")):
            raise ValueError("مالک سفارش با مالک درخواست ارتقا مطابقت ندارد.")
        expected_amount = FEATURED_PRICE if promotion.get("type")=="featured" else LADDER_PRICE if promotion.get("type")=="ladder" else None
        if expected_amount is None or int(order.get("amount", 0)) != expected_amount or int(promotion.get("price", 0)) != expected_amount:
            raise ValueError("مبلغ سفارش با تعرفه معتبر کالا مود مطابقت ندارد.")
        if promotion.get("status") not in ("pending_review", "awaiting_payment"):
            raise ValueError("وضعیت درخواست ارتقا برای فعال‌سازی معتبر نیست.")
        item=find_listing(promotion.get("listing_id"))
        if not item: raise ValueError("آگهی مربوط به این سفارش پیدا نشد.")
        if str(item.get("owner_id")) != str(order.get("user_id")):
            raise ValueError("مالک آگهی با مالک سفارش مطابقت ندارد.")
        if promotion.get("status")=="paid": raise ValueError("این خدمت قبلاً فعال شده است.")
        if promotion.get("type")=="featured":
            current_until=parse_iso(item.get("featured_until","")); now=iran_now()
            start=current_until if current_until and current_until>now else now
            item["featured_until"]=(start+timedelta(days=PROMOTE_DAYS)).isoformat(timespec="seconds")
        elif promotion.get("type")=="ladder":
            last=parse_iso(item.get("last_ladder_at",""))
            if last and iran_now()-last<timedelta(hours=12): raise ValueError("این آگهی در ۱۲ ساعت گذشته نردبان شده و فعلاً قابل فعال‌سازی نیست.")
            item["last_ladder_at"]=iso_now(); item["created_at"]=now_text()
        else: raise ValueError("نوع ارتقای آگهی معتبر نیست.")
        promotion["status"]="paid"; promotion["paid_at"]=now_text()
        save_json(FILES["listings"],listings); save_json(FILES["promotions"],promotions)
        create_notification(promotion.get("user_id"),"پرداخت تأیید شد","پرداخت خدمت آگهی شما تأیید و خدمت فعال شد.",url_for("listing_detail",listing_id=item.get("id")))
    elif kind=="homepage_ad":
        ad=next((x for x in homepage_ads if str(x.get("id"))==str(order.get("reference_id"))),None)
        if not ad: raise ValueError("تبلیغ مربوط به این سفارش پیدا نشد.")
        if str(ad.get("user_id")) != str(order.get("user_id")):
            raise ValueError("مالک تبلیغ با مالک سفارش مطابقت ندارد.")
        if int(order.get("amount", 0)) != HOMEPAGE_AD_PRICE:
            raise ValueError("مبلغ سفارش با تعرفه تبلیغات صفحه اصلی مطابقت ندارد.")
        if ad.get("status") not in ("pending_review", "awaiting_payment"):
            raise ValueError("وضعیت تبلیغ برای فعال‌سازی معتبر نیست.")
        if ad.get("status")=="active": raise ValueError("این تبلیغ قبلاً فعال شده است.")
        ad["status"]="active"; ad["starts_at"]=iso_now()
        ad["expires_at"]=(iran_now()+timedelta(hours=HOMEPAGE_AD_HOURS)).isoformat(timespec="seconds")
        ad["paid_at"]=now_text(); save_json(FILES["homepage_ads"],homepage_ads)
        create_notification(ad.get("user_id"),"تبلیغ فعال شد","پرداخت تبلیغ صفحه اصلی تأیید شد؛ تبلیغ شما اکنون فعال است.",url_for("home"))
    else: raise ValueError("نوع سفارش پرداخت شناخته‌شده نیست.")


def jalali_to_gregorian(jy, jm, jd):
    """Convert a Jalali calendar date to a Gregorian date."""
    jy = int(jy) + 1595
    jm = int(jm)
    jd = int(jd)
    days = -355668 + 365 * jy + (jy // 33) * 8 + ((jy % 33) + 3) // 4 + jd
    days += (jm - 1) * 31 if jm < 7 else 186 + (jm - 7) * 30

    gy = 400 * (days // 146097)
    days %= 146097
    if days > 36524:
        gy += 100 * ((days - 1) // 36524)
        days = (days - 1) % 36524
        if days >= 365:
            days += 1
    gy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        gy += (days - 1) // 365
        days = (days - 1) % 365
    gd = days + 1

    leap = (gy % 4 == 0 and gy % 100 != 0) or gy % 400 == 0
    month_days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    gm = 1
    for month_length in month_days:
        if gd <= month_length:
            break
        gd -= month_length
        gm += 1
    return datetime(gy, gm, gd)


def _parse_saved_time(value):
    if not value:
        return None
    text = str(value).strip()
    # Dates previously saved by now_text() are Jalali, not Gregorian.
    jalali_match = re.fullmatch(r"(1[34]\d{2})/(\d{1,2})/(\d{1,2})\s*-\s*(\d{1,2}):(\d{2})", text)
    if jalali_match:
        try:
            jy, jm, jd, hour, minute = map(int, jalali_match.groups())
            return jalali_to_gregorian(jy, jm, jd).replace(hour=hour, minute=minute)
        except (ValueError, OverflowError):
            return None
    for fmt in ("%Y/%m/%d - %H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo:
            return parsed.astimezone(TEHRAN).replace(tzinfo=None)
        return parsed
    except Exception:
        return None


def relative_time(value):
    parsed = _parse_saved_time(value)
    if parsed is None:
        return "زمان ثبت نامشخص" if not value else str(value)
    seconds = max(0, int((iran_now() - parsed).total_seconds()))
    if seconds < 60: result = "همین الان"
    elif seconds < 3600: result = f"{seconds//60} دقیقه پیش"
    elif seconds < 86400: result = f"{seconds//3600} ساعت پیش"
    elif seconds < 172800: result = "دیروز"
    elif seconds < 7*86400: result = f"{seconds//86400} روز پیش"
    elif seconds < 30*86400: result = f"{seconds//(7*86400)} هفته پیش"
    else: result = jalali_date(parsed)
    return result.translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))


def iso_now():
    return iran_now().isoformat(timespec="seconds")


def iso_after(days):
    return (iran_now() + timedelta(days=days)).isoformat(timespec="seconds")


def parse_iso(value):
    return _parse_saved_time(value)


def allowed_file(filename):
    return bool(filename and "." in filename and filename.rsplit(".", 1)[1].lower() in EXT)


def image_mime_for_extension(ext):
    return {"jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp"}.get(str(ext or "").lower())


def image_signature_matches(raw, ext):
    ext = str(ext or "").lower()
    if ext in ("jpg", "jpeg"):
        return raw.startswith(b"\xff\xd8\xff")
    if ext == "png":
        return raw.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == "webp":
        return len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP"
    return False


def file_signature_matches(file_storage, ext):
    try:
        file_storage.stream.seek(0)
        header = file_storage.stream.read(16)
        return image_signature_matches(header, ext)
    finally:
        file_storage.stream.seek(0)


def stream_size(file_storage):
    file_storage.stream.seek(0, os.SEEK_END)
    size = file_storage.stream.tell()
    file_storage.stream.seek(0)
    return size


def mp4_duration_seconds(path):
    """Read MP4 mvhd duration without trusting browser metadata."""
    try:
        data = open(path, "rb").read(32 * 1024 * 1024)
        pos = 0
        while True:
            idx = data.find(b"mvhd", pos)
            if idx < 0: return None
            atom = idx - 4
            if atom >= 0 and idx + 20 <= len(data):
                version = data[idx + 4]
                if version == 0:
                    timescale = int.from_bytes(data[idx+16:idx+20], "big")
                    duration = int.from_bytes(data[idx+20:idx+24], "big") if idx+24 <= len(data) else 0
                elif version == 1 and idx+32 <= len(data):
                    timescale = int.from_bytes(data[idx+20:idx+24], "big")
                    duration = int.from_bytes(data[idx+24:idx+32], "big")
                else:
                    pos = idx + 4; continue
                if timescale and duration:
                    return duration / timescale
            pos = idx + 4
    except Exception:
        return None


def contains_bad_word(text):
    text = str(text or "").lower()
    return any(word.lower() in text for word in BAD)


def price_number(value):
    raw = str(value or "").replace(",", "").replace("٬", "").replace("تومان", "").strip()
    digits = "".join(ch for ch in raw if ch.isdigit())
    return int(digits) if digits else 0


def format_price(value):
    n = price_number(value)
    return f"{n:,} تومان".translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹")) if n else ("توافقی" if not str(value or "").strip() else str(value))


_FA_ONES = ["", "یک", "دو", "سه", "چهار", "پنج", "شش", "هفت", "هشت", "نه"]
_FA_TEENS = ["ده", "یازده", "دوازده", "سیزده", "چهارده", "پانزده", "شانزده", "هفده", "هجده", "نوزده"]
_FA_TENS = ["", "", "بیست", "سی", "چهل", "پنجاه", "شصت", "هفتاد", "هشتاد", "نود"]
_FA_HUNDREDS = ["", "یکصد", "دویست", "سیصد", "چهارصد", "پانصد", "ششصد", "هفتصد", "هشتصد", "نهصد"]

def _under_thousand_words(n):
    parts=[]
    h=n//100; r=n%100
    if h: parts.append(_FA_HUNDREDS[h])
    if 10 <= r < 20: parts.append(_FA_TEENS[r-10])
    else:
        t=r//10; o=r%10
        if t: parts.append(_FA_TENS[t])
        if o: parts.append(_FA_ONES[o])
    return " و ".join(parts)

def number_to_persian_words(value):
    try: n=int(value)
    except (TypeError, ValueError): return ""
    if n == 0: return "صفر"
    if n < 0: return "منفی " + number_to_persian_words(-n)
    if n > 999_999_999_999: return str(n)
    scales=[("تریلیون",10**12),("میلیارد",10**9),("میلیون",10**6),("هزار",10**3),("",1)]
    parts=[]
    for label, scale in scales:
        chunk=n//scale
        n%=scale
        if chunk:
            words = "" if label == "هزار" and chunk == 1 else _under_thousand_words(chunk)
            parts.append((words + (" " + label if label else "")).strip())
    return " و ".join(parts)

def format_price_words(value):
    n=price_number(value)
    return (number_to_persian_words(n) + " تومان") if n else "قیمت توافقی"

def owner_of(item):
    return get_user_by_id(item.get("owner_id"))


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    user = next((u for u in users if str(u.get("id")) == str(uid)), None)
    # A disabled account must not keep using an already-open session.
    if user and user.get("disabled", False):
        session.clear()
        return None
    return user


def get_user_by_id(uid):
    return next((u for u in users if str(u.get("id")) == str(uid)), None)


def get_user_by_username(username):
    n = str(username or "").strip().lower()
    return next((u for u in users if str(u.get("username", "")).strip().lower() == n), None)


def is_admin(user=None):
    user = user if user is not None else current_user()
    # نقش admin به‌تنهایی کافی نیست؛ شناسه حساب هم باید دقیقاً شناسه مدیر اصلی باشد.
    return bool(user and ADMIN_USER_ID and str(user.get("id", "")) == ADMIN_USER_ID and str(user.get("role", "")).lower() == "admin")


def admin_user():
    return next((u for u in users if is_admin(u)), None)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login", next=request.path))
        if not is_admin(user):
            return "دسترسی غیرمجاز", 403
        return fn(*args, **kwargs)
    return wrapper


def is_blocked(user_a, user_b):
    """True if either user has blocked the other."""
    a, b = str(user_a), str(user_b)
    return b in {str(x) for x in blocks.get(a, [])} or a in {str(x) for x in blocks.get(b, [])}


def add_block(user_id, blocked_id):
    a, b = str(user_id), str(blocked_id)
    if a == b:
        return
    arr = blocks.setdefault(a, [])
    if b not in [str(x) for x in arr]:
        arr.append(b)
    save_json(FILES["blocks"], blocks)


def remove_block(user_id, blocked_id):
    a, b = str(user_id), str(blocked_id)
    blocks[a] = [x for x in blocks.get(a, []) if str(x) != b]
    save_json(FILES["blocks"], blocks)


def safe_next(value):
    value = str(value or "/")
    return value if value.startswith("/") and not value.startswith("//") else "/"


def find_listing(listing_id):
    for item in listings:
        try:
            if int(item.get("id")) == int(listing_id):
                return item
        except Exception:
            continue
    return None


def next_listing_id():
    nums = []
    for item in listings:
        try:
            nums.append(int(item.get("id")))
        except Exception:
            pass
    return max(nums, default=0) + 1


def normalize_favorites():
    changed = False
    for uid, ids in list(favorites.items()):
        if not isinstance(ids, list):
            favorites[uid] = []
            changed = True
            continue
        new_ids = []
        for item_id in ids:
            try:
                n = int(item_id)
                if n not in new_ids:
                    new_ids.append(n)
            except Exception:
                changed = True
        if new_ids != ids:
            favorites[uid] = new_ids
            changed = True
    if changed:
        save_json(FILES["favorites"], favorites)


def ensure_data():
    global notifications
    changed_users = False
    changed_listings = False
    changed_messages = False
    changed_notifications = False

    admin = get_user_by_username(ADMIN_USERNAME)
    if admin and ADMIN_PASSWORD:
        try:
            if check_password_hash(admin.get("password", ""), "Kalamod@2026"):
                admin["password"] = generate_password_hash(ADMIN_PASSWORD)
                changed_users = True
        except Exception:
            pass
    if not admin and ADMIN_PASSWORD:
        users.append({
            "id": uuid.uuid4().hex,
            "username": ADMIN_USERNAME,
            "password": generate_password_hash(ADMIN_PASSWORD),
            "created_at": now_text(),
            "role": "admin",
            "disabled": False,
        })
        changed_users = True

    for user in users:
        if "role" not in user:
            user["role"] = "user"
            changed_users = True
        if "disabled" not in user:
            user["disabled"] = False
            changed_users = True
        if user.get("profile_completed") and "profile_version" not in user:
            user["profile_version"] = PROFILE_SCHEMA_VERSION
            changed_users = True

    used_ids = set()
    for item in listings:
        try:
            lid = int(item.get("id"))
        except Exception:
            lid = None
        if lid is None or lid in used_ids:
            lid = max(used_ids, default=0) + 1
            item["id"] = lid
            changed_listings = True
        used_ids.add(lid)
        if not item.get("owner_id"):
            item["owner_id"] = "legacy"
            changed_listings = True
        if not item.get("owner_name"):
            item["owner_name"] = "کاربر قدیمی"
            changed_listings = True
        if "active" not in item:
            item["active"] = True
            changed_listings = True
        if "featured_until" not in item:
            item["featured_until"] = ""
            changed_listings = True
        if "last_ladder_at" not in item:
            item["last_ladder_at"] = ""
            changed_listings = True
        if "views" not in item:
            item["views"] = 0
            changed_listings = True
        if item.get("status") not in {"active", "sold", "hidden"}:
            item["status"] = "active"
            changed_listings = True

    for key, msg_list in list(messages.items()):
        if not isinstance(msg_list, list):
            messages[key] = []
            changed_messages = True
            continue
        fixed = []
        for msg in msg_list:
            if isinstance(msg, str):
                msg = {"id": uuid.uuid4().hex, "user_id": "legacy", "username": "کاربر", "role": "کاربر", "text": msg, "time": ""}
                changed_messages = True
            elif isinstance(msg, dict):
                msg = dict(msg)
                if not msg.get("id"):
                    msg["id"] = uuid.uuid4().hex
                    changed_messages = True
            else:
                changed_messages = True
                continue
            fixed.append(msg)
        messages[key] = fixed

    if not isinstance(notifications, list):
        notifications = []
        changed_notifications = True

    if changed_users:
        save_json(FILES["users"], users)
    if changed_listings:
        save_json(FILES["listings"], listings)
    if changed_messages:
        save_json(FILES["messages"], messages)
    if changed_notifications:
        save_json(FILES["notifications"], notifications)
    normalize_favorites()


ensure_data()


def create_notification(user_id, title, text, target="/notifications"):
    if not user_id or str(user_id) == "legacy":
        return
    notifications.append({
        "id": uuid.uuid4().hex,
        "user_id": str(user_id),
        "title": str(title),
        "text": str(text),
        "target": target,
        "read": False,
        "created_at": now_text(),
    })
    save_json(FILES["notifications"], notifications)


def log_admin_action(action, target_type="", target_id="", details=""):
    """Persist an auditable record for every privileged admin mutation."""
    actor = current_user() or {}
    admin_audit.append({
        "id": uuid.uuid4().hex,
        "admin_id": str(actor.get("id", "")),
        "admin_username": str(actor.get("username", "admin")),
        "action": str(action)[:120],
        "target_type": str(target_type)[:60],
        "target_id": str(target_id)[:120],
        "details": str(details)[:500],
        "created_at": now_text(),
    })
    # Keep the newest 5,000 events to bound storage growth.
    if len(admin_audit) > 5000:
        del admin_audit[:-5000]
    save_json(FILES["admin_audit"], admin_audit)


def _admin_monthly_counts(records, date_key="created_at", months=6):
    now = iran_now()
    buckets = []
    for offset in range(months - 1, -1, -1):
        year = now.year
        month = now.month - offset
        while month <= 0:
            year -= 1
            month += 12
        buckets.append((year, month))
    counts = {key: 0 for key in buckets}
    for row in records:
        if not isinstance(row, dict):
            continue
        parsed = _parse_saved_time(row.get(date_key, ""))
        if not parsed:
            continue
        key = (parsed.year, parsed.month)
        if key in counts:
            counts[key] += 1
    return [{"label": f"{m:02d}/{y}", "count": counts[(y, m)]} for y, m in buckets]


def _admin_user_activity():
    """Rank users from persisted activity counters; not a real-time presence tracker."""
    stats = {}
    for u in users:
        uid = str(u.get("id", ""))
        if not uid or is_admin(u):
            continue
        stats[uid] = {"user": u, "listings": 0, "views": 0, "messages": 0, "favorites": 0, "ratings": 0, "orders": 0, "score": 0}
    for item in listings:
        uid = str(item.get("owner_id", ""))
        if uid in stats:
            stats[uid]["listings"] += 1
            try: stats[uid]["views"] += max(0, int(item.get("views", 0) or 0))
            except Exception: pass
    for chat in messages.values():
        if isinstance(chat, list):
            for msg in chat:
                uid = str((msg or {}).get("user_id", ""))
                if uid in stats: stats[uid]["messages"] += 1
    for uid, ids in favorites.items():
        if str(uid) in stats and isinstance(ids, list): stats[str(uid)]["favorites"] += len(ids)
    for rating in ratings:
        uid = str((rating or {}).get("user_id", ""))
        if uid in stats: stats[uid]["ratings"] += 1
    for order in payments:
        uid = str((order or {}).get("user_id", ""))
        if uid in stats: stats[uid]["orders"] += 1
    rows = list(stats.values())
    for row in rows:
        row["score"] = (row["listings"] * 5) + row["views"] + (row["messages"] * 2) + (row["favorites"] * 2) + (row["ratings"] * 3) + (row["orders"] * 2)
    rows.sort(key=lambda r: (r["score"], r["views"], r["messages"]), reverse=True)
    return rows[:10]


def unread_count(user_id):
    return sum(1 for n in notifications if str(n.get("user_id")) == str(user_id) and not n.get("read", False))


def active_for_public(item):
    if not bool(item.get("active", True)) or item.get("status", "active") != "active":
        return False
    expires = parse_iso(item.get("expires_at", ""))
    return not expires or expires > iran_now()


def ensure_listing_expirations():
    changed = False
    for item in listings:
        if not item.get("expires_at") and item.get("created_at"):
            try:
                created = datetime.strptime(str(item.get("created_at")), "%Y/%m/%d - %H:%M")
                item["expires_at"] = (created + timedelta(days=LISTING_DAYS)).isoformat(timespec="seconds")
                changed = True
            except Exception:
                item["expires_at"] = iso_after(LISTING_DAYS)
                changed = True
        if item.get("status") == "active" and item.get("expires_at"):
            expires = parse_iso(item.get("expires_at"))
            if expires and expires <= iran_now() and item.get("active", True):
                item["active"] = False
                item["status"] = "expired"
                item["featured_until"] = ""
                changed = True
    if changed:
        save_json(FILES["listings"], listings)


def featured_active(item):
    until = parse_iso(item.get("featured_until", ""))
    return bool(until and until > iran_now() and item.get("active", True))


def expire_promotions():
    changed = False
    for item in listings:
        until = parse_iso(item.get("featured_until", ""))
        if item.get("featured_until") and (until is None or until <= iran_now()):
            item["featured_until"] = ""
            changed = True
    if changed:
        save_json(FILES["listings"], listings)


expire_promotions()
ensure_listing_expirations()

STYLE = """<style>
*{box-sizing:border-box}body{margin:0;background:#f4f6f8;color:#222;font-family:Tahoma,Arial,sans-serif}a{text-decoration:none;color:inherit}
.head{background:#111827;color:#fff;padding:14px;position:sticky;top:0;z-index:10}.headin{max-width:1050px;margin:auto;display:flex;justify-content:space-between;align-items:center;gap:10px}.logo{font-size:23px;font-weight:bold}.nav{display:flex;gap:6px;flex-wrap:wrap}.nav a{background:#263244;padding:8px 10px;border-radius:9px;font-size:13px}
.wrap{max-width:1050px;margin:20px auto;padding:0 12px}.card{background:#fff;border-radius:16px;padding:16px;margin-bottom:15px;box-shadow:0 4px 18px #0000000d}input,select,textarea{width:100%;padding:12px;margin:6px 0 12px;border:1px solid #ddd;border-radius:10px;font:inherit}textarea{min-height:110px}button,.btn{border:0;background:#111827;color:white;padding:11px 15px;border-radius:10px;display:inline-block;font:inherit;cursor:pointer}.blue{background:#2563eb}.green{background:#15803d}.red{background:#b91c1c}.light{background:#eef2f7;color:#111827}.orange{background:#b45309}.purple{background:#7c3aed}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(245px,1fr));gap:15px}.item{background:#fff;border-radius:15px;overflow:hidden;box-shadow:0 4px 15px #0000000d}.pic{width:100%;height:190px;object-fit:cover;background:#e5e7eb}.nop{height:190px;display:flex;align-items:center;justify-content:center;background:#e5e7eb;color:#666}.body{padding:14px}.price{font-weight:bold;font-size:17px;margin:8px 0}.meta,.small{color:#6b7280;font-size:13px;line-height:1.9}.box{background:#f8fafc;border:1px solid #e5e7eb;padding:14px;border-radius:13px;margin-top:15px}.avatar{width:62px;height:62px;border-radius:50%;background:#111827;color:#fff;display:flex;align-items:center;justify-content:center;font-size:25px;font-weight:bold}.profile{display:flex;gap:15px;align-items:center}.center{text-align:center}.err{background:#fee2e2;color:#991b1b;padding:12px;border-radius:10px;margin-bottom:12px}.ok{background:#dcfce7;color:#166534;padding:12px;border-radius:10px}.msg{padding:10px 13px;border-radius:12px;margin-bottom:9px;max-width:80%}.me{background:#dbeafe;margin-right:auto}.other{background:#f3f4f6;margin-left:auto}.badge{display:inline-block;padding:4px 8px;border-radius:999px;background:#fef3c7;color:#92400e;font-size:11px}.statgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.stat{background:#f8fafc;border-radius:12px;padding:12px;text-align:center}.stat b{font-size:20px;display:block;margin-bottom:4px}.filters{display:grid;grid-template-columns:2fr 1fr 1fr 1fr 1fr;gap:8px}.hero{background:linear-gradient(135deg,#111827,#374151);color:white;border-radius:18px;padding:22px;margin-bottom:15px}.featured{border:2px solid #f59e0b}.mini{font-size:12px;color:#6b7280}@media(max-width:750px){.headin{flex-direction:column;align-items:flex-start}.filters{grid-template-columns:1fr 1fr}.statgrid{grid-template-columns:1fr 1fr}}

/* Kala Mod mobile-first visual refresh; original routes and forms are preserved */
:root{--km-brown:#6f3f26;--km-brown-dark:#432719;--km-cream:#fffaf3;--km-orange:#e6a04b;--km-line:#eadfd3}
body{background:#f8f4ef;color:#30251f;padding-bottom:86px}
.head{background:linear-gradient(110deg,var(--km-brown-dark),var(--km-brown));padding:13px 14px;box-shadow:0 3px 15px #43271920}
.logo{font-size:25px;letter-spacing:-.5px}
.nav a{background:#ffffff1c;border:1px solid #ffffff1c;border-radius:12px}
.wrap{max-width:1120px;padding:16px}
.hero{background:linear-gradient(125deg,#60351f,#98603b 65%,#d49a58);color:white;border-radius:22px;padding:26px 22px;margin-bottom:16px;box-shadow:0 8px 22px #60351f20;position:relative;overflow:hidden}
.hero h1{font-size:29px;margin:0 0 8px}.hero p{margin:0;color:#fff0df}
.card{border:1px solid var(--km-line);border-radius:18px;box-shadow:0 4px 16px #5738200a;background:#fffdf9}
h2,h3{color:#4e3020}
input,select,textarea{border-color:#e5d6c8;background:#fffdfa;border-radius:12px}
button,.btn{border-radius:12px}
button.blue,.btn.blue{background:var(--km-brown);color:#fff}
button.blue:hover,.btn.blue:hover{background:var(--km-brown-dark)}
.grid{gap:13px}
.filters{gap:10px}
.category-strip{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:9px;margin:14px 0 18px}
.category-chip{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:7px;min-height:88px;padding:10px 4px;background:#fffdf9;border:1px solid #eadfd3;border-radius:16px;text-align:center;font-size:12px;font-weight:bold;color:#5b3b29}
.category-chip .emoji{font-size:25px;line-height:1.2}.listing-gallery{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px}.listing-gallery img{max-width:100%}
.mobile-bottom-nav{display:none}
@media(max-width:750px){
 .head{position:sticky;top:0}.headin{align-items:center;flex-direction:row}.nav{gap:5px;justify-content:flex-end}.nav a{font-size:11px;padding:7px 8px}
 .wrap{padding:11px}.hero{padding:22px 17px;border-radius:19px}.hero h1{font-size:25px}
 .category-strip{grid-template-columns:repeat(5,minmax(0,1fr));gap:6px}.category-chip{min-height:78px;font-size:10px;padding:8px 2px}.category-chip .emoji{font-size:22px}
 .grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
 .card{padding:13px;margin-bottom:12px}
 .mobile-bottom-nav{display:grid;grid-template-columns:repeat(5,1fr);position:fixed;z-index:50;bottom:0;left:0;right:0;background:#fffdf9;border-top:1px solid #e5d6c8;padding:8px 4px calc(8px + env(safe-area-inset-bottom));box-shadow:0 -4px 18px #43271912}
 .mobile-bottom-nav a{display:flex;flex-direction:column;align-items:center;gap:3px;font-size:10px;color:#71513c;text-align:center}
 .mobile-bottom-nav a span{font-size:19px;line-height:1.2}.mobile-bottom-nav a.active{color:#6f3f26;font-weight:bold}.mobile-bottom-nav a:nth-child(3) span{display:flex;align-items:center;justify-content:center;width:42px;height:42px;margin-top:-22px;border-radius:50%;background:linear-gradient(135deg,#b96b31,#7b3f20);color:white;font-size:30px;box-shadow:0 4px 12px #6f3f2633}.mobile-bottom-nav a:nth-child(3){font-weight:bold;color:#6f3f26}
}

/* Profile and navigation polish */
.headin{gap:14px}.nav{align-items:center;justify-content:flex-start}.nav a{padding:10px 13px;border-radius:999px;transition:transform .18s ease,background .18s ease}.nav a:hover,.profile-tile:hover{transform:translateY(-2px);background:#ffffff30}.nav .nav-user{background:#fffaf3;color:#432719;font-weight:700;border:1px solid #f0d8bf}
.profile-hero{background:radial-gradient(circle at 12% 15%,#e9b77c66,transparent 32%),linear-gradient(135deg,#fffaf3,#f2e2d0);border:1px solid #ead6c2;border-radius:26px;padding:24px;box-shadow:0 12px 30px #6f3f2612;margin-bottom:16px}
.profile-top{display:flex;align-items:center;gap:15px}.profile-top .avatar{width:76px;height:76px;flex:0 0 76px;background:linear-gradient(135deg,#a76535,#6f3f26);box-shadow:0 6px 15px #6f3f2630;border:3px solid #fff}
.profile-name{margin:0 0 5px;font-size:23px;color:#432719}.profile-sub{color:#806a5a;font-size:13px;line-height:1.9}
.profile-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:20px}.profile-stat{padding:13px 8px;text-align:center;background:#fff;border:1px solid #efe0d0;border-radius:17px;color:#7a5a43}.profile-stat b{display:block;font-size:21px;color:#6f3f26;margin-bottom:4px}
.profile-section-title{font-size:18px;color:#432719;margin:6px 4px 12px}.profile-menu{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:16px}.profile-tile{min-height:84px;display:flex;align-items:center;gap:12px;background:#fff;border:1px solid #eee0d2;border-radius:20px;padding:15px;box-shadow:0 5px 16px #6f3f260b;transition:transform .18s ease,box-shadow .18s ease}.profile-tile:hover{background:#fff8ef;box-shadow:0 9px 22px #6f3f2617}.profile-icon{width:46px;height:46px;flex:0 0 46px;border-radius:16px;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#f8e6d1,#eed0ae);color:#6f3f26;font-size:23px}.profile-tile strong{display:block;font-size:14px;color:#3f2d22;margin-bottom:4px}.profile-tile small{display:block;font-size:11px;line-height:1.7;color:#8b7868}.profile-row{display:flex;align-items:center;justify-content:space-between;gap:12px;background:#fff;border:1px solid #eee0d2;border-radius:19px;padding:16px;margin-bottom:11px}.profile-row .left{display:flex;align-items:center;gap:12px}.profile-row .arrow{color:#9b806b;font-size:22px}.profile-danger{color:#b91c1c}.profile-danger .profile-icon{background:#fee2e2;color:#b91c1c}
@media(max-width:750px){.headin{flex-direction:row;align-items:center}.logo{font-size:21px}.nav{gap:5px}.nav a{padding:8px 9px;font-size:12px}.wrap{padding:12px}.profile-hero{padding:18px}.profile-stats{grid-template-columns:repeat(2,minmax(0,1fr))}.profile-menu{gap:9px}.profile-tile{padding:12px;min-height:82px;gap:9px}.profile-icon{width:39px;height:39px;flex-basis:39px;border-radius:13px;font-size:20px}.profile-tile strong{font-size:13px}}


/* Kala Mod — polished bubble interface */
:root{--km-purple:#6d28d9;--km-purple-dark:#4c1d95;--km-lilac:#f1eaff;--km-pink:#fce7f3;--km-mint:#d1fae5;--km-sky:#dbeafe;--km-ink:#211a35;--km-muted:#77718b;--km-line:#e9e2f4;--km-bg:#f8f6fc}
button,.btn,.nav a,.category-chip,.profile-tile,.profile-row,.item,.card{border-radius:24px}
button,.btn{border-radius:999px;min-height:46px;padding:12px 21px;box-shadow:0 7px 18px #6d28d925}
button:active,.btn:active,.category-chip:active{transform:scale(.97)}
input,select,textarea{border-radius:18px;min-height:46px}
.category-chip{border-radius:24px!important}
.hero{border-radius:30px!important}
.item,.card{border-radius:24px!important}
.profile-icon{border-radius:18px!important}
@media(prefers-reduced-motion:no-preference){.item,.btn,button,.category-chip{transition:transform .18s ease,box-shadow .18s ease,filter .18s ease}.item:hover{transform:translateY(-4px)}}
/* Kala Mod — refreshed purple marketplace theme, keeping existing routes and forms */
:root{--km-purple:#5b21b6;--km-purple-dark:#351064;--km-lilac:#ede5ff;--km-pink:#f5d9ff;--km-ink:#1f2040;--km-muted:#77758f;--km-line:#e7e2f2;--km-bg:#f7f5fc}
html{scroll-behavior:smooth}body{background:var(--km-bg);color:var(--km-ink);font-family:Tahoma,Arial,sans-serif;padding-bottom:92px}
.head{background:#fff;color:var(--km-ink);padding:12px 15px;border-bottom:1px solid #ece8f5;box-shadow:0 5px 20px #28124b0a}
.headin{max-width:1180px;min-height:48px}.logo{font-size:25px;font-weight:900;color:var(--km-purple);letter-spacing:-.5px}.nav{gap:7px}.nav a{background:#f5f1ff;color:#51436f;border:1px solid #ebe3ff;border-radius:999px;padding:9px 13px;font-weight:700}.nav a:hover{background:var(--km-lilac);transform:translateY(-1px)}.nav .nav-user{background:linear-gradient(135deg,#6d28d9,#9333ea);color:#fff;border:0}
.wrap{max-width:1180px;margin:16px auto;padding:14px}.hero{background:radial-gradient(circle at 88% 8%,#f4cfff 0,transparent 28%),linear-gradient(120deg,#4c1d95,#7c3aed 60%,#b66bfa);border-radius:26px;padding:28px 24px;color:#fff;box-shadow:0 12px 28px #5b21b626;position:relative;overflow:hidden}.hero:after{content:'✦';position:absolute;left:22px;bottom:-26px;font-size:120px;color:#ffffff1c;transform:rotate(-12deg)}.hero h1{font-size:clamp(25px,4vw,35px);font-weight:900;margin:0 0 9px}.hero p{font-size:14px;color:#f7efff;line-height:2;max-width:620px}
.card{background:#fff;border:1px solid var(--km-line);border-radius:22px;padding:17px;box-shadow:0 7px 24px #30205008}.item{border:1px solid #ebe6f5;border-radius:20px;overflow:hidden;box-shadow:0 7px 22px #32204b0a;transition:transform .18s ease,box-shadow .18s ease}.item:hover{transform:translateY(-3px);box-shadow:0 12px 26px #32204b18}.pic,.nop{height:190px;background:#f0ebfa}.nop{color:#837a9d}.body{padding:14px}.body h3{color:#30204b;font-size:15px;line-height:1.8;margin:5px 0}.price{color:var(--km-purple);font-size:18px;font-weight:900}.meta,.small,.mini{color:var(--km-muted)}
input,select,textarea{background:#fff;border:1px solid #e3dced;border-radius:14px;padding:13px;color:var(--km-ink);outline:none;transition:border-color .15s,box-shadow .15s}input:focus,select:focus,textarea:focus{border-color:#9b73ee;box-shadow:0 0 0 3px #8b5cf61a}button,.btn{background:linear-gradient(135deg,#5b21b6,#7c3aed);color:#fff;border:0;border-radius:14px;padding:12px 16px;font-weight:800;box-shadow:0 4px 12px #5b21b61a;transition:transform .15s,filter .15s}button:hover,.btn:hover{filter:brightness(1.05);transform:translateY(-1px)}.btn.light,.light{background:#f2edff;color:#5b21b6;box-shadow:none}.blue,.purple{background:linear-gradient(135deg,#5b21b6,#9333ea)}.green{background:#15803d}.red{background:#dc2626}.orange{background:#ea580c}
.category-strip{gap:10px;margin:15px 0 18px}.category-chip{background:#fff;border:1px solid #e8e1f4;border-radius:20px;min-height:91px;color:#4b386c;box-shadow:0 5px 16px #3c23550a;transition:transform .16s,background .16s}.category-chip:hover{background:#f4efff;transform:translateY(-2px)}.category-chip .emoji{font-size:27px}.filters{gap:9px}.featured{border:2px solid #f59e0b}.badge{background:#fff4d9;color:#9a5a00;border-radius:999px;padding:5px 9px;font-weight:800}.box{background:#faf8ff;border:1px solid #e9e2f5;border-radius:17px}.stat,.profile-stat{background:#faf8ff;border:1px solid #ebe5f6;border-radius:17px;color:#62567b}.stat b,.profile-stat b{color:var(--km-purple)}.avatar{background:linear-gradient(135deg,#6d28d9,#c084fc);box-shadow:0 5px 14px #5b21b626}.profile-hero{background:radial-gradient(circle at 10% 10%,#e9d5ff,transparent 34%),linear-gradient(135deg,#fff,#f5efff);border:1px solid #e5d9fb;border-radius:26px}.profile-name,.profile-section-title{color:#3f216d}.profile-sub{color:#76698d}.profile-top .avatar{background:linear-gradient(135deg,#6d28d9,#c084fc);border-color:white}.profile-stat{background:#fff;border-color:#e9e0f7}.profile-stat b{color:#6d28d9}.profile-tile,.profile-row{background:#fff;border-color:#e9e2f4;border-radius:20px;box-shadow:0 5px 18px #38245a08}.profile-tile:hover{background:#faf7ff}.profile-icon{background:linear-gradient(135deg,#eee5ff,#f9e7ff);color:#6425bc}.profile-tile strong{color:#35204f}.profile-tile small{color:#827694}.profile-row .arrow{color:#7c3aed}
.msg{border-radius:18px}.me{background:#e9ddff;color:#37205f}.other{background:#f1eff6;color:#363047}.err{border-radius:14px}.ok{border-radius:14px}
.mobile-bottom-nav{display:none}
@media(max-width:750px){body{padding-bottom:94px}.head{padding:10px 11px}.headin{flex-direction:row;align-items:center;gap:8px}.logo{font-size:21px;white-space:nowrap}.nav{gap:4px;justify-content:flex-end}.nav a{font-size:10px;padding:7px 8px}.wrap{padding:10px;margin:10px auto}.hero{padding:22px 17px;border-radius:22px}.hero h1{font-size:25px}.hero p{font-size:12px}.category-strip{grid-template-columns:repeat(5,minmax(0,1fr));gap:5px}.category-chip{min-height:75px;border-radius:15px;font-size:10px;padding:7px 2px}.category-chip .emoji{font-size:21px}.filters{grid-template-columns:1fr 1fr}.filters input:first-child{grid-column:1/-1}.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.pic,.nop{height:130px}.body{padding:10px}.body h3{font-size:12px}.price{font-size:14px}.meta{font-size:10px;line-height:1.7}.card{padding:12px;border-radius:18px}.mobile-bottom-nav{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));position:fixed;z-index:50;bottom:0;left:0;right:0;background:#fffffffa;backdrop-filter:blur(14px);border-top:1px solid #e8e1f4;padding:8px 4px calc(8px + env(safe-area-inset-bottom));box-shadow:0 -5px 22px #2e164b12}.mobile-bottom-nav a{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;font-size:10px;color:#76658f;text-align:center}.mobile-bottom-nav a span{font-size:21px;line-height:1.2}.mobile-bottom-nav a.active{color:#6d28d9;font-weight:900}.mobile-bottom-nav a:nth-child(3) span{display:flex;align-items:center;justify-content:center;width:43px;height:43px;margin-top:-22px;border-radius:16px;background:linear-gradient(135deg,#6d28d9,#a855f7);color:white;font-size:30px;box-shadow:0 5px 15px #6d28d94d}.mobile-bottom-nav a:nth-child(3){font-weight:900;color:#6d28d9}.profile-menu{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.profile-tile{padding:10px;min-height:80px;gap:8px}.profile-icon{width:37px;height:37px;flex-basis:37px;border-radius:12px;font-size:19px}.profile-tile strong{font-size:12px}.profile-tile small{font-size:10px}.profile-stats{grid-template-columns:repeat(2,minmax(0,1fr))}.profile-hero{padding:16px}}


/* Kala Mod listing detail: swipe gallery and clean specification rows */
.km-summary{margin:14px 16px 18px;border-top:1px solid var(--km-line)}.km-summary-row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 4px;border-bottom:1px solid var(--km-line);font-size:14px}.km-summary-row>span{color:#806b5c}.km-summary-row>strong{text-align:left;color:#39291f}.km-summary-row .km-price{font-size:18px;color:var(--km-brown-dark)}

.listing-detail-card{padding:0;overflow:hidden}.km-gallery{height:clamp(260px,62vw,480px);max-height:480px;position:relative;background:#211a16;overflow:hidden;touch-action:pan-y}.km-slide{width:100%;height:100%;display:flex;align-items:center;justify-content:center}.km-slide[hidden]{display:none}.km-slide img,.km-slide video{width:100%;height:100%;max-height:480px;object-fit:contain;background:#211a16}.km-arrow{position:absolute;top:50%;transform:translateY(-50%);width:40px;height:40px;padding:0;border-radius:50%;background:#2d211dbb;color:#fff;font-size:30px;line-height:1;display:flex;align-items:center;justify-content:center}.km-prev{right:12px}.km-next{left:12px}.km-dots{position:absolute;bottom:14px;left:0;right:0;display:flex;justify-content:center;gap:7px}.km-dot{width:8px;height:8px;min-width:8px;padding:0;border-radius:50%;background:#ffffff88;border:1px solid #fff;box-shadow:0 1px 4px #0005}.km-dot.active{background:#fff;transform:scale(1.25)}.km-media-count{position:absolute;bottom:9px;right:12px;color:white;background:#211a16b8;padding:4px 9px;border-radius:20px;font-size:12px}.listing-detail-card>h1,.listing-detail-card>.price,.listing-detail-card>.meta,.listing-detail-card>.box,.listing-detail-card>.km-info-section,.listing-detail-card>.actions{margin-right:16px;margin-left:16px}.listing-detail-card>h1{margin-top:20px;line-height:1.8}.km-info-section{margin-top:18px;padding-top:14px;border-top:1px solid var(--km-line)}.km-info-section h2{font-size:19px;margin:0 0 12px}.km-spec-list{border-top:1px solid var(--km-line)}.km-spec-row{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:14px 4px;border-bottom:1px solid var(--km-line);min-height:54px}.km-spec-label{color:#806b5c;font-size:14px}.km-spec-value{font-size:14px;color:#34251d;text-align:left;overflow-wrap:anywhere}.listing-detail-card>.actions{padding-bottom:18px}.km-location-map{width:100%;height:250px;border:0;border-radius:14px;background:#eee}
@media(max-width:600px){.km-gallery{height:62vw;min-height:250px}.listing-detail-card>h1{font-size:21px}.km-spec-row{padding:13px 2px}.km-spec-label,.km-spec-value{font-size:13px}}


/* Kala Mod: user-selectable dark appearance */
html[data-theme='dark']{color-scheme:dark;--km-bg:#151321;--km-ink:#f2edff;--km-muted:#b8aecb;--km-line:#393149;--km-lilac:#302640}
html[data-theme='dark'] body{background:var(--km-bg);color:var(--km-ink)}
html[data-theme='dark'] .head,html[data-theme='dark'] .card,html[data-theme='dark'] .item,html[data-theme='dark'] .profile-tile,html[data-theme='dark'] .profile-row{background:#211d2e;color:var(--km-ink);border-color:#393149}
html[data-theme='dark'] .body h3,html[data-theme='dark'] .profile-name,html[data-theme='dark'] .profile-section-title,html[data-theme='dark'] .km-spec-value,html[data-theme='dark'] .km-summary-row>strong{color:#f2edff}
html[data-theme='dark'] input,html[data-theme='dark'] select,html[data-theme='dark'] textarea{background:#292438;color:#f5f0ff;border-color:#49405c}
html[data-theme='dark'] .box,html[data-theme='dark'] .stat,html[data-theme='dark'] .profile-stat,html[data-theme='dark'] .category-chip{background:#292438;color:#eee7ff;border-color:#403751}
html[data-theme='dark'] .nav a{background:#302840;color:#eee7ff;border-color:#49405c}
html[data-theme='dark'] .mobile-bottom-nav{background:#211d2e;border-color:#393149}
.km-ad-slot{position:relative;display:flex;align-items:center;justify-content:space-between;gap:16px;overflow:hidden;margin:16px 0;padding:20px;border-radius:24px;border:1px solid #d9c8ff;background:linear-gradient(120deg,#f3eaff,#fff1f8 58%,#e9f8f2);box-shadow:0 10px 28px #5b21b610;color:#34204f}
.km-ad-content{position:relative;z-index:1;max-width:620px}.km-ad-tag{display:inline-block;background:#fff;border:1px solid #e4d7ff;border-radius:99px;padding:5px 11px;color:#6d28d9;font-size:12px;font-weight:900}.km-ad-slot h2{font-size:20px;margin:12px 0 6px}.km-ad-slot p{line-height:1.9;margin:0 0 12px;color:#665777}.km-ad-bottom{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.km-ad-bottom strong{font-size:20px;color:#5b21b6}.km-ad-bottom strong small{display:block;font-size:12px;color:#77678d;font-weight:600}.km-ad-bottom button:disabled{opacity:.78;cursor:not-allowed;background:#8b7b9d;box-shadow:none}.km-ad-note{display:block;margin-top:8px;color:#786d86}.km-ad-art{font-size:64px;min-width:90px;text-align:center;filter:drop-shadow(0 8px 8px #5b21b622)}
@media(max-width:520px){.km-ad-slot{padding:16px}.km-ad-art{font-size:44px;min-width:48px}.km-ad-slot h2{font-size:17px}.km-ad-bottom strong{font-size:18px}}



.km-home-search{background:var(--km-card,#fff);padding:14px;border:1px solid var(--km-line);border-radius:20px;margin:14px 0}.km-home-search form{display:flex;gap:8px;align-items:center}.km-home-search input{margin:0}.km-location-link{display:flex;align-items:center;gap:9px;padding:12px 4px 2px;color:var(--km-ink);text-decoration:none}.km-location-link>span:first-child{font-size:23px;color:var(--km-purple)}.km-city-picker{padding:18px}.km-city-head{display:flex;align-items:center;gap:14px}.km-city-head h1{flex:1;font-size:21px}.km-city-head a{font-size:24px}.km-city-list{max-height:58vh;overflow:auto}.km-province h3{font-size:14px;color:var(--km-muted);padding:8px 4px;margin:8px 0 0}.km-city-row{display:flex;align-items:center;gap:12px;padding:13px 8px;border-bottom:1px solid var(--km-line);cursor:pointer}.km-city-row input{width:19px;height:19px;margin:0;accent-color:var(--km-purple)}.km-city-check{margin-right:auto;color:var(--km-purple);opacity:0}.km-city-row:has(input:checked) .km-city-check{opacity:1}.km-city-footer{position:sticky;bottom:0;background:var(--km-card);display:flex;align-items:center;justify-content:space-between;padding-top:12px}.km-avatar-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:10px 0 18px}.km-avatar-choice{display:flex;align-items:center;justify-content:center;min-height:62px;border:1px solid var(--km-line);border-radius:14px;background:var(--km-card);cursor:pointer}.km-avatar-choice input{width:auto;margin:0 6px 0 0}.km-avatar-choice span{font-size:28px}.km-avatar-choice:has(input:checked){outline:2px solid var(--km-purple);background:var(--km-lilac)}

/* High-contrast theme fixes */
html[data-theme='dark'] body{background:#15121f;color:#f5f0ff}
html[data-theme='dark'] .card,html[data-theme='dark'] .item,html[data-theme='dark'] .profile-tile,html[data-theme='dark'] .profile-row{background:#211c2d;color:#f5f0ff;border-color:#403751}
html[data-theme='dark'] .profile-tile strong,html[data-theme='dark'] .profile-name,html[data-theme='dark'] .profile-section-title,html[data-theme='dark'] .body h3,html[data-theme='dark'] .km-spec-value,html[data-theme='dark'] .km-summary-row>strong,html[data-theme='dark'] .km-spec-label,html[data-theme='dark'] .profile-row strong{color:#f5f0ff!important}
html[data-theme='dark'] .profile-tile small,html[data-theme='dark'] .profile-sub,html[data-theme='dark'] .small,html[data-theme='dark'] .mini,html[data-theme='dark'] .meta{color:#c8bfd8!important}
html[data-theme='dark'] .km-chat-head{background:#292238;color:#f5f0ff;border-color:#49405c}
html[data-theme='dark'] .km-chat-bubble{color:#f5f0ff}
html[data-theme='dark'] .km-chat-bubble .small{color:#d7cde8!important}
html[data-theme='dark'] .km-ad-slot{background:linear-gradient(120deg,#292238,#34253b);border-color:#55466b;color:#f5f0ff}
html[data-theme='dark'] .km-ad-slot p,html[data-theme='dark'] .km-ad-note{color:#d5cbe4}
html[data-theme='dark'] .km-ad-bottom strong{color:#e6d5ff}
html[data-theme='dark'] .km-price-words{background:#292238;color:#d9cfea}
html[data-theme='dark'] .km-price-words strong{color:#e5d5ff}

.km-bookmark-nav{display:inline-flex;align-items:center;justify-content:center}.km-bookmark-nav svg{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}.km-favorite-button.is-favorite svg{fill:none!important;stroke:currentColor!important}
html[data-theme='light'] .card,html[data-theme='light'] .item,html[data-theme='light'] .profile-tile,html[data-theme='light'] .box{color:#241b31}
html[data-theme='light'] .mini,html[data-theme='light'] .small,html[data-theme='light'] .meta{color:#62586e}
input[inputmode='tel'],input[type='tel']{direction:ltr;text-align:left;unicode-bidi:plaintext;font-variant-numeric:tabular-nums}
/* Listing detail refinement */
.km-support-icon{width:42px;height:42px;display:inline-flex;align-items:center;justify-content:center;border:1px solid var(--km-line);border-radius:15px;background:transparent;color:var(--km-muted)}
.km-support-icon svg{width:25px;height:25px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.km-detail-toolbar{display:flex;align-items:center;justify-content:flex-end;gap:10px;padding:12px 16px;border-bottom:1px solid var(--km-line);background:var(--km-lilac)}
.km-tool-link,.km-tool-button{display:inline-flex;align-items:center;justify-content:center;gap:7px;min-height:40px;padding:7px 13px;border:1px solid var(--km-line);border-radius:13px;background:var(--km-card,#fff);color:var(--km-ink);font-weight:800;text-decoration:none}
.km-tool-link svg,.km-tool-button svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}

.km-tool-link svg,.km-tool-button svg{width:21px;height:21px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.km-favorite-button{min-width:44px;min-height:44px;color:#fff;background:var(--km-purple);border-color:var(--km-purple);transition:transform .15s,background .15s,color .15s}
.km-favorite-button:active{transform:scale(.94)}
.km-favorite-button.is-favorite{background:#fff;color:#17131f;border-color:#fff}
.km-favorite-button.is-favorite svg{fill:#17131f;stroke:#17131f}
.km-home-search{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;margin:14px 0 18px;padding:10px;border:1px solid var(--km-line);border-radius:20px;background:var(--km-card,#fff);box-shadow:0 6px 22px #24143d0a}
.km-home-search form{display:flex;align-items:center;gap:8px;min-width:0;margin:0}
.km-home-search form input{min-width:0;flex:1;margin:0;border-radius:14px}
.km-home-search form button{white-space:nowrap;min-height:44px;padding:10px 17px}
.km-location-link{display:flex;align-items:center;justify-content:center;gap:6px;min-height:44px;padding:8px 11px;border:1px solid var(--km-line);border-radius:14px;background:var(--km-lilac);color:var(--km-ink);text-decoration:none;font-size:13px;white-space:nowrap}
.km-location-link>span:first-child{color:var(--km-purple);font-size:19px}
.km-location-link b{color:var(--km-purple)}
@media(max-width:520px){.km-home-search{grid-template-columns:minmax(0,1fr) auto;gap:6px;padding:7px}.km-home-search form{gap:5px}.km-home-search form input{font-size:14px;padding:11px 9px}.km-home-search form button{padding:9px 11px;font-size:13px}.km-location-link{padding:7px 8px;font-size:11px;gap:4px}.km-location-link .mini{display:none}}
html[data-theme='dark'] .km-favorite-button.is-favorite{background:#fff;color:#17131f;border-color:#fff}

.km-price-words{margin:0 16px 14px;padding:12px 14px;border-radius:15px;background:var(--km-lilac);color:var(--km-muted);font-size:13px;line-height:2}
.km-price-words strong{color:var(--km-purple);font-size:14px}
.km-spec-row{padding:17px 7px;min-height:62px}
.km-spec-label{font-size:15px;font-weight:700;color:var(--km-muted)}
.km-spec-value{font-size:16px;font-weight:800;line-height:1.8;color:var(--km-ink)}
.km-info-section h2{font-size:21px;font-weight:900}
.km-contact-card{margin:16px;padding:16px;border:1px solid var(--km-line);border-radius:20px;background:var(--km-lilac)}
.km-contact-actions{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px}
.km-contact-actions a{display:flex;justify-content:center;align-items:center;gap:8px;min-height:48px;border-radius:14px;font-weight:900;text-decoration:none}
.km-call{background:var(--km-purple);color:white}.km-sms{background:transparent;color:var(--km-purple);border:1px solid var(--km-purple)}
.km-chat-shell{border-radius:22px;overflow:hidden}.km-chat-head{padding:17px;background:linear-gradient(120deg,#f3eaff,#fff);border:1px solid #e8def8;border-radius:18px;color:#39265c}
.km-chat-bubble{padding:12px 14px;border-radius:18px;max-width:86%;margin:12px 0;box-shadow:0 4px 14px #2e164b0b;line-height:1.9;overflow-wrap:anywhere}
.km-chat-compose{position:sticky;bottom:80px;background:var(--km-card,#fff);padding:12px;border:1px solid var(--km-line);border-radius:18px;box-shadow:0 8px 25px #24143d12}
.km-chat-compose textarea{min-height:75px;border-radius:14px}
@media(max-width:600px){.km-spec-label{font-size:14px}.km-spec-value{font-size:15px}.km-contact-actions{grid-template-columns:1fr 1fr}.km-detail-toolbar{padding:9px 12px}}

/* Final readability and bookmark consistency overrides */
.km-favorite-button{width:44px;min-width:44px;height:44px;padding:8px;border-radius:13px}
.km-favorite-button svg{width:22px;height:22px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
.km-favorite-button.is-favorite{background:var(--km-lilac);color:var(--km-purple);border-color:var(--km-purple)}
html[data-theme='light'] .km-ad-slot{color:#34204f}
html[data-theme='light'] .km-ad-slot h2{color:#34204f}
html[data-theme='light'] .km-ad-slot p,html[data-theme='light'] .km-ad-note{color:#5d526c}
html[data-theme='dark'] .km-ad-slot{color:#f5f0ff}
html[data-theme='dark'] .km-ad-slot h2{color:#f5f0ff}
html[data-theme='dark'] .km-ad-slot p,html[data-theme='dark'] .km-ad-note{color:#ded5ed}
html[data-theme='dark'] .km-ad-bottom strong{color:#eadcff}
html[data-theme='dark'] .km-tool-link,html[data-theme='dark'] .km-tool-button{background:#292438;color:#f5f0ff;border-color:#49405c}
html[data-theme='dark'] .km-favorite-button.is-favorite{background:#302640;color:#eadcff;border-color:#a78bfa}
html[data-theme='light'] .km-tool-link,html[data-theme='light'] .km-tool-button{color:#35264f}
html[data-theme='light'] .km-favorite-button.is-favorite{background:#f2eaff;color:#6d28d9;border-color:#8b5cf6}
html[data-theme='dark'] .km-summary-row>span,html[data-theme='dark'] .km-spec-label{color:#c8bfd8}
html[data-theme='light'] .km-summary-row>span,html[data-theme='light'] .km-spec-label{color:#62586e}


/* Profile identity accents: scoped to the profile summary only; accessible in both themes. */
.profile-hero .profile-name{color:#7136c9!important;text-shadow:0 0 14px #a78bfa38}
.profile-hero .profile-sub{color:#7652a7!important}
.profile-hero .profile-top>div:last-child>div[style*="font-weight"]{color:#9b3fbd!important}
.profile-hero .profile-stats .profile-stat{color:#7652a7}
.profile-hero .profile-stats .profile-stat b{color:#792ee5!important}
.km-admin-tile{border-color:#a78bfa!important;box-shadow:0 0 0 1px #a78bfa22,0 8px 24px #6d28d918!important}
.km-admin-tile .profile-icon{background:linear-gradient(135deg,#eadcff,#fce7f3)!important;color:#7136c9!important}
html[data-theme='dark'] .profile-hero .profile-name{color:#d6b8ff!important}
html[data-theme='dark'] .profile-hero .profile-sub{color:#d0b8f2!important}
html[data-theme='dark'] .profile-hero .profile-top>div:last-child>div[style*="font-weight"]{color:#f0a8e8!important}
html[data-theme='dark'] .profile-hero .profile-stats .profile-stat{color:#d0b8f2!important;background:#292238!important;border-color:#55436e!important}
html[data-theme='dark'] .profile-hero .profile-stats .profile-stat b{color:#d6a8ff!important}
html[data-theme='dark'] .km-admin-tile{background:#292238!important;border-color:#8060b8!important}

/* Release features: immersive media viewer, report center, admin notice modal */
.km-lightbox{position:fixed;inset:0;z-index:10000;background:rgba(8,7,14,.97);display:none;align-items:center;justify-content:center;padding:58px 12px 76px;touch-action:pan-y}
.km-lightbox.open{display:flex}.km-lightbox-media{max-width:100%;max-height:100%;object-fit:contain;border-radius:8px}.km-lightbox video{width:100%;height:auto;max-height:100%;background:#000}.km-lightbox-close,.km-lightbox-nav{position:absolute;border:1px solid #ffffff44;background:#ffffff20;color:#fff;border-radius:50%;width:46px;height:46px;display:grid;place-items:center;font-size:26px;padding:0;box-shadow:none}.km-lightbox-close{top:12px;right:12px}.km-lightbox-nav.prev{right:12px;top:50%}.km-lightbox-nav.next{left:12px;top:50%}.km-lightbox-count{position:absolute;bottom:18px;left:50%;transform:translateX(-50%);color:#fff;background:#ffffff20;border-radius:30px;padding:7px 14px;font-size:13px}.km-gallery .km-slide img{cursor:zoom-in}.km-video-open{position:absolute;inset:auto 12px 12px auto;background:#0009;color:#fff;border:1px solid #fff8;border-radius:30px;padding:8px 13px;z-index:2}
.km-report-thread{display:grid;gap:10px;margin:14px 0}.km-report-reply{padding:12px 14px;border-radius:16px;max-width:92%;background:#f1edfa;line-height:1.9;overflow-wrap:anywhere}.km-report-reply.admin{margin-right:auto;background:#e8ddff}.km-report-reply.user{margin-left:auto;background:#f4f1f8}.km-report-meta{font-size:11px;color:#786b8e;margin-top:5px}.km-admin-message-overlay{position:fixed;inset:0;z-index:11000;background:#171023b8;backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:18px}.km-admin-message-card{width:min(560px,100%);max-height:85vh;overflow:auto;background:linear-gradient(145deg,#fff,#f5edff);color:#302044;border:1px solid #d8c5fa;border-radius:28px;padding:24px;box-shadow:0 24px 80px #160a2c66}.km-admin-message-card h2{color:#5b21b6;margin-top:0}.km-admin-message-card .message-body{white-space:pre-wrap;line-height:2}.km-admin-message-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:20px}.km-admin-message-actions form{flex:1;min-width:130px}.km-admin-message-actions button{width:100%}.km-report-type-cards{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.km-report-type-card{display:block;padding:18px;border:1px solid var(--km-line);border-radius:20px;background:var(--km-card,#fff);text-align:center}.km-report-type-card b{display:block;color:var(--km-purple);font-size:18px;margin:8px 0}.km-search-top{margin-top:0!important;margin-bottom:16px!important}
@media(max-width:520px){.km-admin-message-card{padding:18px;border-radius:22px}.km-report-type-cards{grid-template-columns:1fr}.km-lightbox{padding-left:6px;padding-right:6px}}
</style>

"""


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = uuid.uuid4().hex + uuid.uuid4().hex
        session["csrf_token"] = token
    return token


def inject_csrf(html):
    token = csrf_token()
    # Add a token to every normal POST form rendered by this app.
    return re.sub(r"(<form\b(?=[^>]*\bmethod=[\"\']post[\"\'])[^>]*>)", lambda m: m.group(1) + f"<input type=\"hidden\" name=\"csrf_token\" value=\"{token}\">", html, flags=re.I)


def check_csrf():
    if request.method == "POST":
        expected = session.get("csrf_token")
        supplied = request.form.get("csrf_token", "")
        if not expected or not supplied or supplied != expected:
            abort(400, description="درخواست نامعتبر است. صفحه را تازه‌سازی کنید و دوباره تلاش کنید.")


@app.before_request
def protect_posts():
    # Authenticated server-to-server webhook: no browser session/CSRF token exists.
    # The receiver performs its own strict Bearer-token authentication.
    if request.endpoint == "message487_receive":
        return None
    check_csrf()


@app.before_request
def require_current_profile_version():
    if request.endpoint in {"edit_profile", "logout", "static", "manifest", "service_worker", "health", "api_health", "message487_receive"}:
        return None
    user = current_user()
    if not user or is_admin(user):
        return None
    try:
        saved_version = int(user.get("profile_version", 0) or 0)
    except (TypeError, ValueError):
        saved_version = 0
    if not user.get("profile_completed") or saved_version < PROFILE_SCHEMA_VERSION:
        return redirect(url_for("edit_profile", next=safe_next(request.path)))
    return None


def page(title, body, **ctx):
    if "user" not in ctx:
        ctx["user"] = current_user()
    if "unread" not in ctx:
        user = ctx.get("user")
        ctx["unread"] = unread_count(user.get("id")) if user else 0
    page_user = ctx.get("user")
    pending_admin_message = None
    if page_user and not is_admin(page_user):
        uid = str(page_user.get("id"))
        for candidate in sorted(admin_messages, key=lambda x: x.get("created_epoch", 0), reverse=True):
            if not candidate.get("active", True) or (candidate.get("user_id") != "all" and str(candidate.get("user_id")) != uid):
                continue
            if uid in [str(x) for x in candidate.get("acknowledged_by", [])]:
                continue
            try:
                if float(candidate.get("snoozed_by", {}).get(uid, 0) or 0) > time.time():
                    continue
            except (TypeError, ValueError, AttributeError):
                pass
            pending_admin_message = candidate
            break
    ctx["pending_admin_message"] = pending_admin_message
    html = """<!doctype html><html lang='fa' dir='rtl'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='theme-color' content='#7956c8'><meta name='mobile-web-app-capable' content='yes'><meta name='apple-mobile-web-app-capable' content='yes'><meta name='apple-mobile-web-app-status-bar-style' content='default'><link rel='manifest' href='{{ url_for("manifest") }}'><link rel='icon' type='image/png' sizes='192x192' href='/static/kalamod-icon-192(1)-2.png'><link rel='apple-touch-icon' href='/static/kalamod-icon-192(1)-2.png'><title>{{title}}</title>""" + STYLE + """</head><body>
<div class='head'><div class='headin'><a class='logo' href='{{url_for("home")}}'>کالا مود</a><div class='nav'><a class='km-support-icon' href='{{url_for("support")}}' aria-label='ارتباط با پشتیبانی' title='پشتیبانی'><svg viewBox='0 0 24 24' aria-hidden='true'><path d='M4 13v-2a8 8 0 0 1 16 0v2M4 12h3v7H6a2 2 0 0 1-2-2v-5Zm16 0h-3v7h1a2 2 0 0 0 2-2v-5ZM17 19c-.8 1.2-2.2 2-4 2h-1'/></svg></a></div></div></div>
<div class='wrap'>""" + body + """</div>{% if pending_admin_message %}<div class='km-admin-message-overlay' role='dialog' aria-modal='true' aria-labelledby='km-admin-message-title'><section class='km-admin-message-card'><div style='font-size:42px;text-align:center'>📢</div><h2 id='km-admin-message-title'>{{pending_admin_message.title}}</h2><div class='message-body'>{{pending_admin_message.message}}</div><div class='km-admin-message-actions'><form method='post' action='{{url_for("admin_message_action",message_id=pending_admin_message.id,action="ack")}}'><input type='hidden' name='next' value='{{request.full_path}}'><button class='green'>✓ تأیید و بستن پیام</button></form><form method='post' action='{{url_for("admin_message_action",message_id=pending_admin_message.id,action="later")}}'><input type='hidden' name='next' value='{{request.full_path}}'><button class='light'>بعداً یادآوری کن</button></form></div></section></div>{% endif %}
<nav class="mobile-bottom-nav" aria-label="ناوبری اصلی">
<a class="{% if request.endpoint == 'home' %}active{% endif %}" href="{{url_for('home')}}"><span>⌂</span>خانه</a>
<a class="{% if request.endpoint == 'favorites_page' %}active{% endif %}" href="{{url_for('favorites_page')}}"><span class="km-bookmark-nav"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3.8A1.8 1.8 0 0 1 7.8 2h8.4A1.8 1.8 0 0 1 18 3.8V22l-6-3.8L6 22z"/></svg></span>علاقه‌مندی‌ها</a>
<a class="{% if request.endpoint == 'new_listing_page' %}active{% endif %}" href="{{url_for('new_listing_page')}}"><span>＋</span>ثبت آگهی</a>
<a class="{% if request.endpoint == 'inbox' %}active{% endif %}" href="{{url_for('inbox')}}"><span>☏</span>گفتگو</a>
<a class="{% if request.endpoint == 'profile' %}active{% endif %}" href="{{url_for('profile')}}"><span>♙</span>حساب کاربری</a>
</nav><script>(function(){try{var t=localStorage.getItem('kalamod-theme')||'light';document.documentElement.setAttribute('data-theme',t);var b=document.getElementById('km-theme-toggle');if(b){function sync(){var dark=document.documentElement.getAttribute('data-theme')==='dark';b.textContent=dark?'☀️ فعال‌کردن حالت روز':'🌙 فعال‌کردن حالت شب';b.setAttribute('aria-pressed',dark?'true':'false');}sync();b.addEventListener('click',function(){var dark=document.documentElement.getAttribute('data-theme')!=='dark';var next=dark?'dark':'light';document.documentElement.setAttribute('data-theme',next);try{localStorage.setItem('kalamod-theme',next);}catch(e){}sync();});}}catch(e){}})();</script><script>(function(){if(!('serviceWorker' in navigator))return;window.addEventListener('load',function(){navigator.serviceWorker.register('/service-worker.js',{scope:'/'}).catch(function(err){console.warn('Kala Mod service worker registration failed:',err);});});})();</script></body></html>"""
    rendered = render_template_string(html, title=title, **ctx)
    return inject_csrf(rendered)


CARD = """<div class='item {% if featured_active(item) %}featured{% endif %}'>{% if item.get('image') %}<img class='pic' src='{{url_for("uploaded_file",filename=item.image)}}'>{% else %}<div class='nop'>بدون تصویر</div>{% endif %}<div class='body'>
{% if featured_active(item) %}<span class='badge'>⭐ آگهی ویژه</span>{% endif %}{% if item.status=='sold' %}<span class='badge'>✅ فروخته‌شده</span>{% endif %}<h3>{{item.get('title','بدون عنوان')}}</h3><div class='price'>{{format_price(item.get('price','توافقی'))}}</div><div class='meta'>📁 {{item.get('category','سایر')}}<br>👤 <a style='color:#2563eb' href='{{url_for("seller_page",seller_id=(item.get("owner_id") or "legacy"))}}'>{{item.get('owner_name','کاربر قدیمی')}}</a><br>🕒 {{relative_time(item.get('created_at'))}}<br>📍 {{item.get('location_text') or ('موقعیت روی نقشه' if item.get('latitude') and item.get('longitude') else 'مکان ثبت نشده')}}</div><div class='actions'><a class='btn' href='{{url_for("listing_detail",listing_id=item.id)}}'>مشاهده</a>{% if user %}<form method='post' action='{{url_for("toggle_favorite",listing_id=item.id)}}'><button class='km-tool-button km-favorite-button {% if item.id in user_favs %}is-favorite{% endif %}' type='submit' aria-label='{% if item.id in user_favs %}حذف از علاقه‌مندی‌ها{% else %}افزودن به علاقه‌مندی‌ها{% endif %}' title='{% if item.id in user_favs %}حذف از علاقه‌مندی‌ها{% else %}افزودن به علاقه‌مندی‌ها{% endif %}'><svg viewBox='0 0 24 24' aria-hidden='true'><path d='M6 3.8A1.8 1.8 0 0 1 7.8 2h8.4A1.8 1.8 0 0 1 18 3.8V22l-6-3.8L6 22z'/></svg></button></form>{% endif %}</div></div></div>"""


@app.context_processor
def inject_helpers():
    return {"featured_active": featured_active, "format_price": format_price, "format_price_words": format_price_words, "relative_time": relative_time, "payment_status_label": payment_status_label}



def rating_for_seller(seller_id):
    rows = [r for r in ratings if isinstance(r, dict) and str(r.get("seller_id")) == str(seller_id)]
    if not rows:
        return {"average": 0, "count": 0}
    vals = [int(r.get("score", 0)) for r in rows if str(r.get("score", "")).isdigit() and 1 <= int(r.get("score", 0)) <= 5]
    return {"average": round(sum(vals) / len(vals), 1) if vals else 0, "count": len(vals)}

def user_rated_listing(user_id, listing_id):
    return any(isinstance(r, dict) and str(r.get("user_id")) == str(user_id) and str(r.get("listing_id")) == str(listing_id) for r in ratings)

@app.route("/")
def home():
    expire_promotions()
    user = current_user()
    if not user:
        return redirect(url_for("register"))
    q = request.args.get("q", "").strip()
    cat = request.args.get("category", "همه")
    raw_locations = request.args.getlist("locations") or request.args.getlist("cities")
    if raw_locations:
        selected_locations = [x.strip() for x in raw_locations if x.strip()]
        if "همه" in selected_locations:
            selected_locations = ["همه"]
        session["search_locations"] = selected_locations or ["همه"]
    else:
        selected_locations = session.get("search_locations") or ["همه"]
    if not isinstance(selected_locations, list) or not selected_locations:
        selected_locations = ["همه"]
    search_active = bool(q or cat != "همه")
    selected_set = set(selected_locations)
    result = []
    for item in listings:
        if not active_for_public(item) and not is_admin(user):
            continue
        text = (str(item.get("title", "")) + " " + str(item.get("description", ""))).lower()
        if q and q.lower() not in text:
            continue
        if cat != "همه" and item.get("category") != cat:
            continue
        if "همه" not in selected_set:
            item_city = str(item.get("city") or "").strip()
            item_location = str(item.get("location_text") or "").strip()
            if not (item_city in selected_set or any(x and x.casefold() in item_location.casefold() for x in selected_set)):
                continue
        result.append(item)
    result.sort(key=lambda x: (featured_active(x), bool(x.get("last_ladder_at")), x.get("created_at", "")), reverse=True)
    featured = [x for x in listings if active_for_public(x) and featured_active(x)]
    featured.sort(key=lambda x: x.get("featured_until", ""), reverse=True)
    newest = sorted([x for x in listings if active_for_public(x)], key=lambda x: x.get("created_at", ""), reverse=True)
    popular = sorted([x for x in listings if active_for_public(x)], key=lambda x: int(x.get("views", 0) or 0), reverse=True)
    favs = favorites.get(str(user.get("id")), favorites.get(user.get("id"), [])) if user else []
    if not isinstance(favs, list):
        favs = []
    location_label = "همه شهرها" if "همه" in selected_set else (f"{len(selected_locations)} موقعیت انتخاب‌شده" if len(selected_locations)>1 else selected_locations[0])
    active_homepage_ads = []
    for ad in homepage_ads:
        if ad.get("status") != "active":
            continue
        try:
            expiry = datetime.fromisoformat(str(ad.get("expires_at", "")))
            if expiry > iran_now():
                active_homepage_ads.append(ad)
        except Exception:
            continue
    body = """<div class='km-home-search km-search-top'><form method='get' action='{{url_for("home")}}'><input name='q' value='{{q}}' placeholder='جستجو در همه آگهی‌ها' aria-label='جستجوی کالا'>{% if cat!='همه' %}<input type='hidden' name='category' value='{{cat}}'>{% endif %}{% if 'همه' not in selected_locations %}{% for loc in selected_locations %}<input type='hidden' name='locations' value='{{loc}}'>{% endfor %}{% endif %}<button class='blue'>جستجو</button></form><a class='km-location-link' href='{{url_for("choose_search_locations",next=request.full_path)}}'><span>⌖</span><span>موقعیت: <b>{{location_label}}</b></span><span class='mini'>تغییر</span></a></div>
<div class='hero'><h1>بازار کالا مود</h1><p>خرید و فروش آسان، سریع و مطمئن در سراسر ایران</p></div>
<div class='category-strip'>
<a class='category-chip' href='/?category=موبایل'><span class='emoji'>📱</span><span>موبایل</span></a>
<a class='category-chip' href='/?category=لوازم%20دیجیتال'><span class='emoji'>💻</span><span>دیجیتال</span></a>
<a class='category-chip' href='/?category=خودرو'><span class='emoji'>🚗</span><span>خودرو</span></a>
<a class='category-chip' href='/?category=املاک'><span class='emoji'>🏠</span><span>املاک</span></a>
<a class='category-chip' href='/?category=لوازم%20خانه'><span class='emoji'>🛋️</span><span>خانه</span></a>
</div>
<section class='km-ad-slot' aria-label='جایگاه تبلیغات کالا مود'><div class='km-ad-content'><span class='km-ad-tag'>جایگاه تبلیغات</span><h2>تبلیغ کسب‌وکار شما در کالا مود</h2><p>آگهی تبلیغاتی خود را در قاب ویژه صفحه اصلی نمایش دهید و بیشتر دیده شوید.</p><div class='km-ad-bottom'><strong>۱۵۰٬۰۰۰ تومان <small>برای ۶ ساعت نمایش</small></strong><a class='btn orange' href='{{url_for("homepage_ad_order")}}'>ثبت سفارش</a></div><small class='km-ad-note'>پس از بررسی رسید و تأیید واریز توسط مدیر، سفارش برای ۶ ساعت نمایش داده می‌شود.</small></div><div class='km-ad-art' aria-hidden='true'>📣</div></section>
{% for ad in active_homepage_ads %}<section class='km-ad-slot km-paid-ad'><div class='km-ad-content'><span class='km-ad-tag'>تبلیغ ویژه</span><h2>{{ad.title}}</h2><p>{{ad.description}}</p>{% if ad.target_url %}<a class='btn orange' href='{{ad.target_url}}' target='_blank' rel='noopener noreferrer'>مشاهده تبلیغ</a>{% endif %}</div><div class='km-ad-art' aria-hidden='true'>📣</div></section>{% endfor %}
<div class='card'><h2>📦 آگهی‌ها <span class='mini'>({{result|length}} مورد)</span></h2><div class='grid'>{% for item in result %}""" + CARD + """{% else %}<div class='card'>هیچ آگهی‌ای با این موقعیت یا عبارت جستجو پیدا نشد.</div>{% endfor %}</div></div>"""
    return page("کالا مود", body, user=user, result=result, categories=CATEGORIES, q=q, cat=cat, sort="newest", min_price="", max_price="", user_favs=favs, featured=featured, newest=newest, popular=popular, selected_city=location_label, selected_locations=selected_locations, location_label=location_label, active_homepage_ads=active_homepage_ads)


@app.route("/new-listing", methods=["GET"])
@login_required
def new_listing_page():
    body = """<div class='card'><h1>ثبت آگهی جدید</h1><p class='mini'>دسته‌بندی را انتخاب کن تا فیلدهای مناسب همان کالا نمایش داده شود.</p>
<form id='listing-form' method='post' action='{{url_for("add_listing")}}' enctype='multipart/form-data'>
<input type='hidden' name='submission_token' value='{{submission_token}}'>
<label>عنوان آگهی *</label><input name='title' maxlength='100' required placeholder='مثلاً آیفون ۱۳ سالم'>
<label>دسته‌بندی *</label><select id='listing-category' name='category' required>{% for c in categories if c!='همه' %}<option value='{{c}}'>{{c}}</option>{% endfor %}</select>
<div id='category-fields'></div>
<label>شماره تماس برای این آگهی (اختیاری)</label><input name='contact_phone' type='tel' dir='ltr' inputmode='numeric' autocomplete='tel' maxlength='16' style='direction:ltr;text-align:left;unicode-bidi:plaintext' value='{{user.phone or ""}}' placeholder='اگر نمی‌خواهی نمایش داده شود، خالی بگذار'><label>قیمت (تومان)</label><input name='price' maxlength='30' inputmode='numeric' placeholder='مثلاً 25000000 یا توافقی'>
<label>توضیحات</label><textarea name='description' maxlength='2000' placeholder='توضیحات کامل کالا را بنویس...'></textarea>
<label>تصاویر آگهی (حداکثر ۵ تصویر)</label><input type='file' name='images' accept='.jpg,.jpeg,.png,.webp' multiple>
<label>ویدیوی آگهی MP4 (اختیاری، کمتر از ۶۰ ثانیه و حداکثر ۲۰ مگابایت)</label><input type='file' id='listing-video' name='video' accept='video/mp4,.mp4'><div id='video-status' class='mini'>فقط یک ویدیو با مدت کمتر از یک دقیقه انتخاب کن.</div>
<div class='box'><h3>📍 موقعیت آگهی</h3><p class='mini'>با اجازه خودت، مکان گوشی گرفته می‌شود. دقت به GPS و مجوز مکان‌یابی گوشی بستگی دارد.</p>
<button type='button' class='light' id='get-location'>استفاده از موقعیت فعلی</button><div id='location-status' class='mini'>موقعیت هنوز انتخاب نشده است.</div>
<input type='hidden' name='latitude' id='latitude'><input type='hidden' name='longitude' id='longitude'>
<label>شهر / محله (اختیاری)</label><input name='location_text' maxlength='120' value='{{user.city or ""}}' placeholder='مثلاً تهران، صادقیه'>
<div id='map-preview' style='display:none;margin-top:10px'><iframe id='map-frame' title='پیش‌نمایش موقعیت' width='100%' height='240' style='border:0;border-radius:12px' loading='lazy'></iframe><a id='map-link' class='btn light' target='_blank' rel='noopener'>بازکردن نقشه</a></div></div>
<div id='listing-upload-status' class='mini' role='status' aria-live='polite'></div><progress id='listing-upload-progress' max='100' value='0' style='display:none;width:100%;height:12px'></progress><button class='blue' id='submit-listing' type='submit'>ثبت آگهی</button> <a class='btn light' href='{{url_for("home")}}'>انصراف</a>
</form></div>
<script>
(function(){
 const sel=document.getElementById('listing-category'), box=document.getElementById('category-fields');
 const fields={
 'خودرو':[['brand','برند و مدل','مثلاً پژو ۲۰۶'],['year','سال ساخت','مثلاً ۱۳۹۸'],['mileage','کارکرد (کیلومتر)','مثلاً ۱۲۰۰۰۰'],['gearbox','گیربکس','دنده‌ای / اتوماتیک'],['body_condition','وضعیت بدنه','بی‌رنگ / رنگ‌شده'],['repair','نیاز به تعمیر','ندارد / دارد'],['fuel','نوع سوخت','بنزین / دوگانه‌سوز'],['insurance','بیمه شخص ثالث','مدت بیمه']],
 'موبایل':[['brand','برند گوشی','مثلاً سامسونگ'],['model','مدل','مثلاً Galaxy S23'],['storage','حافظه داخلی','۱۲۸ گیگابایت'],['ram','رم','۸ گیگابایت'],['condition','وضعیت','نو / کارکرده'],['battery','سلامت باتری (در صورت وجود)','مثلاً ۹۰٪'],['warranty','گارانتی','دارد / ندارد']],
 'لوازم دیجیتال':[['brand','برند',''],['model','مدل',''],['condition','وضعیت','نو / کارکرده'],['warranty','گارانتی','دارد / ندارد']],
 'املاک':[['property_type','نوع ملک','آپارتمان / خانه / زمین'],['area','متراژ (متر)',''],['rooms','تعداد اتاق',''],['floor','طبقه',''],['deal_type','نوع معامله','فروش / اجاره / رهن'],['build_year','سال ساخت','']],
 'لوازم خانه':[['brand','برند',''],['condition','وضعیت','نو / کارکرده'],['age','مدت استفاده',''],['delivery','امکان ارسال','دارد / ندارد']],
 'پوشاک':[['size','سایز',''],['condition','وضعیت','نو / کارکرده'],['color','رنگ',''],['brand','برند','']],
 'ورزش':[['brand','برند',''],['condition','وضعیت','نو / کارکرده'],['sport_type','رشته ورزشی','']],
 'کتاب':[['author','نویسنده',''],['language','زبان',''],['condition','وضعیت','نو / دست‌دوم'],['edition','چاپ','']],
 'سایر':[['condition','وضعیت کالا','نو / کارکرده']]
 };
 function render(){let arr=fields[sel.value]||[];box.innerHTML=arr.length?'<h3>مشخصات '+sel.value+'</h3>':'';arr.forEach(f=>{let lab=document.createElement('label');lab.textContent=f[1];let inp=document.createElement('input');inp.name='detail_'+f[0];inp.maxLength=100;inp.placeholder=f[2]||f[1];box.appendChild(lab);box.appendChild(inp);});}
 sel.addEventListener('change',render);render();
 const btn=document.getElementById('get-location'), status=document.getElementById('location-status');
 btn.addEventListener('click',()=>{if(!window.isSecureContext){status.textContent='برای مکان‌یابی، سایت باید با HTTPS باز شود.';return;}if(!navigator.geolocation){status.textContent='مکان‌یابی در این مرورگر پشتیبانی نمی‌شود؛ شهر یا محله را دستی وارد کن.';return;}btn.disabled=true;status.textContent='در حال دریافت موقعیت گوشی؛ اگر پیام اجازه آمد، گزینه مجاز را بزن...';const success=pos=>{const lat=Number(pos.coords.latitude),lon=Number(pos.coords.longitude);if(!Number.isFinite(lat)||!Number.isFinite(lon)){status.textContent='مختصات معتبر دریافت نشد؛ شهر را دستی وارد کن.';btn.disabled=false;return;}document.getElementById('latitude').value=lat;document.getElementById('longitude').value=lon;status.textContent='موقعیت ثبت شد؛ دقت تقریبی '+Math.round(pos.coords.accuracy)+' متر.';const map=document.getElementById('map-preview');map.style.display='block';document.getElementById('map-frame').src='https://www.openstreetmap.org/export/embed.html?bbox='+(lon-0.01)+'%2C'+(lat-0.01)+'%2C'+(lon+0.01)+'%2C'+(lat+0.01)+'&layer=mapnik&marker='+lat+'%2C'+lon;document.getElementById('map-link').href='https://www.openstreetmap.org/?mlat='+lat+'&mlon='+lon+'#map=16/'+lat+'/'+lon;btn.disabled=false;};const fail=err=>{let msg='مکان پیدا نشد؛ GPS و مجوز مکان‌یابی گوشی را بررسی کن یا شهر را دستی بنویس.';if(err&&err.code===1)msg='اجازه مکان‌یابی داده نشد. از تنظیمات مرورگر، دسترسی مکان را فعال کن یا شهر را دستی وارد کن.';else if(err&&err.code===3)msg='دریافت موقعیت زمان‌بر شد؛ کنار پنجره باز برو و دوباره تلاش کن.';status.textContent=msg;btn.disabled=false;};navigator.geolocation.getCurrentPosition(success,fail,{enableHighAccuracy:true,timeout:25000,maximumAge:60000});});
 const videoInput=document.getElementById('listing-video'), videoStatus=document.getElementById('video-status');
 let videoValid=true;
 videoInput.addEventListener('change',()=>{videoValid=true;const f=videoInput.files[0];if(!f){videoStatus.textContent='ویدیویی انتخاب نشده است.';return;}if(f.size>20*1024*1024){videoValid=false;videoStatus.textContent='حجم ویدیو بیشتر از ۲۰ مگابایت است.';videoInput.value='';return;}const temp=document.createElement('video');temp.preload='metadata';temp.onloadedmetadata=()=>{URL.revokeObjectURL(temp.src);if(!Number.isFinite(temp.duration)||temp.duration>=60){videoValid=false;videoInput.value='';videoStatus.textContent='مدت ویدیو باید کمتر از ۶۰ ثانیه باشد.';}else{videoStatus.textContent='ویدیو آماده است ('+Math.ceil(temp.duration)+' ثانیه).';}};temp.onerror=()=>{videoValid=false;videoInput.value='';videoStatus.textContent='فایل ویدیو قابل خواندن نیست؛ یک فایل MP4 انتخاب کن.';};temp.src=URL.createObjectURL(f);});
 async function kmCompressImage(file,maxEdge,quality,maxBytes){
  if(!file||!file.type||!file.type.startsWith('image/'))return file;
  try{const bitmap=await createImageBitmap(file);const scale=Math.min(1,maxEdge/Math.max(bitmap.width,bitmap.height));const canvas=document.createElement('canvas');canvas.width=Math.max(1,Math.round(bitmap.width*scale));canvas.height=Math.max(1,Math.round(bitmap.height*scale));const ctx=canvas.getContext('2d',{alpha:false});ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);bitmap.close();const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',quality));if(!blob||blob.size>=file.size||blob.size>maxBytes)return file;return new File([blob],file.name.replace(/[.][^.]+$/,'')+'.jpg',{type:'image/jpeg',lastModified:file.lastModified});}catch(_){return file;}
 }
 const listingForm=document.getElementById('listing-form');
 listingForm.addEventListener('submit',async function(e){
  e.preventDefault();if(!videoValid){alert('لطفاً ویدیوی معتبر کمتر از ۶۰ ثانیه انتخاب کن.');return;}
  const b=document.getElementById('submit-listing'),status=document.getElementById('listing-upload-status'),progress=document.getElementById('listing-upload-progress');if(b.dataset.sent==='1')return;
  b.dataset.sent='1';b.disabled=true;progress.style.display='block';progress.value=0;status.textContent='در حال آماده‌سازی و کم‌حجم‌سازی تصاویر...';
  try{const data=new FormData(listingForm),files=[...(listingForm.querySelector('input[name=images]')?.files||[])];data.delete('images');for(let i=0;i<files.length;i++){status.textContent='آماده‌سازی تصویر '+(i+1)+' از '+files.length+'...';const f=await kmCompressImage(files[i],1800,.84,9*1024*1024);data.append('images',f,f.name);}
   const xhr=new XMLHttpRequest();xhr.open('POST',listingForm.action,true);xhr.withCredentials=true;xhr.upload.onprogress=ev=>{if(ev.lengthComputable){progress.value=Math.round(ev.loaded/ev.total*100);status.textContent='در حال ارسال آگهی و تصاویر: '+progress.value+'٪';}};
   xhr.onload=()=>{if(xhr.status>=200&&xhr.status<400){status.textContent='آگهی ارسال شد؛ در حال بازکردن صفحه آگهی...';window.location.href=xhr.responseURL||window.location.href;}else{status.textContent=(xhr.responseText||'ارسال انجام نشد.').replace(/<[^>]*>/g,' ').slice(0,350);b.disabled=false;b.dataset.sent='0';b.textContent='تلاش دوباره برای ثبت آگهی';}};
   xhr.onerror=()=>{status.textContent='ارتباط قطع شد؛ اینترنت را بررسی کن و دوباره بزن. اگر آگهی ثبت شده باشد، از ثبت دوباره خودداری کن.';b.disabled=false;b.dataset.sent='0';b.textContent='تلاش دوباره برای ثبت آگهی';};xhr.ontimeout=()=>{status.textContent='ارسال بیش از حد طول کشید؛ اتصال اینترنت را بررسی کن.';b.disabled=false;b.dataset.sent='0';b.textContent='تلاش دوباره برای ثبت آگهی';};xhr.timeout=180000;xhr.send(data);
  }catch(err){status.textContent='آماده‌سازی فایل ناموفق بود؛ دوباره تلاش کن.';b.disabled=false;b.dataset.sent='0';b.textContent='ثبت آگهی';}
 });
})();
</script>"""
    return page("ثبت آگهی جدید", body, user=current_user(), categories=CATEGORIES, submission_token=uuid.uuid4().hex)


@app.route("/add", methods=["POST"])
@login_required
def add_listing():
    user = current_user()
    submission_token = request.form.get("submission_token", "").strip()[:64]
    if submission_token:
        previous = next((x for x in listings if str(x.get("owner_id")) == str(user.get("id")) and x.get("submission_token") == submission_token), None)
        if previous:
            return redirect(url_for("listing_detail", listing_id=previous["id"]))
    title = request.form.get("title", "").strip()
    category = request.form.get("category", "سایر")
    price = request.form.get("price", "").strip() or "توافقی"
    description = request.form.get("description", "").strip()
    location_text = request.form.get("location_text", "").strip()[:120]
    contact_phone = normalize_iran_phone(request.form.get("contact_phone", ""))
    if contact_phone and not valid_iran_mobile(contact_phone):
        return "شماره موبایل باید با ۰۹ شروع شود و ۱۱ رقم باشد یا خالی بماند.", 400
    latitude = request.form.get("latitude", "").strip()
    longitude = request.form.get("longitude", "").strip()
    details = {k[7:]: str(v).strip()[:100] for k, v in request.form.items() if k.startswith("detail_") and str(v).strip()}
    if latitude or longitude:
        try:
            lat_num, lon_num = float(latitude), float(longitude)
            if not (-90 <= lat_num <= 90 and -180 <= lon_num <= 180):
                raise ValueError("مختصات خارج از محدوده است")
            latitude, longitude = str(lat_num), str(lon_num)
        except (TypeError, ValueError):
            latitude, longitude = "", ""
    if not title:
        return "عنوان آگهی الزامی است.", 400
    if len(title) > 100 or len(description) > 2000 or len(price) > 30:
        return "اطلاعات آگهی بیش از حد مجاز است.", 400
    if contains_bad_word(title + " " + description):
        return "عنوان یا توضیحات شامل کلمات نامناسب است.", 400
    if category not in CATEGORIES or category == "همه":
        category = "سایر"
    saved_images = []
    uploaded_images = [f for f in (request.files.getlist("images") or [request.files.get("image")]) if f and f.filename]
    if len(uploaded_images) > MAX_IMAGES:
        return "حداکثر ۵ تصویر برای هر آگهی مجاز است؛ تعداد تصاویر را کم کن.", 400
    for image in uploaded_images:
        if not allowed_file(image.filename):
            cleanup_staged_media(saved_images)
            return "فرمت تصویر مجاز نیست. فقط JPG/JPEG/PNG/WEBP.", 400
        if stream_size(image) > MAX_IMAGE_BYTES:
            cleanup_staged_media(saved_images)
            return "حجم هر تصویر باید حداکثر ۱۰ مگابایت باشد.", 400
        safe = secure_filename(image.filename)
        if not safe or "." not in safe:
            cleanup_staged_media(saved_images)
            return "نام فایل تصویر معتبر نیست.", 400
        ext = safe.rsplit(".", 1)[1].lower()
        if not file_signature_matches(image, ext):
            cleanup_staged_media(saved_images)
            return "محتوای فایل با پسوند تصویر مطابقت ندارد؛ تصویر اصلی JPG، PNG یا WEBP انتخاب کن.", 400
        filename = uuid.uuid4().hex + "." + ext
        try:
            filename = store_media(image, filename)
        except RuntimeError as exc:
            cleanup_staged_media(saved_images)
            return str(exc), 503
        saved_images.append(filename)
    filename = saved_images[0] if saved_images else ""
    video_filename = ""
    video = request.files.get("video")
    if video and video.filename:
        safe_video = secure_filename(video.filename)
        if not safe_video or "." not in safe_video:
            cleanup_staged_media(saved_images)
            return "نام فایل ویدیو معتبر نیست.", 400
        video_ext = safe_video.rsplit(".", 1)[1].lower()
        if video_ext not in VIDEO_EXT:
            cleanup_staged_media(saved_images)
            return "فرمت ویدیو مجاز نیست؛ فقط MP4 پذیرفته می‌شود.", 400
        if stream_size(video) > MAX_VIDEO_BYTES:
            cleanup_staged_media(saved_images)
            return "حجم ویدیو باید حداکثر ۲۰ مگابایت باشد.", 400
        if video_ext != "mp4":
            cleanup_staged_media(saved_images)
            return "برای بررسی مطمئن مدت ویدیو، فعلاً فقط فایل MP4 پذیرفته می‌شود.", 400
        video.stream.seek(0)
        video_header = video.stream.read(12)
        video.stream.seek(0)
        if len(video_header) < 12 or video_header[4:8] != b"ftyp":
            cleanup_staged_media(saved_images)
            return "ساختار فایل ویدیو معتبر نیست؛ یک فایل MP4 استاندارد انتخاب کن.", 400
        video_filename = uuid.uuid4().hex + "." + video_ext
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(prefix="kalamod_video_", suffix=".mp4", delete=False) as temp_file:
                temp_path = temp_file.name
                video.save(temp_file)
            duration = mp4_duration_seconds(temp_path)
        finally:
            if temp_path and os.path.exists(temp_path):
                try: os.remove(temp_path)
                except OSError: pass
        if duration is None or duration >= 60:
            cleanup_staged_media(saved_images)
            return "مدت ویدیوی MP4 قابل تأیید نیست یا به ۶۰ ثانیه رسیده است؛ ویدیوی معتبر کمتر از ۶۰ ثانیه انتخاب کن.", 400
        video.stream.seek(0)
        try:
            video_filename = store_media(video, video_filename)
        except RuntimeError as exc:
            cleanup_staged_media(saved_images)
            return str(exc), 503
    # A single POST creates exactly one listing record.
    item = {
        "id": next_listing_id(), "title": title, "category": category, "price": price,
        "description": description, "image": filename, "images": saved_images,
        "video": video_filename,
        "details": details, "location_text": location_text, "city": (user.get("city") or ""), "contact_phone": contact_phone, "submission_token": submission_token,
        "latitude": latitude if latitude and longitude else "", "longitude": longitude if latitude and longitude else "",
        "created_at": now_text(),
        "owner_id": user["id"], "owner_name": user["username"], "active": True,
        "featured_until": "", "last_ladder_at": "", "views": 0, "status": "active",
        "expires_at": iso_after(LISTING_DAYS),
    }
    listings.append(item)
    save_json(FILES["listings"], listings)
    return redirect(url_for("listing_detail", listing_id=item["id"]))


@app.route("/listing/<int:listing_id>")
def listing_detail(listing_id):
    item = find_listing(listing_id)
    user = current_user()
    if not item:
        return "آگهی پیدا نشد.", 404
    if not active_for_public(item) and not is_admin(user):
        return "این آگهی در حال حاضر غیرفعال است.", 404
    item["views"] = int(item.get("views", 0) or 0) + 1
    if not is_admin(user):
        view_events.append({"listing_id": str(listing_id), "viewer_id": str((user or {}).get("id", "guest")), "created_at": now_text()})
        if len(view_events) > 100000:
            del view_events[:-100000]
        save_json(FILES["view_events"], view_events)
    save_json(FILES["listings"], listings)
    owner_id = item.get("owner_id") or "legacy"
    owner_name = item.get("owner_name") or "کاربر قدیمی"
    seller = get_user_by_id(owner_id)
    seller_phone = str(item.get("contact_phone") if "contact_phone" in item else (seller or {}).get("phone", "")).strip()
    favs = favorites.get(str(user.get("id")), favorites.get(user.get("id"), [])) if user else []
    fav = bool(user and item["id"] in favs)
    body = """<div class='card listing-detail-card'><div class='km-detail-toolbar'><a class='km-tool-link' href='{{url_for("share_listing",listing_id=item.id)}}' aria-label='اشتراک‌گذاری آگهی' title='اشتراک‌گذاری'><svg viewBox='0 0 24 24'><circle cx='18' cy='5' r='3'/><circle cx='6' cy='12' r='3'/><circle cx='18' cy='19' r='3'/><path d='m8.7 10.7 6.6-4.4m-6.6 7 6.6 4.4'/></svg></a><form method='post' action='{{url_for("toggle_favorite",listing_id=item.id)}}'><button class='km-tool-button km-favorite-button {% if fav %}is-favorite{% endif %}' type='submit' aria-pressed='{{"true" if fav else "false"}}' aria-label='{% if fav %}حذف از علاقه‌مندی‌ها{% else %}افزودن به علاقه‌مندی‌ها{% endif %}' title='{% if fav %}حذف از علاقه‌مندی‌ها{% else %}افزودن به علاقه‌مندی‌ها{% endif %}'><svg viewBox='0 0 24 24' aria-hidden='true'><path d='M6 3.8A1.8 1.8 0 0 1 7.8 2h8.4A1.8 1.8 0 0 1 18 3.8V22l-6-3.8L6 22z'/></svg></button></form></div>{% set gallery = item.get('images') or ([item.get('image')] if item.get('image') else []) %}{% set media_count = (1 if item.get('video') else 0) + (gallery|length) %}<section class='km-gallery' id='km-gallery' aria-label='گالری تصاویر و ویدیو'>{% if item.get('video') %}<div class='km-slide'><video controls playsinline preload='metadata' src='{{url_for("uploaded_file",filename=item.get("video"))}}'></video></div>{% endif %}{% for photo in gallery %}<div class='km-slide' {% if item.get('video') or not loop.first %}hidden{% endif %}><img src='{{url_for("uploaded_file",filename=photo)}}' alt='تصویر آگهی {{loop.index}}'></div>{% endfor %}{% if media_count > 1 %}<button type='button' class='km-arrow km-prev' onclick='kmMove(-1)' aria-label='رسانه قبلی'>‹</button><button type='button' class='km-arrow km-next' onclick='kmMove(1)' aria-label='رسانه بعدی'>›</button><div class='km-dots' id='km-dots'>{% for n in range(media_count) %}<button type='button' class='km-dot {% if loop.first %}active{% endif %}' onclick='kmShow({{loop.index0}})' aria-label='نمایش مورد {{loop.index}}'></button>{% endfor %}</div><span class='km-media-count' id='km-media-count'>۱ / {{media_count}}</span>{% endif %}</section><script>(function(){const g=document.getElementById('km-gallery');if(!g)return;const slides=[...g.querySelectorAll('.km-slide')],dots=[...g.querySelectorAll('.km-dot')];let index=0,startX=0;window.kmShow=function(n){if(!slides.length)return;index=(n+slides.length)%slides.length;slides.forEach((el,i)=>{el.hidden=i!==index;const v=el.querySelector('video');if(v&&i!==index){v.pause();}});dots.forEach((d,i)=>d.classList.toggle('active',i===index));const c=document.getElementById('km-media-count');if(c)c.textContent=(index+1)+' / '+slides.length;};window.kmMove=function(d){kmShow(index+d);};g.addEventListener('touchstart',e=>{startX=e.changedTouches[0].clientX;},{passive:true});g.addEventListener('touchend',e=>{const dx=e.changedTouches[0].clientX-startX;if(Math.abs(dx)>45)kmMove(dx<0?1:-1);},{passive:true});g.addEventListener('keydown',e=>{if(e.key==='ArrowLeft')kmMove(1);if(e.key==='ArrowRight')kmMove(-1);});})();</script><div class='km-lightbox' id='km-lightbox' role='dialog' aria-modal='true' aria-label='نمایش تمام‌صفحه رسانه'><button class='km-lightbox-close' type='button' aria-label='بستن' onclick='kmLightboxClose()'>×</button><button class='km-lightbox-nav prev' type='button' aria-label='رسانه قبلی' onclick='kmLightboxMove(-1)'>‹</button><div id='km-lightbox-stage' style='display:flex;align-items:center;justify-content:center;width:100%;height:100%'></div><button class='km-lightbox-nav next' type='button' aria-label='رسانه بعدی' onclick='kmLightboxMove(1)'>›</button><span class='km-lightbox-count' id='km-lightbox-count'></span></div><script>(function(){const gallery=document.getElementById('km-gallery'),box=document.getElementById('km-lightbox'),stage=document.getElementById('km-lightbox-stage'),count=document.getElementById('km-lightbox-count');if(!gallery||!box||!stage)return;function active(){return [...gallery.querySelectorAll('.km-slide')].filter(x=>!x.hidden)}function show(){const slides=[...gallery.querySelectorAll('.km-slide')];const visible=slides.findIndex(x=>!x.hidden);if(visible<0)return;const source=slides[visible].querySelector('img,video');if(!source)return;stage.replaceChildren();const clone=source.cloneNode(true);clone.className='km-lightbox-media';clone.removeAttribute('width');clone.removeAttribute('height');if(clone.tagName==='VIDEO'){clone.controls=true;clone.autoplay=true;clone.playsInline=true;}else{clone.style.cursor='zoom-in';clone.addEventListener('click',()=>{const z=clone.style.transform==='scale(2)'?'scale(1)':'scale(2)';clone.style.transform=z;clone.style.cursor=z==='scale(2)'?'zoom-out':'zoom-in';});}stage.appendChild(clone);if(count)count.textContent=(visible+1)+' / '+slides.length;box.classList.add('open');document.body.style.overflow='hidden';}window.kmLightboxClose=function(){box.classList.remove('open');stage.replaceChildren();document.body.style.overflow='';};window.kmLightboxMove=function(delta){if(typeof window.kmMove==='function')window.kmMove(delta);show();};gallery.querySelectorAll('.km-slide img').forEach(el=>el.addEventListener('click',show));gallery.querySelectorAll('.km-slide video').forEach(el=>{const b=document.createElement('button');b.type='button';b.className='km-video-open';b.textContent='⛶ نمایش تمام‌صفحه';b.addEventListener('click',show);el.parentElement.appendChild(b);});box.addEventListener('click',e=>{if(e.target===box)window.kmLightboxClose();});document.addEventListener('keydown',e=>{if(!box.classList.contains('open'))return;if(e.key==='Escape')window.kmLightboxClose();if(e.key==='ArrowLeft')window.kmLightboxMove(1);if(e.key==='ArrowRight')window.kmLightboxMove(-1);});})();</script>{% if featured_active(item) %}<span class='badge'>⭐ آگهی ویژه</span>{% endif %}<h1>{{item.title}}</h1><div class='km-summary'><div class='km-summary-row'><span>قیمت</span><strong class='km-price'>{{format_price(item.price)}}</strong></div><div class='km-summary-row'><span>وضعیت</span><strong>{% if item.status=='sold' %}فروخته‌شده{% else %}فعال{% endif %}</strong></div><div class='km-summary-row'><span>دسته‌بندی</span><strong>{{item.category}}</strong></div><div class='km-summary-row'><span>زمان ثبت</span><strong>{{relative_time(item.get('created_at'))}}</strong></div><div class='km-summary-row'><span>موقعیت</span><strong>{{item.get('location_text') or ('ثبت‌شده روی نقشه' if item.get('latitude') and item.get('longitude') else 'ثبت نشده')}}</strong></div><div class='km-summary-row'><span>بازدید</span><strong>{{item.views}}</strong></div></div><div class='km-price-words'>قیمت به حروف: <strong>{{format_price_words(item.price)}}</strong></div>{% if item.get('details') %}<section class='km-info-section'><h2>مشخصات کالا</h2><div class='km-spec-list'>{% for key,value in item.get('details',{}).items() %}<div class='km-spec-row'><span class='km-spec-label'>{{ {'brand':'برند','model':'مدل','storage':'حافظه داخلی','ram':'حافظه RAM','condition':'وضعیت','battery':'سلامت باتری','warranty':'گارانتی','year':'سال ساخت','mileage':'کارکرد','gearbox':'گیربکس','body_condition':'وضعیت بدنه','repair':'نیاز به تعمیر','fuel':'نوع سوخت','insurance':'بیمه','property_type':'نوع ملک','area':'متراژ','rooms':'تعداد اتاق','floor':'طبقه','deal_type':'نوع معامله','build_year':'سال ساخت','age':'مدت استفاده','delivery':'امکان ارسال','size':'سایز','color':'رنگ','sport_type':'رشته ورزشی','author':'نویسنده','language':'زبان','edition':'نوبت چاپ'}.get(key,key) }}</span><strong class='km-spec-value'>{{value}}</strong></div>{% endfor %}</div></section>{% endif %}<div class='box'><h3>توضیحات</h3><p style='line-height:2;white-space:pre-wrap'>{{item.description or 'توضیحی ثبت نشده است.'}}</p></div>{% if item.get('location_text') or (item.get('latitude') and item.get('longitude')) %}<div class='box'><h3>📍 موقعیت آگهی</h3>{% if item.get('location_text') %}<p>{{item.get('location_text')}}</p>{% endif %}{% if item.get('latitude') and item.get('longitude') %}<iframe title='نقشه موقعیت آگهی' width='100%' height='260' style='border:0;border-radius:12px' loading='lazy' src='https://www.openstreetmap.org/export/embed.html?bbox={{(item.get('longitude')|float - 0.01)}}%2C{{(item.get('latitude')|float - 0.01)}}%2C{{(item.get('longitude')|float + 0.01)}}%2C{{(item.get('latitude')|float + 0.01)}}&layer=mapnik&marker={{item.get('latitude')}}%2C{{item.get('longitude')}}'></iframe><p><a class='btn light' target='_blank' rel='noopener' href='https://www.google.com/maps?q={{item.get("latitude")}},{{item.get("longitude")}}'>مشاهده موقعیت روی نقشه</a></p>{% endif %}</div>{% endif %}{% if not user or user.id|string != owner_id|string %}<section class='km-contact-card'><h3>ارتباط با فروشنده</h3>{% if seller_phone %}<p class='mini'>شماره تماس ثبت‌شده فروشنده</p><div class='km-contact-actions'><a class='km-call' href='tel:{{seller_phone}}'>تماس با فروشنده</a><a class='km-sms' href='sms:{{seller_phone}}'>پیامک</a></div>{% else %}<p class='mini'>فروشنده هنوز شماره تماس خود را در پروفایل ثبت نکرده است.</p>{% endif %}<div class='km-contact-actions'>{% if user and user.id|string != owner_id|string %}<a class='km-sms' href='{{url_for("chat",listing_id=item.id)}}'>چت با فروشنده</a>{% elif not user %}<a class='km-sms' href='{{url_for("login",next=request.path)}}'>چت با فروشنده</a>{% endif %}<a class='km-tool-link' href='{{url_for("seller_page",seller_id=owner_id)}}'>پروفایل فروشنده</a></div></section>{% endif %}<div class='actions'>{% if user %}{% if user.id==owner_id %}<a class='btn light' href='{{url_for("edit_listing",listing_id=item.id)}}'>✏️ ویرایش</a><form method='post' action='{{url_for("delete_listing",listing_id=item.id)}}' onsubmit='return confirm("حذف شود؟")'><button class='red' type='submit'>🗑 حذف</button></form>{% if item.status=='active' %}<form method='post' action='{{url_for("mark_sold",listing_id=item.id)}}' onsubmit='return confirm("آگهی به عنوان فروخته‌شده ثبت شود؟")'><button class='light' type='submit'>✅ فروخته شد</button></form>{% else %}<form method='post' action='{{url_for("mark_active",listing_id=item.id)}}'><button class='green' type='submit'>↩️ فعال‌سازی دوباره</button></form>{% endif %}<a class='btn orange' href='{{url_for("promote_listing",listing_id=item.id)}}'>🚀 درآمدزایی و ارتقا</a>{% endif %}{% else %}<a class='btn blue' href='{{url_for("login",next=request.path)}}'>برای پیام و علاقه‌مندی وارد شو</a>{% endif %}<a class='btn light' href='{{url_for("report_listing",listing_id=item.id)}}'>⚠️ گزارش</a></div></div>"""
    return page(item.get("title", "آگهی"), body, user=user, item=item, owner_id=owner_id, owner_name=owner_name, fav=fav, seller_phone=seller_phone)


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("home"))
    err = ""
    nxt = safe_next(request.args.get("next") or request.form.get("next"))
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")
        if len(name) < 3:
            err = "نام کاربری باید حداقل ۳ کاراکتر باشد."
        elif len(name) > 30:
            err = "نام کاربری بیش از حد طولانی است."
        elif not all(ch.isalnum() or ch in "_-" for ch in name):
            err = "نام کاربری فقط با حروف، عدد، _ یا - باشد."
        elif len(password) < 6:
            err = "رمز عبور باید حداقل ۶ کاراکتر باشد."
        elif password != password2:
            err = "تکرار رمز عبور درست نیست."
        elif get_user_by_username(name):
            err = "این نام کاربری قبلاً ثبت شده است."
        else:
            user = {"id": uuid.uuid4().hex, "username": name, "password": generate_password_hash(password), "created_at": now_text(), "role": "user", "disabled": False}
            users.append(user)
            save_json(FILES["users"], users)
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("edit_profile", next=nxt))
    body = """<div class='card'><h1>ثبت‌نام</h1>{% if err %}<div class='err'>{{err}}</div>{% endif %}<form method='post'><input type='hidden' name='next' value='{{nxt}}'><label>نام کاربری</label><input name='username' minlength='3' maxlength='30' required><label>رمز عبور</label><input type='password' name='password' minlength='6' required><label>تکرار رمز</label><input type='password' name='password2' minlength='6' required><button class='blue'>ثبت‌نام</button></form><p>حساب داری؟ <a style='color:#2563eb' href='{{url_for("login")}}'>ورود</a></p></div>"""
    return page("ثبت‌نام", body, user=None, err=err, nxt=nxt)


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("home"))
    err = ""
    nxt = safe_next(request.args.get("next") or request.form.get("next"))
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        if login_rate_limited(ip):
            err = "تعداد تلاش‌های ورود زیاد است. چند دقیقه بعد دوباره تلاش کن."
            return page("ورود", """<div class='card'><h1>ورود</h1><div class='err'>{{err}}</div><p>لطفاً چند دقیقه صبر کن و دوباره تلاش کن.</p></div>""", user=None, err=err)
        name = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_user_by_username(name)
        valid = False
        if user:
            try:
                valid = check_password_hash(user.get("password", ""), password)
            except Exception:
                valid = False
        if valid and user.get("disabled", False):
            err = "این حساب توسط مدیریت غیرفعال شده است."
            record_login_failure(ip)
        elif valid:
            clear_login_failures(ip)
            session.clear()
            session["user_id"] = user["id"]
            try:
                saved_profile_version = int(user.get("profile_version", 0) or 0)
            except (TypeError, ValueError):
                saved_profile_version = 0
            if not user.get("profile_completed") or saved_profile_version < PROFILE_SCHEMA_VERSION:
                return redirect(url_for("edit_profile", next=nxt))
            return redirect(nxt)
        else:
            record_login_failure(ip)
            err = "نام کاربری یا رمز عبور اشتباه است."
    body = """<div class='card'><h1>ورود</h1>{% if err %}<div class='err'>{{err}}</div>{% endif %}<form method='post'><input type='hidden' name='next' value='{{nxt}}'><label>نام کاربری</label><input name='username' required><label>رمز عبور</label><input type='password' name='password' required><button class='blue'>ورود</button></form><p>حساب نداری؟ <a style='color:#2563eb' href='{{url_for("register")}}'>ثبت‌نام</a></p></div>"""
    return page("ورود", body, user=None, err=err, nxt=nxt)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/profile/edit", methods=["GET", "POST"])
@login_required
def edit_profile():
    user = current_user()
    err = ""
    nxt = safe_next(request.args.get("next") or request.form.get("next") or url_for("home"))
    avatars = ["👨🏻", "👩🏻", "👨🏽", "👩🏽", "👨🏻‍🦳", "👩🏻‍🦳", "🧑🏻", "🧑🏽", "👴🏻", "👵🏻", "🧔🏻", "👩🏻‍🦱"]
    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()[:40]
        avatar = request.form.get("avatar", avatars[0])
        city = request.form.get("city", "").strip()
        phone = normalize_iran_phone(request.form.get("phone", ""))
        if not display_name:
            err = "نام نمایشی را وارد کن."
        elif avatar not in avatars:
            err = "تصویر پروفایل انتخاب‌شده معتبر نیست."
        elif not re.fullmatch(r"[\u0600-\u06FF0-9۰-۹\s‌ـ\-()]{2,60}", city):
            err = "یک نام شهر معتبر فارسی انتخاب کن."
        elif phone and not valid_iran_mobile(phone):
            err = "شماره موبایل باید با ۰۹ شروع شود و ۱۱ رقم باشد یا خالی بماند."
        else:
            user.update({"display_name": display_name, "avatar": avatar, "city": city, "profile_completed": True, "profile_version": PROFILE_SCHEMA_VERSION})
            if phone:
                user["phone"] = phone
            save_json(FILES["users"], users)
            session["selected_city"] = city
            return redirect(nxt)
    body = """<div class='card km-profile-edit'><h1>تکمیل پروفایل کالا مود</h1><p class='mini'>نام نمایشی و تصویر پروفایل خود را انتخاب کن. هر حساب فقط یک شهر اصلی دارد.</p>{% if err %}<div class='err'>{{err}}</div>{% endif %}<form method='post'><input type='hidden' name='next' value='{{nxt}}'><label>نام نمایشی</label><input name='display_name' maxlength='40' required value='{{user.display_name or user.username}}' placeholder='نامی که دیگران می‌بینند'><label>تصویر پروفایل</label><div class='km-avatar-grid'>{% for a in avatars %}<label class='km-avatar-choice'><input type='radio' name='avatar' value='{{a}}' {% if (user.avatar or avatars[0])==a %}checked{% endif %}><span>{{a}}</span></label>{% endfor %}</div><label>شهر محل سکونت (فقط یک شهر)</label><input id='profile-city' name='city' list='km-city-list' value='{{user.city or ""}}' placeholder='شهر خود را جستجو و انتخاب کن' required><datalist id='km-city-list'></datalist><p class='mini' id='profile-city-status'>فهرست کامل شهرهای ایران در حال بارگذاری است…</p><script>(async function(){try{const r=await fetch('https://cdn.jsdelivr.net/gh/sajaddp/list-of-cities-in-Iran@main/dist/json/cities-filtered.json');if(!r.ok)throw Error();const rows=await r.json(),dl=document.getElementById('km-city-list'),names=[...new Set(rows.map(x=>x.name))].sort((a,b)=>a.localeCompare(b,'fa'));names.forEach(n=>{const o=document.createElement('option');o.value=n;dl.appendChild(o);});document.getElementById('profile-city-status').textContent='فهرست کامل '+names.length+' شهر بارگذاری شد؛ فقط یک شهر انتخاب کن.';}catch(e){document.getElementById('profile-city-status').textContent='فهرست شهرها بارگذاری نشد؛ اتصال اینترنت را بررسی کن.';}})();</script><label>شماره تماس (اختیاری)</label><input name='phone' type='tel' dir='ltr' inputmode='numeric' autocomplete='tel' style='direction:ltr;text-align:left;unicode-bidi:plaintext' value='{{user.phone or ""}}' placeholder='مثلاً 09123456789'><p class='mini'>تأیید پیامکی شماره پس از اتصال سرویس پیامک فعال می‌شود؛ در حال حاضر شماره تأییدشده محسوب نمی‌شود.</p><button class='blue'>ذخیره پروفایل</button></form></div>"""
    return page("تکمیل پروفایل", body, user=user, err=err, nxt=nxt, avatars=avatars, cities=ALL_CITY_NAMES)

@app.route("/choose-city", methods=["GET", "POST"])
def choose_city():
    user = current_user()
    nxt = safe_next(request.args.get("next") or request.form.get("next") or url_for("home"))
    if request.method == "POST":
        city = request.form.get("city", "").strip()
        if not re.fullmatch(r"[\u0600-\u06FF0-9۰-۹\s‌ـ\-()]{2,60}", city):
            return "لطفاً یک شهر معتبر از فهرست انتخاب کن.", 400
        if user:
            user["city"] = city
            save_json(FILES["users"], users)
        session["selected_city"] = city
        return redirect(nxt)
    current_city = (user or {}).get("city") or session.get("selected_city", "")
    body = """<div class='card km-city-picker'><div class='km-city-head'><a href='{{nxt}}'>←</a><h1>شهر محل سکونت</h1></div><p class='mini'>برای حساب کاربری فقط یک شهر اصلی انتخاب می‌شود. این تنظیم با موقعیت‌های چندگانه جستجو تفاوت دارد.</p><label>جستجو و انتخاب شهر</label><input id='km-city-search' name='city' form='single-city-form' list='km-single-city-list' value='{{current_city}}' placeholder='نام شهر را بنویس و از فهرست انتخاب کن' autocomplete='off' required><datalist id='km-single-city-list'></datalist><p class='mini' id='km-single-city-status'>در حال بارگذاری فهرست کامل شهرهای ایران…</p><form id='single-city-form' method='post'><input type='hidden' name='next' value='{{nxt}}'><button class='blue'>ذخیره شهر محل سکونت</button></form></div><script>(async function(){try{const r=await fetch('https://cdn.jsdelivr.net/gh/sajaddp/list-of-cities-in-Iran@main/dist/json/cities-filtered.json');if(!r.ok)throw Error();const rows=await r.json(),dl=document.getElementById('km-single-city-list'),names=[...new Set(rows.map(x=>x.name))].sort((a,b)=>a.localeCompare(b,'fa'));names.forEach(n=>{const o=document.createElement('option');o.value=n;dl.appendChild(o);});document.getElementById('km-single-city-status').textContent='فهرست کامل '+names.length+' شهر بارگذاری شد؛ فقط یک شهر انتخاب کن.';}catch(e){document.getElementById('km-single-city-status').textContent='فهرست شهرها بارگذاری نشد؛ اتصال اینترنت را بررسی کن.';}})();</script>"""
    return page("انتخاب شهر محل سکونت", body, user=user, nxt=nxt, current_city=current_city)


@app.route("/choose-search-locations", methods=["GET", "POST"])
@login_required
def choose_search_locations():
    user = current_user()
    nxt = safe_next(request.args.get("next") or request.form.get("next") or url_for("home"))
    if request.method == "POST":
        selected = [x.strip()[:100] for x in request.form.getlist("locations") if x.strip()]
        if "همه" in selected or not selected:
            selected = ["همه"]
        # Only plain location labels are accepted; these values are used as exact city names in search.
        selected = list(dict.fromkeys(x for x in selected if x == "همه" or re.fullmatch(r"[\u0600-\u06FF\s‌ـ\-]+", x)))
        if not selected:
            selected = ["همه"]
        session["search_locations"] = selected
        return redirect(nxt)
    current = session.get("search_locations") or ["همه"]
    body = """<div class='card km-city-picker'><div class='km-city-head'><a href='{{nxt}}'>←</a><h1>موقعیت آگهی‌ها</h1></div><p class='mini'>«همه شهرها» را انتخاب کن تا آگهی‌های سراسر ایران را ببینی؛ یا چند شهر و شهرستان را هم‌زمان انتخاب کن. این انتخاب فقط برای جستجو است و شهر محل سکونت حسابت را تغییر نمی‌دهد.</p><input id='km-location-search' placeholder='جستجوی شهر یا شهرستان' autocomplete='off'><form method='post'><input type='hidden' name='next' value='{{nxt}}'><div class='km-city-list' id='km-location-list'><label class='km-city-row'><input type='checkbox' name='locations' value='همه' {% if 'همه' in current %}checked{% endif %}><strong>🌍 همه شهرها و شهرستان‌ها</strong><span class='km-city-check'>✓</span></label><div id='km-location-data'><p class='mini'>در حال دریافت فهرست کامل و به‌روز شهرها و شهرستان‌های ایران…</p></div></div><div class='km-city-footer'><span class='mini' id='km-location-count'>انتخاب چندگانه فعال است</span><button class='blue'>اعمال موقعیت‌ها</button></div></form></div>
<script>(function(){const box=document.getElementById('km-location-data'),search=document.getElementById('km-location-search'),all=document.querySelector('input[value="همه"]');let loaded=false;function bind(){document.querySelectorAll('#km-location-list input[name="locations"]').forEach(x=>x.addEventListener('change',()=>{if(x.value==='همه'&&x.checked){document.querySelectorAll('#km-location-list input[name="locations"]').forEach(y=>{if(y!==x)y.checked=false;});}else if(x.checked&&all)all.checked=false;const n=[...document.querySelectorAll('#km-location-list input[name="locations"]:checked')].length;document.getElementById('km-location-count').textContent=n+' موقعیت انتخاب شده';}));}bind();async function load(){if(loaded)return;loaded=true;try{const base='https://cdn.jsdelivr.net/gh/sajaddp/list-of-cities-in-Iran@main/dist/json/';const [pr,co,ci]=await Promise.all([fetch(base+'provinces.json'),fetch(base+'counties.json'),fetch(base+'cities-filtered.json')]);if(!pr.ok||!co.ok||!ci.ok)throw Error('data');const [provinces,counties,cities]=await Promise.all([pr.json(),co.json(),ci.json()]);const pmap=Object.fromEntries(provinces.map(x=>[x.id,x.name])),cmap=Object.fromEntries(counties.map(x=>[x.id,x]));const chosen=new Set([...document.querySelectorAll('input[name="locations"]:checked')].map(x=>x.value));const groups={};cities.forEach(c=>{const county=cmap[c.county_id];const province=pmap[c.province_id]||'سایر';const countyName=county?.name||'شهرستان نامشخص';(groups[province]??={})[countyName]??=[];groups[province][countyName].push(c.name);});let html='';Object.keys(groups).sort((a,b)=>a.localeCompare(b,'fa')).forEach(p=>{html+='<section class="km-province"><h3>'+p+'</h3>';Object.keys(groups[p]).sort((a,b)=>a.localeCompare(b,'fa')).forEach(cn=>{const names=[...new Set(groups[p][cn])].sort((a,b)=>a.localeCompare(b,'fa'));const countyId=String(counties.find(c=>c.name===cn&&pmap[c.province_id]===p)?.id||'');html+='<div class="km-county-group"><label class="km-city-row km-county-row"><input type="checkbox" class="km-county-check" data-county="'+countyId+'"><strong>▸ شهرستان '+cn+'</strong><span class="km-city-check">✓</span></label>';names.forEach(name=>{const checked=chosen.has(name)?'checked':'';html+='<label class="km-city-row km-city-option" data-county="'+countyId+'"><input type="checkbox" name="locations" value="'+name.replace(/"/g,'&quot;')+'" '+checked+'><span>'+name+'</span><span class="km-city-check">✓</span></label>';});html+='</div>';});html+='</section>';});box.innerHTML=html;document.querySelectorAll('.km-county-check').forEach(x=>x.addEventListener('change',()=>{document.querySelectorAll('.km-city-option[data-county="'+x.dataset.county+'"] input').forEach(y=>y.checked=x.checked);if(x.checked&&all)all.checked=false;}));document.querySelectorAll('#km-location-list input[name="locations"]').forEach(x=>x.addEventListener('change',()=>{if(x.value==='همه'&&x.checked)document.querySelectorAll('#km-location-list input[name="locations"]').forEach(y=>{if(y!==x)y.checked=false;});else if(x.checked&&all)all.checked=false;}));document.getElementById('km-location-count').textContent='فهرست به‌روز بارگذاری شد · '+cities.length+' رکورد شهر';}catch(e){box.innerHTML='<p class="mini">دریافت فهرست کامل ناموفق بود. اتصال اینترنت را بررسی و صفحه را دوباره باز کن.</p>';document.getElementById('km-location-count').textContent='فهرست کامل بارگذاری نشد؛ انتخاب ناقص نمایش داده نمی‌شود.';}}load();search.addEventListener('input',()=>{const q=search.value.trim().toLocaleLowerCase();document.querySelectorAll('#km-location-list .km-city-row').forEach(r=>r.style.display=r.innerText.toLocaleLowerCase().includes(q)?'flex':'none');document.querySelectorAll('#km-location-list .km-province').forEach(g=>g.style.display=[...g.querySelectorAll('.km-city-row')].some(r=>r.style.display!=='none')?'block':'none');});})();</script>"""
    return page("انتخاب موقعیت جستجو", body, user=user, nxt=nxt, current=current, provinces=IRAN_CITIES)

@app.route("/profile")
@login_required
def profile():
    user = current_user()
    mine = [x for x in listings if str(x.get("owner_id")) == str(user["id"])]
    mine.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    fav_ids = favorites.get(str(user["id"]), favorites.get(user["id"], []))
    favorite_count = len(fav_ids) if isinstance(fav_ids, list) else 0
    views = sum(int(x.get("views", 0) or 0) for x in mine)
    featured_count = sum(1 for x in mine if featured_active(x))
    body = """<section class='profile-hero'><div class='profile-top'><div class='avatar'>{{user.avatar or '👤'}}</div><div><h1 class='profile-name'>{{user.display_name or user.username}}</h1><div style='font-weight:bold'>@{{user.username}}</div><div class='profile-sub'>شناسه کاربر: {{user.id}}<br>عضویت: {{user.created_at}}<br>🛡️ حساب کالا مود</div></div></div><div class='profile-stats'><div class='profile-stat'><b>{{mine|length}}</b>آگهی‌های من</div><div class='profile-stat'><b>{{favorite_count}}</b>علاقه‌مندی</div><div class='profile-stat'><b>{{views}}</b>بازدید آگهی‌ها</div><div class='profile-stat'><b>{{featured_count}}</b>آگهی ویژه</div></div></section>
<div class='profile-section-title'>مدیریت حساب و آگهی‌ها</div><div class='profile-menu'>
{% if is_admin(user) %}<a class='profile-tile km-admin-tile' href='{{url_for("admin_panel")}}'><span class='profile-icon'>🛡️</span><span><strong>مرکز مدیریت کالا مود</strong><small>مدیریت کاربران، آگهی‌ها، پرداخت‌ها و گزارش‌ها</small></span></a>{% endif %}
<a class='profile-tile' href='{{url_for("profile")}}#my-listings'><span class='profile-icon'>▤</span><span><strong>مدیریت آگهی‌ها</strong><small>مشاهده و ویرایش آگهی‌های من</small></span></a>
<a class='profile-tile' href='{{url_for("favorites_page")}}'><span class='profile-icon'>▮</span><span><strong>علاقه‌مندی‌ها</strong><small>آگهی‌های ذخیره‌شده</small></span></a>
<a class='profile-tile' href='{{url_for("my_payments")}}'><span class='profile-icon'>💳</span><span><strong>سفارش‌ها و پرداخت‌ها</strong><small>پیگیری وضعیت رسید و خدمات خریداری‌شده</small></span></a>
<a class='profile-tile' href='{{url_for("notifications_page")}}'><span class='profile-icon'>♧</span><span><strong>اعلان‌ها</strong><small>پیام‌های اطلاع‌رسانی</small></span></a>
<a class='profile-tile' href='{{url_for("inbox")}}'><span class='profile-icon'>☏</span><span><strong>گفتگوها</strong><small>پیام‌های مربوط به آگهی‌ها</small></span></a>
<a class='profile-tile' href='{{url_for("edit_profile")}}'><span class='profile-icon'>👤</span><span><strong>ویرایش نام و تصویر پروفایل</strong><small>نام نمایشی، تصویر و شهر محل سکونت</small></span></a>
<a class='profile-tile' href='{{url_for("profile_contact")}}'><span class='profile-icon'>☎</span><span><strong>شماره تماس</strong><small>ثبت شماره برای تماس و پیامک خریداران</small></span></a>
<a class='profile-tile' href='{{url_for("settings")}}'><span class='profile-icon'>⚙</span><span><strong>تنظیمات حساب</strong><small>مدیریت مشخصات حساب</small></span></a>
<a class='profile-tile' href='{{url_for("change_password")}}'><span class='profile-icon'>🔐</span><span><strong>امنیت و رمز عبور</strong><small>تغییر رمز عبور فعلی</small></span></a>
<a class='profile-tile' href='{{url_for("blocked_page")}}'><span class='profile-icon'>⊘</span><span><strong>حریم خصوصی</strong><small>مدیریت کاربران مسدودشده</small></span></a>
<a class='profile-tile' href='{{url_for("my_reports")}}'><span class='profile-icon'>🚨</span><span><strong>گزارش‌های من</strong><small>پیگیری و پاسخ مدیریت</small></span></a><a class='profile-tile' href='{{url_for("support")}}'><span class='profile-icon'>?</span><span><strong>راهنما و پشتیبانی</strong><small>ارسال درخواست پشتیبانی</small></span></a>
<a class='profile-tile' href='{{url_for("promote_listing", listing_id=mine[0].id) if mine else url_for("new_listing_page")}}'><span class='profile-icon'>✦</span><span><strong>ابزارهای حرفه‌ای</strong><small>ثبت آگهی و امکانات ارتقا</small></span></a>
<a class='profile-tile' href='{{url_for("support")}}'><span class='profile-icon'>🎁</span><span><strong>پیشنهادها و قرعه‌کشی</strong><small>برای امکانات فعال آینده</small></span></a>
</div>
<div class='profile-row'><div class='left'><span class='profile-icon'>＋</span><div><strong>ثبت آگهی جدید</strong><div class='profile-sub'>کالای خود را به بازار معرفی کن</div></div></div><a class='arrow' href='{{url_for("new_listing_page")}}'>‹</a></div>
<div class='profile-row profile-danger'><div class='left'><span class='profile-icon'>⇥</span><div><strong>خروج از حساب کاربری</strong><div class='profile-sub'>از حساب فعلی خارج شو</div></div></div><form method='post' action='{{url_for("logout")}}'><button class='red' type='submit'>خروج</button></form></div>
<div class='card' id='my-listings'><h2>آگهی‌های من</h2><div class='small'>آگهی‌ها و وضعیت فعلی آن‌ها</div></div><div class='grid'>{% for item in mine %}""" + CARD + """{% else %}<div class='card center'>هنوز آگهی‌ای ثبت نکرده‌ای. <br><a class='btn blue' href='{{url_for("new_listing_page")}}'>ثبت اولین آگهی</a></div>{% endfor %}</div>"""
    return page("پروفایل", body, user=user, mine=mine, favorite_count=favorite_count, views=views, featured_count=featured_count, user_favs=fav_ids, is_admin=is_admin)



@app.route("/profile/contact", methods=["GET", "POST"])
@login_required
def profile_contact():
    user = current_user()
    err = ""
    ok = ""
    if request.method == "POST":
        phone = normalize_iran_phone(request.form.get("phone", ""))
        if phone and not valid_iran_mobile(phone):
            err = "شماره را با ۱۰ تا ۱۵ رقم و بدون متن وارد کن."
        else:
            user["phone"] = phone
            save_json(FILES["users"], users)
            ok = "شماره تماس در پروفایل ذخیره شد. توجه: این شماره هنوز با پیامک تأیید نشده است."
    body = """<div class='card'><h1>شماره تماس من</h1><p class='mini'>اگر شماره را ثبت کنی، در صفحه آگهی‌ها برای تماس و پیامک نمایش داده می‌شود. فقط شماره‌ای را وارد کن که اجازه انتشارش را داری.</p>{% if err %}<div class='err'>{{err}}</div>{% endif %}{% if ok %}<div class='ok'>{{ok}}</div>{% endif %}<form method='post'><label>شماره موبایل</label><input name='phone' type='tel' dir='ltr' inputmode='numeric' autocomplete='tel' maxlength='16' style='direction:ltr;text-align:left;unicode-bidi:plaintext' value='{{phone}}' placeholder='مثلاً 09123456789'><button class='blue'>ذخیره شماره</button></form><a class='btn light' href='{{url_for("profile")}}'>بازگشت به پروفایل</a></div>"""
    return page("شماره تماس", body, user=user, phone=user.get("phone", ""), err=err, ok=ok)

@app.route("/seller/")
@app.route("/seller/<seller_id>")
def seller_page(seller_id="legacy"):
    seller = get_user_by_id(seller_id)
    name = seller.get("username", "فروشنده") if seller else ("کاربر قدیمی" if seller_id == "legacy" else "فروشنده")
    items = [x for x in listings if str(x.get("owner_id") or "legacy") == str(seller_id)]
    if not is_admin(current_user()):
        items = [x for x in items if active_for_public(x)]
    items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    user = current_user()
    favs = favorites.get(str(user.get("id")), favorites.get(user.get("id"), [])) if user else []
    rating = rating_for_seller(seller_id)
    body = """<div class='card'><div class='profile'><div class='avatar'>{{name[:1]|upper}}</div><div><h1>{{name}}</h1><div class='small'>🛍 فروشنده کالا مود</div></div></div><div class='box'><h3>⭐ امتیاز فروشنده</h3><div style='font-size:24px'>{{rating.average}} / 5</div><div class='small'>بر اساس {{rating.count}} امتیاز</div></div><hr><h3>آگهی‌های این فروشنده</h3><div class='small'>تعداد: {{items|length}}</div></div><div class='grid'>{% for item in items %}""" + CARD + """{% else %}<div class='card'>این فروشنده هنوز آگهی‌ای ثبت نکرده است.</div>{% endfor %}</div>"""
    if user and str(user.get("id")) != str(seller_id):
        body += """<div class='card'><h2>⭐ ثبت امتیاز</h2><p class='small'>فقط برای آگهی‌های فروخته‌شده‌ای که درباره‌شان گفتگو داشته‌اید می‌توانید امتیاز ثبت کنید.</p>{% for item in all_seller_items if item.status=='sold' %}{% if item.id in rated_ids %}<div class='box'>{{item.title}} — امتیاز شما ثبت شده است.</div>{% elif item.id in chatted_ids %}<form method='post' action='{{url_for("rate_seller",listing_id=item.id)}}' class='box'><b>{{item.title}}</b><select name='score' required><option value=''>انتخاب امتیاز</option><option value='5'>★★★★★ عالی</option><option value='4'>★★★★ خوب</option><option value='3'>★★★ متوسط</option><option value='2'>★★ ضعیف</option><option value='1'>★ خیلی ضعیف</option></select><input name='comment' maxlength='300' placeholder='نظر کوتاه (اختیاری)'><button class='blue'>ثبت امتیاز</button></form>{% endif %}{% endfor %}</div>"""
    rated_ids = {int(r.get("listing_id")) for r in ratings if isinstance(r, dict) and str(r.get("user_id")) == str(user.get("id")) and str(r.get("listing_id", "")).isdigit()} if user else set()
    chatted_ids = set()
    if user:
        for x in items:
            chat_rows = messages.get(str(x.get("id")), [])
            if any(isinstance(m, dict) and str(m.get("user_id")) == str(user.get("id")) for m in chat_rows):
                chatted_ids.add(int(x.get("id")))
    return page("فروشنده - " + name, body, user=user, name=name, items=items, all_seller_items=items, user_favs=favs, rating=rating, rated_ids=rated_ids, chatted_ids=chatted_ids)


@app.route("/rate/<int:listing_id>", methods=["POST"])
@login_required
def rate_seller(listing_id):
    item = find_listing(listing_id)
    user = current_user()
    if not item:
        return "آگهی پیدا نشد.", 404
    if item.get("status") != "sold":
        return "امتیازدهی فقط بعد از فروخته‌شدن آگهی فعال می‌شود.", 400
    seller_id = str(item.get("owner_id"))
    if seller_id == str(user.get("id")):
        return "نمی‌توانی به خودت امتیاز بدهی.", 400
    chat_rows = messages.get(str(listing_id), [])
    if not any(isinstance(m, dict) and str(m.get("user_id")) == str(user.get("id")) for m in chat_rows):
        return "برای ثبت امتیاز ابتدا باید درباره این آگهی گفتگو داشته باشید.", 403
    if user_rated_listing(user.get("id"), listing_id):
        return redirect(url_for("seller_page", seller_id=seller_id))
    try:
        score = int(request.form.get("score", "0"))
    except Exception:
        score = 0
    if score < 1 or score > 5:
        return "امتیاز باید بین ۱ تا ۵ باشد.", 400
    comment = request.form.get("comment", "").strip()[:300]
    if contains_bad_word(comment):
        return "نظر شامل کلمات نامناسب است.", 400
    ratings.append({"id": uuid.uuid4().hex, "listing_id": listing_id, "seller_id": seller_id, "user_id": user.get("id"), "username": user.get("username"), "score": score, "comment": comment, "created_at": now_text()})
    save_json(FILES["ratings"], ratings)
    create_notification(seller_id, "امتیاز جدید", f"برای آگهی «{item.get('title','')}» امتیاز جدید ثبت شد.", url_for("seller_page", seller_id=seller_id))
    return redirect(url_for("seller_page", seller_id=seller_id))

@app.route("/block/<user_id>", methods=["POST"])
@login_required
def block_user(user_id):
    user = current_user()
    target = get_user_by_id(user_id)
    if not target:
        return "کاربر پیدا نشد.", 404
    if str(user.get("id")) == str(target.get("id")):
        return "نمی‌توانی خودت را مسدود کنی.", 400
    add_block(user.get("id"), target.get("id"))
    create_notification(user.get("id"), "کاربر مسدود شد", f"کاربر «{target.get('username','')}» مسدود شد.", url_for("profile"))
    return redirect(safe_next(request.form.get("next")))


@app.route("/unblock/<user_id>", methods=["POST"])
@login_required
def unblock_user(user_id):
    user = current_user()
    remove_block(user.get("id"), user_id)
    return redirect(safe_next(request.form.get("next")))


@app.route("/blocked")
@login_required
def blocked_page():
    user = current_user()
    ids = [str(x) for x in blocks.get(str(user.get("id")), [])]
    blocked_users = [u for u in users if str(u.get("id")) in ids]
    body = """<div class='card'><h1>🚫 کاربران مسدودشده</h1><p class='small'>کاربران مسدودشده نمی‌توانند در گفتگو با شما ارتباط برقرار کنند.</p></div><div class='card'>{% for u in blocked_users %}<div class='box'><b>{{u.username}}</b><form method='post' action='{{url_for("unblock_user",user_id=u.id)}}'><input type='hidden' name='next' value='{{request.path}}'><button class='green'>رفع مسدودی</button></form></div>{% else %}<p>هنوز کاربری را مسدود نکرده‌ای.</p>{% endfor %}</div>"""
    return page("کاربران مسدودشده", body, user=user, blocked_users=blocked_users)


@app.route("/favorites")
@login_required
def favorites_page():
    user = current_user()
    ids = favorites.get(str(user["id"]), favorites.get(user["id"], []))
    if not isinstance(ids, list):
        ids = []
    items = [x for x in listings if x.get("id") in ids and active_for_public(x)]
    items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    body = """<div class='card'><h1>علاقه‌مندی‌های من</h1><div class='small'>آگهی‌هایی که نشان کرده‌ای: {{items|length}}</div></div><div class='grid'>{% for item in items %}""" + CARD + """{% else %}<div class='card'>هنوز آگهی‌ای اضافه نکرده‌ای.</div>{% endfor %}</div>"""
    return page("علاقه‌مندی‌های من", body, user=user, items=items, user_favs=ids)


@app.route("/favorite/<int:listing_id>", methods=["POST"])
@login_required
def toggle_favorite(listing_id):
    item = find_listing(listing_id)
    if not item:
        return "آگهی پیدا نشد.", 404
    user = current_user()
    uid = str(user["id"])
    ids = favorites.setdefault(uid, [])
    normalized = []
    for value in ids:
        try:
            n = int(value)
            if n not in normalized:
                normalized.append(n)
        except Exception:
            pass
    if listing_id in normalized:
        normalized.remove(listing_id)
    else:
        normalized.append(listing_id)
    favorites[uid] = normalized
    save_json(FILES["favorites"], favorites)
    return redirect(request.referrer or url_for("home"))


@app.route("/chat/<int:listing_id>", methods=["GET", "POST"])
@app.route("/chat/<int:listing_id>/<buyer_id>", methods=["GET", "POST"])
@login_required
def chat(listing_id, buyer_id=None):
    item = find_listing(listing_id)
    if not item:
        return "آگهی پیدا نشد.", 404
    user = current_user()
    if not active_for_public(item) and not is_admin(user):
        return "این آگهی غیرفعال است.", 404
    seller_id = str(item.get("owner_id"))
    current_id = str(user.get("id"))
    if current_id == seller_id:
        if not buyer_id:
            return redirect(url_for("inbox"))
        buyer = get_user_by_id(buyer_id)
        if not buyer or str(buyer_id) == seller_id:
            return "گفتگو معتبر نیست.", 404
        thread_buyer_id = str(buyer_id)
        role = "فروشنده"
    else:
        if current_id == seller_id:
            return "فروشنده نمی‌تواند با حساب خودش گفتگو ایجاد کند.", 400
        if is_blocked(current_id, seller_id):
            return "ارتباط این گفتگو به دلیل مسدود بودن یکی از طرفین فعال نیست.", 403
        thread_buyer_id = current_id
        if buyer_id and str(buyer_id) != current_id:
            return "به این گفتگو دسترسی نداری.", 403
        role = "خریدار"
    if is_blocked(thread_buyer_id, seller_id):
        return "ارتباط این گفتگو به دلیل مسدود بودن یکی از طرفین فعال نیست.", 403
    key = chat_key(listing_id, thread_buyer_id)
    if role == "فروشنده" and key not in messages:
        return "این گفتگو هنوز توسط خریدار آغاز نشده است.", 404
    messages.setdefault(key, [])
    if not isinstance(messages[key], list):
        messages[key] = []
    if request.method == "POST":
        text = request.form.get("message", "").strip()
        if not text:
            return redirect(url_for("chat", listing_id=listing_id, buyer_id=thread_buyer_id if role == "فروشنده" else None))
        if len(text) > 1000:
            return "پیام بیش از حد طولانی است.", 400
        if contains_bad_word(text):
            return "این پیام به دلیل استفاده از کلمات نامناسب ارسال نشد.", 400
        messages[key].append({"id": uuid.uuid4().hex, "user_id": current_id, "username": user.get("display_name") or user["username"], "role": role, "text": text, "time": now_text()})
        save_json(FILES["messages"], messages)
        if role == "خریدار":
            create_notification(seller_id, "پیام جدید", f"برای آگهی «{item.get('title','')}» پیام جدید داری.", url_for("chat", listing_id=listing_id, buyer_id=thread_buyer_id))
        else:
            create_notification(thread_buyer_id, "پاسخ فروشنده", f"فروشنده آگهی «{item.get('title','')}» پاسخ داده است.", url_for("chat", listing_id=listing_id))
        return redirect(url_for("chat", listing_id=listing_id, buyer_id=thread_buyer_id if role == "فروشنده" else None))
    buyer_user = get_user_by_id(thread_buyer_id)
    partner_name = (buyer_user or {}).get("display_name") or (buyer_user or {}).get("username") or "خریدار" if role == "فروشنده" else (user.get("display_name") or user.get("username"))
    body = """<div class='card km-chat-shell'><div class='km-chat-head'><h2>گفتگو درباره {{item.title}}</h2><div class='small'>گفتگوی خصوصی بین شما و {{partner_name}}</div></div><div class='box'><strong>فروشنده: {{item.get('owner_name','فروشنده')}}</strong><br><span class='small'>این گفتگو فقط برای خریدار و فروشنده همین گفتگو قابل مشاهده است.</span></div></div><div class='card'>{% for m in chat_messages %}<div class='msg km-chat-bubble {% if m.get("user_id")|string == user.id|string %}me{% else %}other{% endif %}'><div class='small'>{{m.get("username","کاربر")}} · {{m.get("role","کاربر")}}</div><div style='white-space:pre-wrap'>{{m.get("text","")}}</div><div class='small'>{{m.get("time","")}}</div>{% if m.get("id") %}<form method='post' action='{{url_for("report_message",listing_id=item.id,message_id=m.id)}}?buyer_id={{thread_buyer_id}}'><button class='light' style='padding:6px 9px;font-size:11px'>گزارش پیام</button></form>{% endif %}</div>{% else %}<div class='center small'>هنوز پیامی نیست.</div>{% endfor %}</div><div class='card km-chat-compose'><form method='post'><textarea name='message' maxlength='1000' required placeholder='پیامت را بنویس...'></textarea><button class='blue'>ارسال پیام</button></form></div>"""
    return page("گفتگوی خصوصی", body, user=user, item=item, role=role, partner_name=partner_name, thread_buyer_id=thread_buyer_id, chat_messages=messages[key])


@app.route("/edit/<int:listing_id>", methods=["GET", "POST"])
@login_required
def edit_listing(listing_id):
    item = find_listing(listing_id)
    user = current_user()
    if not item:
        return "آگهی پیدا نشد.", 404
    if str(item.get("owner_id")) != str(user["id"]):
        return "شما مالک این آگهی نیستید.", 403
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "سایر")
        price = request.form.get("price", "").strip() or "توافقی"
        description = request.form.get("description", "").strip()
        if not title:
            return "عنوان الزامی است.", 400
        if len(title) > 100 or len(price) > 30 or len(description) > 2000:
            return "اطلاعات بیش از حد مجاز است.", 400
        if contains_bad_word(title + " " + description):
            return "عنوان یا توضیحات شامل کلمات نامناسب است.", 400
        item["title"] = title
        item["category"] = category if category in CATEGORIES and category != "همه" else "سایر"
        item["price"] = price
        item["description"] = description
        image = request.files.get("image")
        if image and image.filename:
            if not allowed_file(image.filename):
                return "فرمت تصویر مجاز نیست.", 400
            if stream_size(image) > MAX_IMAGE_BYTES:
                return "حجم هر تصویر باید حداکثر ۱۰ مگابایت باشد.", 400
            current_images = item.get("images") or ([item.get("image")] if item.get("image") else [])
            if len(current_images) >= MAX_IMAGES:
                return "این آگهی به حداکثر ۵ تصویر رسیده است؛ ابتدا یک تصویر را حذف کن.", 400
            safe = secure_filename(image.filename)
            if not safe or "." not in safe:
                return "نام فایل تصویر معتبر نیست.", 400
            ext = safe.rsplit(".", 1)[1].lower()
            filename = uuid.uuid4().hex + "." + ext
            try:
                filename = store_media(image, filename)
            except RuntimeError as exc:
                return str(exc), 503
            current_images.append(filename)
            item["images"] = current_images
            item["image"] = current_images[0]
        save_json(FILES["listings"], listings)
        return redirect(url_for("listing_detail", listing_id=listing_id))
    body = """<div class='card'><h1>ویرایش آگهی</h1><form method='post' enctype='multipart/form-data'><label>عنوان</label><input name='title' value='{{item.title}}' maxlength='100' required><label>دسته‌بندی</label><select name='category'>{% for c in categories if c!='همه' %}<option {% if c==item.category %}selected{% endif %}>{{c}}</option>{% endfor %}</select><label>قیمت</label><input name='price' value='{{format_price(item.price)}}' maxlength='30'><label>توضیحات</label><textarea name='description' maxlength='2000'>{{item.description}}</textarea><label>تصویر جدید</label><input type='file' name='image' accept='.jpg,.jpeg,.png,.webp'><button class='green'>ذخیره تغییرات</button></form></div>"""
    return page("ویرایش", body, user=user, item=item, categories=CATEGORIES)


@app.route("/delete/<int:listing_id>", methods=["POST"])
@login_required
def delete_listing(listing_id):
    global listings
    item = find_listing(listing_id)
    user = current_user()
    if not item:
        return "آگهی پیدا نشد.", 404
    if str(item.get("owner_id")) != str(user["id"]):
        return "دسترسی غیرمجاز.", 403
    media_refs = list(item.get("images") or ([item.get("image")] if item.get("image") else []))
    if item.get("video"):
        media_refs.append(item.get("video"))
    for media_ref in set(media_refs):
        delete_media(media_ref)
    listings = [x for x in listings if str(x.get("id")) != str(listing_id)]
    for key in list(messages):
        lid, buyer_id = split_chat_key(key)
        if lid == int(listing_id):
            messages.pop(key, None)
    messages.pop(str(listing_id), None)
    for uid in list(favorites.keys()):
        favorites[uid] = [i for i in favorites[uid] if str(i) != str(listing_id)] if isinstance(favorites[uid], list) else []
    save_json(FILES["listings"], listings)
    save_json(FILES["messages"], messages)
    save_json(FILES["favorites"], favorites)
    return redirect(url_for("profile"))


@app.route("/sold/<int:listing_id>", methods=["POST"])
@login_required
def mark_sold(listing_id):
    item = find_listing(listing_id)
    user = current_user()
    if not item:
        return "آگهی پیدا نشد.", 404
    if str(item.get("owner_id")) != str(user["id"]):
        return "دسترسی غیرمجاز.", 403
    item["status"] = "sold"
    item["active"] = False
    item["featured_until"] = ""
    save_json(FILES["listings"], listings)
    create_notification(user["id"], "آگهی فروخته شد", f"آگهی «{item.get('title','')}» به عنوان فروخته‌شده ثبت شد.", url_for("profile"))
    return redirect(url_for("profile"))


@app.route("/activate/<int:listing_id>", methods=["POST"])
@login_required
def mark_active(listing_id):
    item = find_listing(listing_id)
    user = current_user()
    if not item:
        return "آگهی پیدا نشد.", 404
    if str(item.get("owner_id")) != str(user["id"]):
        return "دسترسی غیرمجاز.", 403
    item["status"] = "active"
    item["active"] = True
    item["created_at"] = now_text()
    item["expires_at"] = iso_after(LISTING_DAYS)
    save_json(FILES["listings"], listings)
    create_notification(user["id"], "آگهی دوباره فعال شد", f"آگهی «{item.get('title','')}» دوباره فعال شد.", url_for("listing_detail", listing_id=listing_id))
    return redirect(url_for("listing_detail", listing_id=listing_id))


@app.route("/renew/<int:listing_id>", methods=["POST"])
@login_required
def renew_listing(listing_id):
    item = find_listing(listing_id)
    user = current_user()
    if not item:
        return "آگهی پیدا نشد.", 404
    if str(item.get("owner_id")) != str(user["id"]):
        return "دسترسی غیرمجاز.", 403
    item["status"] = "active"
    item["active"] = True
    item["expires_at"] = iso_after(LISTING_DAYS)
    item["created_at"] = now_text()
    save_json(FILES["listings"], listings)
    create_notification(user["id"], "آگهی تمدید شد", f"آگهی «{item.get('title','')}» برای {LISTING_DAYS} روز دیگر فعال شد.", url_for("listing_detail", listing_id=listing_id))
    return redirect(url_for("listing_detail", listing_id=listing_id))


@app.route("/share/<int:listing_id>")
@login_required
def share_listing(listing_id):
    item = find_listing(listing_id)
    if not item or (not active_for_public(item) and not is_admin(current_user())):
        return "آگهی پیدا نشد.", 404
    share_url = request.host_url.rstrip("/") + url_for("listing_detail", listing_id=listing_id)
    body = """<div class='card center'><h1>🔗 اشتراک‌گذاری آگهی</h1><p>{{item.title}}</p><div class='box' style='word-break:break-all'>{{share_url}}</div><div class='actions' style='justify-content:center'><button class='blue' onclick='navigator.clipboard && navigator.clipboard.writeText({{share_url|tojson}}).then(function(){alert("لینک کپی شد")})'>📋 کپی لینک</button><a class='btn light' href='{{url_for("listing_detail",listing_id=item.id)}}'>بازگشت به آگهی</a></div></div>"""
    return page("اشتراک‌گذاری", body, user=current_user(), item=item, share_url=share_url)


@app.route("/promote/<int:listing_id>")
@login_required
def promote_listing(listing_id):
    item=find_listing(listing_id); user=current_user()
    if not item: return "آگهی پیدا نشد.",404
    if str(item.get("owner_id"))!=str(user["id"]): return "دسترسی غیرمجاز.",403
    body="""<div class='card'><h1>🚀 ارتقای آگهی</h1>
    <div class='box'><h3>⭐ آگهی ویژه</h3><p>آگهی ویژه برای ۳ روز در بخش بالای صفحه نمایش داده می‌شود.</p><div class='price'>۵۹٬۰۰۰ تومان (پنجاه‌ونه هزار تومان)</div><form method='post' action='{{url_for("activate_featured",listing_id=item.id)}}'><button class='orange' type='submit'>ثبت سفارش آگهی ویژه — ۵۹٬۰۰۰ تومان</button></form></div>
    <div class='box'><h3>⬆️ نردبان</h3><p>با نردبان، آگهی دوباره در ابتدای لیست جدیدترین‌ها قرار می‌گیرد.</p><div class='price'>۴۹٬۰۰۰ تومان (چهل‌ونه هزار تومان)</div><form method='post' action='{{url_for("ladder_listing",listing_id=item.id)}}'><button class='purple' type='submit'>ثبت سفارش نردبان — ۴۹٬۰۰۰ تومان</button></form></div>
    <p class='mini'>خدمت فقط بعد از بررسی رسید و تأیید مدیر فعال می‌شود.</p><a class='btn light' href='{{url_for("listing_detail",listing_id=item.id)}}'>بازگشت</a></div>"""
    return page("ارتقای آگهی",body,user=user,item=item)

@app.route("/promote/<int:listing_id>/featured",methods=["POST"])
@login_required
def activate_featured(listing_id): return create_promotion_request(listing_id,"featured")

@app.route("/promote/<int:listing_id>/ladder",methods=["POST"])
@login_required
def ladder_listing(listing_id): return create_promotion_request(listing_id,"ladder")

def create_manual_payment_order(kind,reference_id,user_id,amount,description):
    existing=next((p for p in payments if str(p.get("user_id"))==str(user_id) and str(p.get("kind"))==str(kind) and str(p.get("reference_id"))==str(reference_id) and p.get("status") in ("awaiting_receipt","pending_review")),None)
    if existing: return existing
    order={"id":uuid.uuid4().hex,"kind":kind,"reference_id":str(reference_id),"user_id":str(user_id),"amount":int(amount),"description":str(description)[:180],"status":"awaiting_receipt","created_at":now_text(),"updated_at":now_text()}
    payments.append(order); save_json(FILES["payments"],payments); return order

def create_promotion_request(listing_id,promotion_type):
    item=find_listing(listing_id); user=current_user()
    if not item: return "آگهی پیدا نشد.",404
    if str(item.get("owner_id"))!=str(user["id"]): return "دسترسی غیرمجاز.",403
    if promotion_type not in ("featured","ladder"): return "نوع درخواست نامعتبر است.",400
    price=FEATURED_PRICE if promotion_type=="featured" else LADDER_PRICE
    promotion=next((p for p in promotions if str(p.get("user_id"))==str(user["id"]) and str(p.get("listing_id"))==str(listing_id) and p.get("type")==promotion_type and p.get("status") in ("awaiting_payment","pending_review")),None)
    if not promotion:
        promotion={"id":uuid.uuid4().hex,"user_id":user["id"],"listing_id":listing_id,"type":promotion_type,"price":price,"status":"awaiting_payment","created_at":now_text()}
        promotions.append(promotion); save_json(FILES["promotions"],promotions)
    order=create_manual_payment_order("listing_promotion",promotion["id"],user["id"],price,"آگهی ویژه کالا مود" if promotion_type=="featured" else "نردبان آگهی کالا مود")
    return redirect(url_for("payment_order_page",order_id=order["id"]))

@app.route("/advertise",methods=["GET"])
def homepage_ad_order():
    body="""<div class='card'><h1>📣 تبلیغات ویژه صفحه اصلی کالا مود</h1><p>با ثبت تبلیغ، کسب‌وکار یا محصولت در جایگاه اختصاصی صفحه اصلی نمایش داده می‌شود.</p><div class='box'><h3>مزایای سفارش</h3><ul><li>نمایش در جایگاه برجسته صفحه اصلی</li><li>معرفی عنوان و توضیح کسب‌وکار</li><li>امکان افزودن لینک مقصد</li><li>شروع زمان نمایش فقط پس از تأیید پرداخت</li></ul></div><div class='box'><h3>هزینه و مدت</h3><p class='price'>۱۵۰٬۰۰۰ تومان</p><p>مدت نمایش: ۶ ساعت از زمان تأیید پرداخت</p></div><p class='mini'>پرداخت با انتقال بانکی و بررسی رسید توسط مدیر انجام می‌شود.</p><a class='btn orange' href='{{url_for("homepage_ad_checkout")}}'>ثبت سفارش</a> <a class='btn light' href='{{url_for("home")}}'>بازگشت</a></div>"""
    return page("تبلیغات صفحه اصلی",body,user=current_user())

@app.route("/advertise/checkout",methods=["GET"])
@login_required
def homepage_ad_checkout():
    body="""<div class='card'><h1>تکمیل سفارش تبلیغات</h1><p class='mini'>پس از ثبت، شناسه سفارش و اطلاعات واریز نمایش داده می‌شود.</p><div class='box'><strong>مبلغ سفارش: ۱۵۰٬۰۰۰ تومان</strong><br><span class='mini'>مدت نمایش: ۶ ساعت پس از تأیید مدیر</span></div><form method='post' action='{{url_for("homepage_ad_order_submit")}}'><label>عنوان تبلیغ</label><input name='title' maxlength='80' required><label>توضیح کوتاه</label><textarea name='description' maxlength='400' rows='3' required></textarea><label>لینک مقصد (اختیاری)</label><input name='target_url' type='url' maxlength='500' placeholder='https://example.com'><button class='orange' type='submit'>ثبت سفارش — ۱۵۰٬۰۰۰ تومان</button></form><a class='btn light' href='{{url_for("homepage_ad_order")}}'>بازگشت</a></div>"""
    return page("تکمیل سفارش تبلیغات",body,user=current_user())

@app.route("/advertise/order",methods=["POST"])
@login_required
def homepage_ad_order_submit():
    title=request.form.get("title","").strip()[:80]; description=request.form.get("description","").strip()[:400]; target_url=request.form.get("target_url","").strip()[:500]
    if not title or not description: return "عنوان و توضیح تبلیغ الزامی است.",400
    if target_url:
        parsed=urllib.parse.urlparse(target_url)
        if parsed.scheme not in ("http","https") or not parsed.netloc: return "لینک مقصد معتبر نیست.",400
    ad={"id":uuid.uuid4().hex,"user_id":current_user()["id"],"title":title,"description":description,"target_url":target_url,"status":"awaiting_payment","created_at":now_text()}
    homepage_ads.append(ad); save_json(FILES["homepage_ads"],homepage_ads)
    order=create_manual_payment_order("homepage_ad",ad["id"],current_user()["id"],HOMEPAGE_AD_PRICE,"تبلیغات صفحه اصلی کالا مود")
    return redirect(url_for("payment_order_page",order_id=order["id"]))

@app.route("/payment/order/<order_id>")
@login_required
def payment_order_page(order_id):
    order=get_payment_order(order_id); user=current_user()
    if not order: return "سفارش پیدا نشد.",404
    if str(order.get("user_id"))!=str(user.get("id")) and not is_admin(user): return "دسترسی غیرمجاز.",403
    body="""<div class='card'><h1>💳 پرداخت سفارش کالا مود</h1><div class='box'><div class='small'>شناسه سفارش</div><b style='direction:ltr;display:block;word-break:break-all'>{{order.id}}</b><p><b>{{order.description}}</b></p><div class='price'>{{"{:,}".format(order.amount|int)}} تومان</div><p>وضعیت: <b>{{status_label}}</b></p><p class='mini'>ثبت سفارش: {{order.created_at}}</p></div>
    {% if order.status == 'awaiting_receipt' %}{% if bank_card %}<div class='box'><h3>🏦 اطلاعات واریز</h3><p>بانک: <b>{{bank_name or 'طبق شماره کارت'}}</b></p><p>به نام: <b>{{bank_holder or '—'}}</b></p><div class='price' style='direction:ltr;text-align:center;font-size:23px'>{{bank_card}}</div><p class='mini'>مبلغ را دقیقاً به تومان واریز کن؛ مبلغ سفارش را تغییر نده.</p><p>{{payment_instructions}}</p></div>
    <form id='receipt-form' class='box' method='post' enctype='multipart/form-data' action='{{url_for("submit_payment_receipt",order_id=order.id)}}'><h3>📷 ارسال رسید واریز</h3><label>تصویر رسید بانکی (JPG / PNG / WEBP، حداکثر ۵ مگابایت)</label><input type='file' name='receipt' accept='.jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp' required><label>شماره پیگیری یا شناسه تراکنش (اختیاری)</label><input name='transfer_reference' maxlength='60' placeholder='شماره پیگیری درج‌شده در رسید'><div id='receipt-upload-status' class='mini' role='status' aria-live='polite'></div><progress id='receipt-upload-progress' max='100' value='0' style='display:none;width:100%;height:12px'></progress><button id='submit-receipt' class='purple' type='submit'>ارسال رسید برای بررسی مدیر</button></form><script>(function(){const form=document.getElementById('receipt-form');if(!form)return;form.addEventListener('submit',async function(e){e.preventDefault();const input=form.querySelector('input[name=receipt]'),button=document.getElementById('submit-receipt'),status=document.getElementById('receipt-upload-status'),progress=document.getElementById('receipt-upload-progress');if(!input.files||!input.files[0]){status.textContent='ابتدا تصویر رسید را انتخاب کن.';return;}if(button.dataset.sent==='1')return;button.dataset.sent='1';button.disabled=true;progress.style.display='block';status.textContent='در حال آماده‌سازی تصویر رسید...';try{let file=input.files[0];if(file.size>5*1024*1024){throw new Error('حجم رسید بیشتر از ۵ مگابایت است.');}try{const bitmap=await createImageBitmap(file);const scale=Math.min(1,2200/Math.max(bitmap.width,bitmap.height));const canvas=document.createElement('canvas');canvas.width=Math.max(1,Math.round(bitmap.width*scale));canvas.height=Math.max(1,Math.round(bitmap.height*scale));const ctx=canvas.getContext('2d',{alpha:false});ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);bitmap.close();const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',.92));if(blob&&blob.size<file.size){file=new File([blob],file.name.replace(/[.][^.]+$/,'')+'.jpg',{type:'image/jpeg',lastModified:file.lastModified});}}catch(_){}const data=new FormData(form);data.set('receipt',file,file.name);const xhr=new XMLHttpRequest();xhr.open('POST',form.action,true);xhr.withCredentials=true;xhr.upload.onprogress=ev=>{if(ev.lengthComputable){progress.value=Math.round(ev.loaded/ev.total*100);status.textContent='در حال ارسال رسید: '+progress.value+'٪';}};xhr.onload=()=>{if(xhr.status>=200&&xhr.status<400){status.textContent='رسید ارسال شد؛ در حال نمایش وضعیت سفارش...';window.location.href=xhr.responseURL||window.location.href;}else{status.textContent=(xhr.responseText||'ارسال رسید انجام نشد.').replace(/<[^>]*>/g,' ').slice(0,350);button.disabled=false;button.dataset.sent='0';button.textContent='تلاش دوباره برای ارسال رسید';}};xhr.onerror=()=>{status.textContent='ارتباط قطع شد؛ اینترنت را بررسی و دوباره تلاش کن.';button.disabled=false;button.dataset.sent='0';button.textContent='تلاش دوباره برای ارسال رسید';};xhr.ontimeout=()=>{status.textContent='ارسال رسید بیش از حد طول کشید.';button.disabled=false;button.dataset.sent='0';};xhr.timeout=120000;xhr.send(data);}catch(err){status.textContent=err.message||'آماده‌سازی رسید ناموفق بود.';button.disabled=false;button.dataset.sent='0';}});})();</script>
    {% else %}<div class='err'>اطلاعات حساب دریافت‌کننده هنوز در تنظیمات هاست ثبت نشده است. فعلاً واریز انجام نده؛ با پشتیبانی کالا مود هماهنگ کن.</div>{% endif %}
    {% elif order.status == 'pending_review' %}<div class='ok'>رسید شما ثبت شد. پس از بررسی و تطبیق واریز واقعی در حساب بانکی، نتیجه از طریق اعلان کالا مود اطلاع داده می‌شود.</div>{% elif order.status == 'paid' %}<div class='ok'>پرداخت تأیید شده و خدمت سفارش فعال شده است.</div>{% elif order.status == 'rejected' %}<div class='err'>این سفارش رد شده است. در صورت اطمینان از واریز، با پشتیبانی پیگیری کن.</div>{% endif %}
    <div class='actions'><a class='btn light' href='{{url_for("my_payments")}}'>سفارش‌های من</a><a class='btn light' href='{{url_for("home")}}'>بازگشت به کالا مود</a></div></div>"""
    return page("پرداخت سفارش",body,user=user,order=order,status_label=payment_status_label(order.get("status")),bank_card=PAYMENT_BANK_CARD,bank_name=PAYMENT_BANK_NAME,bank_holder=PAYMENT_BANK_HOLDER,payment_instructions=PAYMENT_INSTRUCTIONS)

@app.route("/payment/order/<order_id>/receipt",methods=["POST"])
@login_required
def submit_payment_receipt(order_id):
    with PAYMENT_REVIEW_LOCK:
        order=get_payment_order(order_id); user=current_user()
        if not order: return "سفارش پیدا نشد.",404
        if str(order.get("user_id"))!=str(user.get("id")): return "دسترسی غیرمجاز.",403
        if order.get("status")!="awaiting_receipt": return "این سفارش در وضعیت ارسال رسید نیست.",400
        if not PAYMENT_BANK_CARD: return "اطلاعات حساب دریافت‌کننده هنوز تنظیم نشده است.",503
        upload=request.files.get("receipt")
        if not upload or not upload.filename: return "تصویر رسید را انتخاب کن.",400
        ext=upload.filename.rsplit(".",1)[-1].lower() if "." in upload.filename else ""
        if ext not in PAYMENT_RECEIPT_EXT: return "فقط تصویر JPG، PNG یا WEBP پذیرفته می‌شود.",400
        size=stream_size(upload)
        if size<=0 or size>PAYMENT_RECEIPT_MAX_BYTES: return "حجم تصویر باید کمتر از ۵ مگابایت باشد.",400
        raw=upload.read(); upload.stream.seek(0)
        signatures={"jpg":raw.startswith(b"\xff\xd8\xff"),"jpeg":raw.startswith(b"\xff\xd8\xff"),"png":raw.startswith(b"\x89PNG\r\n\x1a\n"),"webp":len(raw)>=12 and raw[:4]==b"RIFF" and raw[8:12]==b"WEBP"}
        if not signatures.get(ext,False): return "محتوای فایل با پسوند تصویر مطابقت ندارد.",400
        digest=hashlib.sha256(raw).hexdigest()
        if any(p.get("receipt_sha256")==digest for p in payments if p.get("receipt_sha256")): return "این تصویر قبلاً برای سفارش دیگری ارسال شده است.",400
        transfer_reference=re.sub(r"\s+","",request.form.get("transfer_reference",""))[:60]
        if transfer_reference and any(str(p.get("transfer_reference","")).lower()==transfer_reference.lower() and p.get("status") in ("pending_review","paid") for p in payments): return "این شماره پیگیری قبلاً برای سفارش دیگری ثبت شده است.",400
        safe_name="receipt_"+uuid.uuid4().hex+"."+ext
        try: stored=store_payment_receipt(upload,safe_name)
        except Exception:
            app.logger.exception("Payment receipt storage failed"); return "ذخیره رسید انجام نشد؛ دوباره تلاش کن.",503
        order.update({"receipt_file":stored,"receipt_sha256":digest,"transfer_reference":transfer_reference,"receipt_uploaded_at":now_text(),"status":"pending_review","updated_at":now_text()})
        if order.get("kind")=="listing_promotion":
            promo=next((p for p in promotions if str(p.get("id"))==str(order.get("reference_id"))),None)
            if promo and promo.get("status")=="awaiting_payment": promo["status"]="pending_review"; save_json(FILES["promotions"],promotions)
        elif order.get("kind")=="homepage_ad":
            ad=next((x for x in homepage_ads if str(x.get("id"))==str(order.get("reference_id"))),None)
            if ad and ad.get("status")=="awaiting_payment": ad["status"]="pending_review"; save_json(FILES["homepage_ads"],homepage_ads)
        save_json(FILES["payments"],payments)
        admin=admin_user()
        if admin: create_notification(admin.get("id"),"رسید پرداخت جدید",f"رسید سفارش {order['id']} برای بررسی ارسال شد.",url_for("admin_payments"))
        create_notification(user.get("id"),"رسید دریافت شد","رسید پرداخت دریافت شد و در صف بررسی مدیر قرار گرفت.",url_for("payment_order_page",order_id=order["id"]))
        return redirect(url_for("payment_order_page",order_id=order["id"]))

@app.route("/my-payments")
@login_required
def my_payments():
    user=current_user(); rows=[p for p in payments if str(p.get("user_id"))==str(user.get("id"))]
    rows.sort(key=lambda p:p.get("created_at",""),reverse=True)
    body="""<div class='card'><h1>🧾 سفارش‌ها و پرداخت‌های من</h1>{% for p in rows %}<div class='box'><b>{{p.description}}</b><div class='price'>{{"{:,}".format(p.amount|int)}} تومان</div><div class='small'>شناسه: {{p.id}}<br>تاریخ: {{p.created_at}}<br>وضعیت: {{payment_status_label(p.status)}}</div><a class='btn purple' href='{{url_for("payment_order_page",order_id=p.id)}}'>مشاهده سفارش</a></div>{% else %}<p>هنوز سفارشی ثبت نکرده‌ای.</p>{% endfor %}<a class='btn light' href='{{url_for("profile")}}'>بازگشت به حساب کاربری</a></div>"""
    return page("پرداخت‌های من",body,user=user,rows=rows)

@app.route("/payment/receipt/<order_id>")
@login_required
def payment_receipt_file(order_id):
    order=get_payment_order(order_id); user=current_user()
    if not order: return "رسید پیدا نشد.",404
    if str(order.get("user_id"))!=str(user.get("id")) and not is_admin(user): return "دسترسی غیرمجاز.",403
    reference=order.get("receipt_file")
    if not reference: return "برای این سفارش رسیدی ثبت نشده است.",404
    if str(reference).startswith("private:"):
        try:
            target = private_receipt_url(reference)
        except Exception:
            app.logger.exception("Private receipt signed URL failed")
            return "دریافت امن رسید موقتاً ناموفق بود؛ دوباره تلاش کن.", 503
        return redirect(target, code=302)
    if str(reference).startswith("local:"):
        return send_from_directory(PAYMENT_RECEIPT_FOLDER, os.path.basename(str(reference)[6:]))
    return "فایل رسید در مسیر امن ذخیره نشده است.", 404

@app.route("/admin/payments")
@admin_required
def admin_payments():
    rows=sorted(payments,key=lambda p:p.get("created_at",""),reverse=True)
    body="""<div class='card'><h1>💳 مدیریت پرداخت‌ها</h1><p class='mini'>قبل از تأیید، واریز واقعی را در حساب بانکی بررسی کن. تصویر رسید به‌تنهایی اثبات قطعی پرداخت نیست.</p>{% for p in rows %}<div class='box'><b>{{p.description}}</b><div class='price'>{{"{:,}".format(p.amount|int)}} تومان</div><div class='small'>شناسه سفارش: {{p.id}}<br>کاربر: {{p.user_id}}<br>نوع: {{p.kind}}<br>ثبت: {{p.created_at}}<br>وضعیت: {{payment_status_label(p.status)}}<br>شماره پیگیری: {{p.get('transfer_reference') or 'ثبت نشده'}}</div>{% if p.get('receipt_file') %}<a class='btn light' target='_blank' rel='noopener' href='{{url_for("payment_receipt_file",order_id=p.id)}}'>مشاهده رسید</a>{% endif %}{% if p.status == 'pending_review' %}<div class='actions'><form method='post' action='{{url_for("admin_payment_action",order_id=p.id,action="approve")}}' onsubmit='return confirm("آیا واریز واقعی این سفارش را در حساب بانکی بررسی و تأیید کرده‌ای؟")'><button class='green'>تأیید و فعال‌سازی</button></form><form method='post' action='{{url_for("admin_payment_action",order_id=p.id,action="reject")}}' onsubmit='return confirm("رسید این سفارش رد شود؟")'><button class='red'>رد سفارش</button></form></div>{% endif %}</div>{% else %}<p>هنوز سفارشی ثبت نشده است.</p>{% endfor %}<a class='btn light' href='{{url_for("admin_panel")}}'>بازگشت به مدیریت</a></div>"""
    return page("مدیریت پرداخت‌ها",body,user=current_user(),rows=rows)

@app.route("/admin/payments/<order_id>/<action>",methods=["POST"])
@admin_required
def admin_payment_action(order_id,action):
    if action not in ("approve","reject"): return "عملیات نامعتبر است.",400
    with PAYMENT_REVIEW_LOCK:
        order=get_payment_order(order_id)
        if not order: return "سفارش پیدا نشد.",404
        if order.get("status")!="pending_review": return "این سفارش قبلاً بررسی شده یا هنوز رسیدی ندارد.",400
        if not order.get("receipt_file") or not order.get("receipt_sha256"): return "رسید سفارش کامل نیست.",400
        if action=="approve":
            try: activate_manual_payment_order(order)
            except ValueError as exc: return str(exc),400
            order.update({"status":"paid","paid_at":now_text(),"reviewed_by":current_user().get("id"),"reviewed_at":now_text(),"updated_at":now_text()})
            order.pop("error",None); save_json(FILES["payments"],payments)
            log_admin_action("تأیید پرداخت", "payment", order_id, str(order.get("amount", "")))
        else:
            order.update({"status":"rejected","reviewed_by":current_user().get("id"),"reviewed_at":now_text(),"updated_at":now_text()})
            if order.get("kind")=="listing_promotion":
                promo=next((p for p in promotions if str(p.get("id"))==str(order.get("reference_id"))),None)
                if promo: promo["status"]="rejected"; save_json(FILES["promotions"],promotions)
            elif order.get("kind")=="homepage_ad":
                ad=next((x for x in homepage_ads if str(x.get("id"))==str(order.get("reference_id"))),None)
                if ad: ad["status"]="rejected"; save_json(FILES["homepage_ads"],homepage_ads)
            save_json(FILES["payments"],payments)
            log_admin_action("رد پرداخت", "payment", order_id, str(order.get("amount", "")))
            create_notification(order.get("user_id"),"سفارش پرداخت رد شد","رسید سفارش شما تأیید نشد. برای پیگیری با پشتیبانی تماس بگیر.",url_for("payment_order_page",order_id=order["id"]))
    return redirect(url_for("admin_payments"))


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    if str(filename).startswith("sb:"):
        target = media_url(filename)
        if not target:
            abort(404)
        return redirect(target, code=302)
    return send_from_directory(UPLOAD_FOLDER, os.path.basename(filename))


@app.route("/messages")
@login_required
def inbox():
    user = current_user()
    uid = str(user["id"])
    rows = []
    for key, chat_items in messages.items():
        lid, buyer_id = split_chat_key(key)
        if lid is None or not isinstance(chat_items, list) or not chat_items:
            continue
        item = find_listing(lid)
        if not item:
            continue
        seller_id = str(item.get("owner_id"))
        if uid not in {seller_id, str(buyer_id)}:
            continue
        partner_id = str(buyer_id) if uid == seller_id else seller_id
        partner = get_user_by_id(partner_id)
        last = chat_items[-1]
        rows.append({"listing": item, "last": last, "count": len(chat_items), "buyer_id": str(buyer_id), "partner": (partner or {}).get("display_name") or (partner or {}).get("username") or "کاربر"})
    rows.sort(key=lambda x: str(x["last"].get("time", "")), reverse=True)
    body = """<div class='card'><h1>گفتگوهای خصوصی</h1><div class='small'>هر خریدار با فروشنده، گفتگوی جداگانه دارد.</div></div>{% for row in rows %}<div class='card'><h3>{{row.listing.title}}</h3><div class='small'>طرف گفتگو: {{row.partner}} · آخرین پیام: {{row.last.get('time','')}} · {{row.count}} پیام</div><p style='white-space:pre-wrap'>{{row.last.get('text','')}}</p><a class='btn blue' href='{{url_for("chat",listing_id=row.listing.id,buyer_id=row.buyer_id)}}'>باز کردن گفتگوی خصوصی</a></div>{% else %}<div class='card center'>هنوز گفتگوی خصوصی نداری.</div>{% endfor %}"""
    return page("گفتگوهای من", body, user=user, rows=rows)


@app.route("/notifications")
@login_required
def notifications_page():
    user = current_user()
    items = [n for n in notifications if str(n.get("user_id")) == str(user["id"])]
    items.sort(key=lambda n: n.get("created_at", ""), reverse=True)
    changed = False
    for n in notifications:
        if str(n.get("user_id")) == str(user["id"]) and not n.get("read", False):
            n["read"] = True
            changed = True
    if changed:
        save_json(FILES["notifications"], notifications)
    body = """<div class='card'><h1>🔔 اعلان‌ها</h1><form method='post' action='{{url_for("notifications_read_all")}}'><button class='light'>✓ همه خوانده شد</button></form>{% for n in items %}<div class='box'><h3>{{n.title}}</h3><p>{{n.text}}</p><div class='small'>{{n.created_at}}</div>{% if n.target %}<a class='btn light' href='{{n.target}}'>مشاهده</a>{% endif %}</div>{% else %}<p>اعلانی ندارید.</p>{% endfor %}</div>"""
    return page("اعلان‌ها", body, user=user, items=items)


@app.route("/report/listing/<int:listing_id>", methods=["GET", "POST"])
@login_required
def report_listing(listing_id):
    item = find_listing(listing_id)
    if not item:
        return "آگهی پیدا نشد.", 404
    user = current_user()
    if request.method == "POST":
        reason = request.form.get("reason", "سایر").strip()
        details = request.form.get("details", "").strip()[:1000]
        report_id = uuid.uuid4().hex
        reports.append({"id": report_id, "type": "listing", "category": "listing", "listing_id": listing_id, "listing_title": str(item.get("title", ""))[:160], "listing_owner_id": str(item.get("owner_id", "")), "listing_owner_name": str(item.get("owner_name", ""))[:80], "reporter_id": str(user.get("id")), "username": str(user.get("username", "")), "reason": reason[:120], "details": details, "status": "new", "replies": [], "created_at": now_text()})
        save_json(FILES["reports"], reports)
        admin = admin_user()
        if admin:
            create_notification(admin.get("id"), "گزارش جدید", f"آگهی شماره {listing_id} گزارش شده است.", url_for("admin_panel"))
        return page("گزارش ثبت شد", "<div class='card center'><h2>گزارش ثبت شد ✅</h2><p>گزارش برای مدیریت ارسال شد.</p></div>", user=user)
    body = """<div class='card'><h1>🚨 گزارش آگهی</h1><form method='post'><label>دلیل</label><select name='reason' required><option>کلاهبرداری یا مورد مشکوک</option><option>محتوای نامناسب</option><option>اطلاعات نادرست</option><option>آگهی تکراری</option><option>سایر</option></select><label>توضیحات</label><textarea name='details' maxlength='1000' placeholder='توضیحات بیشتر...'></textarea><button class='red'>ثبت گزارش</button></form></div>"""
    return page("گزارش آگهی", body, user=user)


@app.route("/report/message/<int:listing_id>/<message_id>", methods=["POST"])
@login_required
def report_message(listing_id, message_id):
    item = find_listing(listing_id)
    user = current_user()
    item = find_listing(listing_id)
    buyer_id = request.args.get("buyer_id", "")
    if item and str(item.get("owner_id")) != str(user.get("id")):
        buyer_id = str(user.get("id"))
    if not buyer_id:
        return "گفتگوی موردنظر مشخص نیست.", 400
    key = chat_key(listing_id, buyer_id)
    msg = next((m for m in messages.get(key, []) if isinstance(m, dict) and str(m.get("id")) == str(message_id)), None)
    if not item or not msg:
        return "پیام پیدا نشد.", 404
    reports.append({"id": uuid.uuid4().hex, "type": "message", "category": "general", "listing_id": listing_id, "message_id": message_id, "reporter_id": str(user.get("id")), "username": user.get("username"), "reason": "گزارش پیام", "details": "", "message_text": str(msg.get("text", ""))[:500], "status": "new", "replies": [], "created_at": now_text()})
    save_json(FILES["reports"], reports)
    admin = admin_user()
    if admin:
        create_notification(admin.get("id"), "گزارش پیام جدید", f"یک پیام در آگهی {listing_id} گزارش شده است.", url_for("admin_panel"))
    return redirect(url_for("chat", listing_id=listing_id, buyer_id=buyer_id if str(item.get("owner_id")) == str(user.get("id")) else None))


@app.route("/support", methods=["GET", "POST"])
def support():
    user = current_user()
    ok = ""
    text = ""
    if request.method == "POST":
        text = request.form.get("message", "").strip()[:2000]
        if text:
            report_id = uuid.uuid4().hex
            reports.append({"id": report_id, "type": "general", "category": "general", "reporter_id": str(user["id"]) if user else "", "user_id": str(user["id"]) if user else "", "username": user["username"] if user else "مهمان", "reason": "پیام پشتیبانی", "message": text, "details": text, "status": "new", "replies": [], "created_at": now_text()})
            save_json(FILES["reports"], reports)
            admin = admin_user()
            if admin:
                create_notification(admin.get("id"), "پیام پشتیبانی جدید", "یک پیام جدید در پشتیبانی ثبت شده است.", url_for("admin_panel"))
            ok = "پیام شما با موفقیت ثبت شد."
            text = ""
    body = """<div class='card'><h1>پشتیبانی و گزارش</h1><div class='actions'><a class='btn light' href='{{url_for("report_general")}}'>ثبت گزارش عمومی</a>{% if user %}<a class='btn light' href='{{url_for("my_reports")}}'>گزارش‌های من</a>{% endif %}</div>{% if ok %}<div class='ok'>{{ok}}</div>{% endif %}<form method='post'><textarea name='message' maxlength='2000' required placeholder='مشکل یا گزارش...'>{{text}}</textarea><button class='blue'>ارسال</button></form></div>"""
    return page("پشتیبانی", body, user=user, ok=ok, text=text)



@app.route("/report/general", methods=["GET", "POST"])
@login_required
def report_general():
    user = current_user()
    if request.method == "POST":
        subject = request.form.get("subject", "گزارش عمومی").strip()[:120] or "گزارش عمومی"
        details = request.form.get("details", "").strip()[:2000]
        if len(details) < 8:
            return page("گزارش عمومی", "<div class='card'><div class='err'>توضیحات باید حداقل ۸ نویسه باشد.</div><a class='btn light' href='" + url_for("report_general") + "'>بازگشت</a></div>", user=user), 400
        report_id = uuid.uuid4().hex
        reports.append({"id": report_id, "type": "general", "category": "general", "reporter_id": str(user.get("id")), "user_id": str(user.get("id")), "username": str(user.get("username", "")), "reason": subject, "details": details, "message": details, "status": "new", "replies": [], "created_at": now_text()})
        save_json(FILES["reports"], reports)
        admin = admin_user()
        if admin:
            create_notification(admin.get("id"), "گزارش عمومی جدید", "یک گزارش عمومی جدید ثبت شده است.", url_for("admin_reports", category="general"))
        return redirect(url_for("user_report_thread", report_id=report_id))
    body = """<div class='card'><h1>📝 گزارش عمومی</h1><p class='mini'>برای مشکلات حساب، پرداخت، امنیت، پیشنهادها یا هر موضوعی غیر از گزارش یک آگهی، این فرم را تکمیل کن.</p><form method='post'><label>موضوع</label><select name='subject'><option>مشکل حساب کاربری</option><option>مشکل پرداخت یا سفارش</option><option>گزارش رفتار کاربر</option><option>مشکل فنی برنامه</option><option>پیشنهاد یا انتقاد</option><option>سایر موارد</option></select><label>شرح کامل</label><textarea name='details' minlength='8' maxlength='2000' required placeholder='موضوع را با جزئیات و بدون درج رمز عبور یا اطلاعات بانکی محرمانه توضیح بده...'></textarea><button class='blue'>ثبت گزارش و ایجاد گفت‌وگو</button></form></div>"""
    return page("گزارش عمومی", body, user=user)


@app.route("/my-reports")
@login_required
def my_reports():
    user = current_user()
    rows = [r for r in reports if str(r.get("reporter_id", r.get("user_id", ""))) == str(user.get("id"))]
    rows.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    body = """<div class='card'><h1>📨 گزارش‌های من</h1><p class='mini'>پاسخ‌های مدیریت و ادامه گفت‌وگو را از همین بخش دنبال کن.</p>{% for r in rows %}<a class='box' style='display:block;text-decoration:none' href='{{url_for("user_report_thread",report_id=r.id)}}'><b>{% if r.get('category')=='listing' or r.get('type')=='listing' %}گزارش آگهی{% else %}گزارش عمومی{% endif %} · {{r.get('reason','')}}</b><div class='small'>شناسه: {{r.id}} · {{r.get('created_at','')}}</div><div class='small'>وضعیت: {% if r.get('status')=='resolved' %}بسته‌شده{% elif r.get('status')=='in_progress' %}در حال بررسی{% else %}جدید{% endif %} · پاسخ‌ها: {{r.get('replies',[])|length}}</div></a>{% else %}<p>هنوز گزارشی ثبت نکرده‌ای.</p>{% endfor %}<a class='btn light' href='{{url_for("report_general")}}'>ثبت گزارش عمومی</a></div>"""
    return page("گزارش‌های من", body, user=user, rows=rows)


@app.route("/my-reports/<report_id>", methods=["GET", "POST"])
@login_required
def user_report_thread(report_id):
    user = current_user()
    report = next((r for r in reports if str(r.get("id")) == str(report_id)), None)
    if not report:
        return "گزارش پیدا نشد.", 404
    if str(report.get("reporter_id", report.get("user_id", ""))) != str(user.get("id")) and not is_admin(user):
        return "دسترسی غیرمجاز", 403
    if request.method == "POST":
        message_text = request.form.get("message", "").strip()[:1500]
        if not message_text:
            return "متن پاسخ خالی است.", 400
        report.setdefault("replies", []).append({"id": uuid.uuid4().hex, "sender_id": str(user.get("id")), "sender_role": "admin" if is_admin(user) else "user", "sender_name": str(user.get("display_name") or user.get("username") or "کاربر"), "text": message_text, "created_at": now_text()})
        report["status"] = "in_progress"
        report["updated_at"] = now_text()
        save_json(FILES["reports"], reports)
        if is_admin(user):
            target_id = str(report.get("reporter_id", report.get("user_id", "")))
            create_notification(target_id, "پاسخ مدیریت به گزارش شما", "مدیریت در گفت‌وگوی گزارش شما پاسخ داده است.", url_for("user_report_thread", report_id=report_id))
            log_admin_action("پاسخ به گزارش", "report", report_id, message_text[:160])
        else:
            admin = admin_user()
            if admin:
                create_notification(admin.get("id"), "پاسخ جدید در گزارش", "گزارش‌دهنده در گفت‌وگوی گزارش پاسخ داده است.", url_for("admin_reports", category="listing" if report.get("category")=="listing" or report.get("type")=="listing" else "general"))
        return redirect(url_for("user_report_thread", report_id=report_id))
    replies = report.get("replies") if isinstance(report.get("replies"), list) else []
    item = find_listing(int(report.get("listing_id"))) if str(report.get("listing_id", "")).isdigit() else None
    body = """<div class='card'><h1>💬 گفت‌وگوی گزارش</h1><div class='box'><b>شناسه گزارش:</b> <code>{{report.id}}</code><div class='small'>موضوع: {{report.get('reason','')}} · وضعیت: {{report.get('status','new')}}</div>{% if item %}<p><b>آگهی مورد گزارش:</b> #{{item.id}} — {{item.title}}</p><a class='btn light' href='{{url_for("listing_detail",listing_id=item.id)}}'>مشاهده آگهی</a>{% endif %}<p style='white-space:pre-wrap;line-height:2'>{{report.get('details',report.get('message',''))}}</p></div><div class='km-report-thread'>{% for x in replies %}<div class='km-report-reply {% if x.get("sender_role")=="admin" %}admin{% else %}user{% endif %}'><b>{{x.get('sender_name','کاربر')}}{% if x.get('sender_role')=='admin' %} · مدیریت کالا مود{% endif %}</b><div>{{x.get('text','')}}</div><div class='km-report-meta'>{{x.get('created_at','')}}</div></div>{% endfor %}</div>{% if report.get('status')!='resolved' %}<form method='post'><label>پاسخ شما</label><textarea name='message' maxlength='1500' required placeholder='پیام خود را بنویس...'></textarea><button class='blue'>ارسال پاسخ</button></form>{% else %}<div class='ok'>این گزارش بسته شده است. در صورت نیاز می‌توانی گزارش جدید ثبت کنی.</div>{% endif %}<a class='btn light' href='{{url_for("my_reports")}}'>بازگشت به گزارش‌های من</a></div>"""
    return page("گفت‌وگوی گزارش", body, user=user, report=report, replies=replies, item=item)


@app.route("/admin/reports/<category>")
@admin_required
def admin_reports(category):
    if category not in {"listing", "general"}:
        return "دسته گزارش نامعتبر است.", 404
    rows = [r for r in reports if ((r.get("category") == category) or (category == "listing" and r.get("type") == "listing") or (category == "general" and r.get("type") in {"general", "support", "message"}))]
    rows.sort(key=lambda r: (r.get("status") == "resolved", r.get("created_at", "")), reverse=False)
    for report in rows:
        if report.get("category") == "listing" or report.get("type") == "listing":
            linked_item = find_listing(int(report.get("listing_id"))) if str(report.get("listing_id", "")).isdigit() else None
            if linked_item:
                report.setdefault("listing_title", str(linked_item.get("title", ""))[:160])
                report.setdefault("listing_owner_id", str(linked_item.get("owner_id", "")))
                report.setdefault("listing_owner_name", str(linked_item.get("owner_name", ""))[:80])
    body = """<div class='card'><h1>{% if category=='listing' %}🚩 گزارش آگهی‌های کاربران{% else %}🛡 گزارش‌های عمومی{% endif %}</h1><div class='actions'><a class='btn light' href='{{url_for("admin_reports",category="listing")}}'>گزارش آگهی</a><a class='btn light' href='{{url_for("admin_reports",category="general")}}'>گزارش عمومی</a><a class='btn light' href='{{url_for("admin_panel")}}'>پنل مدیریت</a></div>{% for r in rows %}<article class='box'><div class='small'>شناسه گزارش: <code>{{r.id}}</code> · {{r.get('created_at','')}} · وضعیت: {{r.get('status','new')}}</div><h3>{{r.get('reason','گزارش')}}</h3><p style='white-space:pre-wrap;line-height:2'>{{r.get('details',r.get('message',''))}}</p><div class='small'>گزارش‌دهنده: @{{r.get('username','نامشخص')}} · شناسه کاربر: <code>{{r.get('reporter_id',r.get('user_id',''))}}</code></div>{% if r.get('category')=='listing' or r.get('type')=='listing' %}<div class='box'><b>آگهی مورد گزارش:</b> #{{r.get('listing_id','')}} — {{r.get('listing_title','عنوان ثبت‌شده در گزارش')}}<br><span class='small'>شناسه ثبت‌کننده آگهی: <code>{{r.get('listing_owner_id','')}}</code> · نام ثبت‌کننده: {{r.get('listing_owner_name','')}}</span>{% if r.get('listing_id') %}<p><a class='btn light' href='{{url_for("listing_detail",listing_id=r.get("listing_id"))}}'>مشاهده آگهی</a>{% if r.get('listing_owner_id') %}<a class='btn light' href='{{url_for("admin_user_detail",user_id=r.get("listing_owner_id"))}}'>مشاهده ثبت‌کننده</a>{% endif %}</p>{% endif %}</div>{% endif %}<div class='km-report-thread'>{% for x in r.get('replies',[]) %}<div class='km-report-reply {% if x.get("sender_role")=="admin" %}admin{% else %}user{% endif %}'><b>{{x.get('sender_name','کاربر')}}</b><div>{{x.get('text','')}}</div><div class='km-report-meta'>{{x.get('created_at','')}}</div></div>{% endfor %}</div><form method='post' action='{{url_for("admin_report_reply",report_id=r.id)}}'><label>پاسخ مدیر به گزارش‌دهنده</label><textarea name='message' maxlength='1500' required placeholder='پاسخ رسمی مدیریت...'></textarea><button class='blue'>ارسال پاسخ</button></form><div class='actions'>{% if r.get('reporter_id') or r.get('user_id') %}<a class='btn light' href='{{url_for("admin_user_detail",user_id=r.get("reporter_id",r.get("user_id")))}}'>پروفایل گزارش‌دهنده</a><a class='btn light' href='{{url_for("admin_messages_page",user_id=r.get("reporter_id",r.get("user_id")))}}'>پیام به گزارش‌دهنده</a>{% endif %}{% if r.get('listing_owner_id') %}<a class='btn light' href='{{url_for("admin_messages_page",user_id=r.get("listing_owner_id"))}}'>پیام به ثبت‌کننده آگهی</a>{% endif %}{% if r.get('status')!='resolved' %}<form method='post' action='{{url_for("admin_resolve_report",report_id=r.id)}}'><button class='green'>بستن گزارش</button></form>{% endif %}</div></article>{% else %}<p>گزارشی در این بخش ثبت نشده است.</p>{% endfor %}</div>"""
    return page("مرکز گزارش‌ها", body, user=current_user(), rows=rows, category=category)


@app.route("/admin/reports/reply/<report_id>", methods=["POST"])
@admin_required
def admin_report_reply(report_id):
    report = next((r for r in reports if str(r.get("id")) == str(report_id)), None)
    if not report:
        return "گزارش پیدا نشد.", 404
    message_text = request.form.get("message", "").strip()[:1500]
    if not message_text:
        return "متن پاسخ خالی است.", 400
    actor = current_user()
    report.setdefault("replies", []).append({"id": uuid.uuid4().hex, "sender_id": str(actor.get("id")), "sender_role": "admin", "sender_name": "مدیریت کالا مود", "text": message_text, "created_at": now_text()})
    report["status"] = "in_progress"
    report["updated_at"] = now_text()
    save_json(FILES["reports"], reports)
    target_id = str(report.get("reporter_id", report.get("user_id", "")))
    create_notification(target_id, "پاسخ مدیریت به گزارش شما", "مدیریت در گفت‌وگوی گزارش شما پاسخ داده است.", url_for("user_report_thread", report_id=report_id))
    log_admin_action("پاسخ به گزارش", "report", report_id, message_text[:160])
    return redirect(url_for("admin_reports", category="listing" if report.get("category")=="listing" or report.get("type")=="listing" else "general"))


@app.route("/admin/messages", methods=["GET", "POST"])
@admin_required
def admin_messages_page():
    if request.method == "POST":
        target_id = request.form.get("user_id", "").strip()
        title = request.form.get("title", "اطلاعیه مدیریت").strip()[:120]
        message_text = request.form.get("message", "").strip()[:3000]
        if not title or len(message_text) < 3:
            return "عنوان و متن پیام را کامل وارد کن.", 400
        if target_id and not get_user_by_id(target_id):
            return "کاربر با این شناسه پیدا نشد.", 404
        entry = {"id": uuid.uuid4().hex, "user_id": target_id or "all", "title": title, "message": message_text, "created_at": now_text(), "created_epoch": time.time(), "created_by": str(current_user().get("id")), "active": True, "acknowledged_by": [], "snoozed_by": {}}
        admin_messages.append(entry)
        save_json(FILES["admin_messages"], admin_messages)
        log_admin_action("ارسال پیام مدیریتی", "admin_message", entry["id"], ("همه کاربران" if not target_id else target_id))
        return redirect(url_for("admin_messages_page"))
    rows = sorted(admin_messages, key=lambda x: x.get("created_epoch", 0), reverse=True)
    prefill_user_id = request.args.get("user_id", "").strip()
    body = """<div class='card'><h1>📣 پیام‌های مدیریتی</h1><p class='mini'>پیام‌ها به‌صورت پنجره برجسته هنگام ورود کاربر نمایش داده می‌شوند. پیام عمومی برای همه کاربران و پیام اختصاصی فقط برای شناسه واردشده ارسال می‌شود.</p><form method='post'><label>شناسه کاربر (برای پیام عمومی خالی بگذار)</label><input name='user_id' dir='ltr' value='{{prefill_user_id}}' placeholder='شناسه کامل کاربر'><label>عنوان پیام</label><input name='title' maxlength='120' required placeholder='مثلاً اطلاعیه مهم کالا مود'><label>متن پیام</label><textarea name='message' maxlength='3000' required></textarea><button class='blue'>ارسال پیام مدیریتی</button></form></div><div class='card'><h2>پیام‌های ارسال‌شده</h2>{% for m in rows %}<div class='box'><b>{{m.title}}</b><p style='white-space:pre-wrap'>{{m.message}}</p><div class='small'>مخاطب: {% if m.user_id=='all' %}همه کاربران{% else %}{{m.user_id}}{% endif %} · تأییدها: {{m.acknowledged_by|length}} · {{m.created_at}}</div></div>{% else %}<p>هنوز پیامی ارسال نشده است.</p>{% endfor %}</div>"""
    return page("پیام‌های مدیریتی", body, user=current_user(), rows=rows, prefill_user_id=prefill_user_id)


@app.route("/admin/messages/action/<message_id>/<action>", methods=["POST"])
@login_required
def admin_message_action(message_id, action):
    user = current_user()
    if action not in {"ack", "later"}:
        return "عملیات نامعتبر است.", 400
    entry = next((m for m in admin_messages if str(m.get("id")) == str(message_id) and (m.get("user_id") == "all" or str(m.get("user_id")) == str(user.get("id")))), None)
    if not entry:
        return "پیام پیدا نشد.", 404
    uid = str(user.get("id"))
    if action == "ack":
        entry.setdefault("acknowledged_by", [])
        if uid not in entry["acknowledged_by"]:
            entry["acknowledged_by"].append(uid)
    else:
        entry.setdefault("snoozed_by", {})[uid] = time.time() + 86400
    save_json(FILES["admin_messages"], admin_messages)
    return redirect(request.form.get("next") or url_for("home"))


@app.route("/notifications/read-all", methods=["POST"])
@login_required
def notifications_read_all():
    user = current_user()
    changed = False
    for n in notifications:
        if str(n.get("user_id")) == str(user["id"]) and not n.get("read", False):
            n["read"] = True
            changed = True
    if changed:
        save_json(FILES["notifications"], notifications)
    return redirect(url_for("notifications_page"))


@app.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    user = current_user()
    err = ""
    ok = ""
    if request.method == "POST":
        old = request.form.get("old_password", "")
        new = request.form.get("new_password", "")
        new2 = request.form.get("new_password2", "")
        valid_old = False
        try:
            valid_old = check_password_hash(user.get("password", ""), old)
        except Exception:
            valid_old = False
        if not valid_old:
            err = "رمز عبور فعلی درست نیست."
        elif len(new) < 6:
            err = "رمز جدید باید حداقل ۶ کاراکتر باشد."
        elif new != new2:
            err = "تکرار رمز جدید درست نیست."
        else:
            user["password"] = generate_password_hash(new)
            save_json(FILES["users"], users)
            ok = "رمز عبور با موفقیت تغییر کرد."
    body = """<div class='card'><h1>🔐 تغییر رمز عبور</h1>{% if err %}<div class='err'>{{err}}</div>{% endif %}{% if ok %}<div class='ok'>{{ok}}</div>{% endif %}<form method='post'><label>رمز فعلی</label><input type='password' name='old_password' required><label>رمز جدید</label><input type='password' name='new_password' minlength='6' required><label>تکرار رمز جدید</label><input type='password' name='new_password2' minlength='6' required><button class='blue'>تغییر رمز</button></form><a class='btn light' href='{{url_for("settings")}}'>بازگشت</a></div>"""
    return page("تغییر رمز", body, user=user, err=err, ok=ok)


@app.route("/account/delete", methods=["POST"])
@login_required
def delete_account():
    user = current_user()
    if is_admin(user):
        return "حساب مدیر اصلی قابل حذف نیست.", 400
    uid = str(user.get("id"))
    owned = [x for x in listings if str(x.get("owner_id")) == uid]
    for item in owned:
        media_refs = list(item.get("images") or ([item.get("image")] if item.get("image") else []))
        if item.get("video"):
            media_refs.append(item.get("video"))
        for media_ref in set(media_refs):
            delete_media(media_ref)
        for key in list(messages):
            lid, buyer_id = split_chat_key(key)
            if lid == int(item.get("id")):
                messages.pop(key, None)
        messages.pop(str(item.get("id")), None)
    for key in list(messages):
        lid, buyer_id = split_chat_key(key)
        related_listing = find_listing(lid) if lid is not None else None
        if buyer_id == uid or (related_listing and str(related_listing.get("owner_id")) == uid):
            messages.pop(key, None)
    listings[:] = [x for x in listings if str(x.get("owner_id")) != uid]
    users[:] = [u for u in users if str(u.get("id")) != uid]
    favorites.pop(uid, None)
    notifications[:] = [n for n in notifications if str(n.get("user_id")) != uid]
    reports[:] = [r for r in reports if str(r.get("user_id")) != uid]
    save_json(FILES["listings"], listings); save_json(FILES["users"], users); save_json(FILES["messages"], messages)
    save_json(FILES["favorites"], favorites); save_json(FILES["notifications"], notifications); save_json(FILES["reports"], reports)
    session.clear()
    return redirect(url_for("home"))


@app.route("/settings")
@login_required
def settings():
    user = current_user()
    body = """<div class='card'><h1>⚙️ تنظیمات</h1><div class='box'><strong>نام کاربری</strong><br>{{user.username}}</div><div class='box'><strong>شناسه کاربر</strong><br><span class='small'>{{user.id}}</span></div><div class='box'><strong>وضعیت حساب</strong><br>{% if user.disabled %}مسدود{% else %}فعال{% endif %}</div><div class='box km-theme-setting'><strong>🎨 ظاهر برنامه</strong><p class='mini'>حالت روشن یا تاریک کالا مود را انتخاب کن. انتخابت روی همین دستگاه ذخیره می‌شود.</p><button type='button' class='btn purple' id='km-theme-toggle' aria-pressed='false'>🌙 فعال‌کردن حالت شب</button></div><div class='actions'><a class='btn light' href='{{url_for("edit_profile")}}'>👤 ویرایش پروفایل</a><a class='btn light' href='{{url_for("choose_city")}}'>📍 تغییر شهر</a><a class='btn light' href='{{url_for("inbox")}}'>💬 پیام‌ها</a><a class='btn purple' href='{{url_for("change_password")}}'>🔐 تغییر رمز</a><a class='btn light' href='{{url_for("blocked_page")}}'>🚫 مسدودشده‌ها</a><form method='post' action='{{url_for("logout")}}'><button class='red' type='submit'>خروج</button></form><form method='post' action='{{url_for("delete_account")}}' onsubmit='return confirm("حذف حساب و آگهی‌های آن قطعی است؟")'><button class='red'>🗑 حذف حساب</button></form></div></div>"""
    return page("تنظیمات", body, user=user)

@app.route("/admin")
@admin_required
def admin_panel():
    query = request.args.get("q", "").strip().lower()
    status = request.args.get("status", "").strip()
    listing_filter = request.args.get("listing_status", "").strip()

    ls = [
        x for x in listings
        if not query
        or query in str(x.get("title", "")).lower()
        or query in str(x.get("id", "")).lower()
        or query in str(x.get("owner_id", "")).lower()
        or query in str(x.get("description", "")).lower()
    ]

    us = [
        u for u in users
        if not query or query in str(u.get("username", "")).lower()
        or query in str(u.get("id", "")).lower()
        or query in str(u.get("display_name", "")).lower()
    ]

    rs = [
        r for r in reports
        if not status or r.get("status") == status
    ]

    if listing_filter == "active":
        ls = [x for x in ls if x.get("active", True)]
    elif listing_filter == "inactive":
        ls = [x for x in ls if not x.get("active", True)]

    body = """<div class='statgrid'>
    <div class='stat'><b>{{lc}}</b>آگهی</div>
    <div class='stat'><b>{{uc}}</b>کاربر</div>
    <div class='stat'><b>{{rc}}</b>گزارش</div>
    <div class='stat'><b>{{fc}}</b>ویژه فعال</div>
    <div class='stat'><b>{{views}}</b>بازدید</div>
    <div class='stat'><b>{{sold}}</b>فروخته‌شده</div>
    </div>

    <div class='card'>
    <h1>🛠 پنل مدیریت</h1>
    <div class='actions'>
    <a class='btn purple' href='{{url_for("admin_payments")}}'>💳 مدیریت پرداخت‌ها</a><a class='btn purple' href='{{url_for("admin_bank_notifications")}}'>📲 اعلان‌های بانکی</a><a class='btn purple' href='{{url_for("admin_backup")}}'>💾 پشتیبان‌گیری</a>
    <a class='btn blue' href='{{url_for("admin_analytics")}}'>📊 داشبورد آماری</a>
    <a class='btn purple' href='{{url_for("admin_top_users")}}'>🏆 ۱۰ کاربر فعال</a>
    <a class='btn light' href='{{url_for("admin_audit_page")}}'>🧾 گزارش فعالیت مدیر</a>
    <a class='btn purple' href='{{url_for("admin_promotions")}}'>💳 درخواست‌های ارتقا</a><a class='btn purple' href='{{url_for("admin_reports",category="listing")}}'>🚩 گزارش آگهی‌ها</a><a class='btn purple' href='{{url_for("admin_reports",category="general")}}'>🛡 گزارش‌های عمومی</a><a class='btn purple' href='{{url_for("admin_messages_page")}}'>📣 پیام مدیریتی</a>
    </div>

    <form method='get'>
    <input name='q' value='{{q}}' placeholder='جستجوی آگهی یا کاربر'>
    <select name='status'>
    <option value=''>همه گزارش‌ها</option>
    <option value='new' {% if status=='new' %}selected{% endif %}>جدید</option>
    <option value='resolved' {% if status=='resolved' %}selected{% endif %}>رسیدگی‌شده</option>
    </select>
    <select name='listing_status'>
    <option value=''>همه آگهی‌ها</option>
    <option value='active' {% if listing_filter=='active' %}selected{% endif %}>فعال</option>
    <option value='inactive' {% if listing_filter=='inactive' %}selected{% endif %}>غیرفعال</option>
    </select>
    <button>فیلتر</button>
    </form>
    </div>

    <div class='card'>
    <h2>📦 آگهی‌ها</h2>
    {% for x in ls[:100] %}
    <div class='box'>
    <b>#{{x.id}} — {{x.title}}</b>
    <div class='small'>
    {{x.price}} · {{x.category}} ·
    {% if x.active %}فعال{% else %}غیرفعال{% endif %}
    · بازدید {{x.views}}
    </div>
    <div class='actions'>
    <form method='post' action='{{url_for("admin_toggle_listing",listing_id=x.id)}}'>
    <button class='light'>{% if x.active %}غیرفعال کردن{% else %}فعال کردن{% endif %}</button>
    </form>
    <a class='btn' href='{{url_for("listing_detail",listing_id=x.id)}}'>مشاهده</a><a class='btn light' href='{{url_for("admin_edit_listing",listing_id=x.id)}}'>ویرایش</a>
    <form method='post' action='{{url_for("admin_delete_listing",listing_id=x.id)}}' onsubmit='return confirm("حذف شود؟")'>
    <button class='red'>حذف</button>
    </form>
    </div>
    </div>
    {% else %}
    <p>آگهی‌ای نیست.</p>
    {% endfor %}
    </div>

    <div class='card'>
    <h2>👥 کاربران</h2>
    {% for u in us[:100] %}
    <div class='box'>
    <b>{{u.username}}</b> · {{u.role}} ·
    {% if u.disabled %}مسدود{% else %}فعال{% endif %}<div class="small">شناسه: {{u.id}}</div><a class="btn light" href="{{url_for('admin_user_detail',user_id=u.id)}}">جزئیات کاربر</a>
    {% if u.role!='admin' %}
    <form method='post' action='{{url_for("admin_toggle_user",user_id=u.id)}}'>
    <button class='light'>{% if u.disabled %}رفع مسدودی{% else %}مسدود کردن{% endif %}</button>
    </form>
    {% endif %}
    </div>
    {% endfor %}
    </div>

    <div class='card'>
    <h2>🚨 مرکز گزارش‌ها</h2><div class='actions'><a class='btn purple' href='{{url_for("admin_reports",category="listing")}}'>گزارش آگهی‌ها ({{listing_report_count}})</a><a class='btn purple' href='{{url_for("admin_reports",category="general")}}'>گزارش‌های عمومی ({{general_report_count}})</a></div>
    {% for r in rs[:20] %}
    <div class='box'>
    <b>{{r.get('type','گزارش')}}</b> ·
    {{r.get('reason','')}} · {{r.get('status','new')}}
    </div>
    <p>{{r.get('details',r.get('message',''))}}</p>
    {% if r.get('message_text') %}
    <p>پیام: {{r.message_text}}</p>
    {% endif %}
    <div class='small'>{{r.get('created_at','')}}</div>
    {% if r.get('status')!='resolved' %}
    <form method='post' action='{{url_for("admin_resolve_report",report_id=r.id)}}'>
    <button>رسیدگی شد</button>
    </form>
    {% endif %}
    {% else %}
    <p>گزارشی نیست.</p>
    {% endfor %}
    </div>"""

    return page(
        "پنل مدیریت",
        body,
        user=current_user(),
        ls=ls,
        us=us,
        rs=rs,
        lc=len(listings),
        uc=len(users),
        rc=len(reports),
        listing_report_count=sum(1 for r in reports if r.get("category") == "listing" or r.get("type") == "listing"),
        general_report_count=sum(1 for r in reports if r.get("category") != "listing" and r.get("type") != "listing"),
        fc=sum(1 for x in listings if featured_active(x)),
        views=sum(int(x.get("views", 0) or 0) for x in listings),
        sold=sum(1 for x in listings if x.get("status") == "sold"),
        q=query,
        status=status,
        listing_filter=listing_filter
    )


@app.route("/admin/promotions")
@admin_required
def admin_promotions():
    # Paid services are reviewed only from the payment queue.
    # The legacy screen could approve a promotion without bank verification.
    return redirect(url_for("admin_payments"))


@app.route("/admin/listing/toggle/<int:listing_id>", methods=["POST"])
@admin_required
def admin_toggle_listing(listing_id):
    item = find_listing(listing_id)
    if not item:
        return "آگهی پیدا نشد.", 404
    was_active = bool(item.get("active", True)) and item.get("status", "active") == "active"
    item["active"] = not was_active
    if item["active"]:
        item["status"] = "active"
        expiry = parse_iso(item.get("expires_at", ""))
        if expiry and expiry <= iran_now():
            item["expires_at"] = iso_after(LISTING_DAYS)
    elif item.get("status", "active") != "sold":
        item["status"] = "inactive"
    save_json(FILES["listings"], listings)
    log_admin_action("تغییر وضعیت آگهی", "listing", listing_id, "active=" + str(item["active"]))
    create_notification(item.get("owner_id"), "وضعیت آگهی", f"آگهی «{item.get('title','')}» {'فعال' if item['active'] else 'غیرفعال'} شد.", url_for("listing_detail", listing_id=listing_id))
    return redirect(url_for("admin_panel"))


@app.route(
    "/admin/promotions/<promotion_id>/<action>",
    methods=["POST"]
)
@admin_required
def admin_promotion_action(promotion_id, action):
    # Legacy endpoint disabled: service activation requires a reviewed payment.
    return redirect(url_for("admin_payments"))


@app.route("/admin/listing/delete/<int:listing_id>", methods=["POST"])
@admin_required
def admin_delete_listing(listing_id):
    global listings
    item = find_listing(listing_id)
    if not item:
        return "آگهی پیدا نشد.", 404
    media_refs = list(item.get("images") or ([item.get("image")] if item.get("image") else []))
    if item.get("video"):
        media_refs.append(item.get("video"))
    for media_ref in set(media_refs):
        delete_media(media_ref)
    listings = [x for x in listings if str(x.get("id")) != str(listing_id)]
    for key in list(messages):
        lid, buyer_id = split_chat_key(key)
        if lid == int(listing_id):
            messages.pop(key, None)
    messages.pop(str(listing_id), None)
    for uid in list(favorites.keys()):
        favorites[uid] = [i for i in favorites[uid] if str(i) != str(listing_id)] if isinstance(favorites[uid], list) else []
    save_json(FILES["listings"], listings)
    save_json(FILES["messages"], messages)
    save_json(FILES["favorites"], favorites)
    log_admin_action("حذف آگهی توسط مدیر", "listing", listing_id, item.get("title", ""))
    return redirect(url_for("admin_panel"))


@app.route("/admin/user/toggle/<user_id>", methods=["POST"])
@admin_required
def admin_toggle_user(user_id):
    user = get_user_by_id(user_id)
    if not user:
        return "کاربر پیدا نشد.", 404
    if is_admin(user):
        return "مدیر قابل مسدود کردن نیست.", 400
    user["disabled"] = not user.get("disabled", False)
    save_json(FILES["users"], users)
    log_admin_action("تغییر وضعیت کاربر", "user", user_id, "disabled=" + str(user["disabled"]))
    create_notification(user.get("id"), "وضعیت حساب تغییر کرد", "وضعیت حساب شما توسط مدیریت تغییر کرد.", url_for("settings"))
    return redirect(url_for("admin_panel"))


@app.route("/admin/report/resolve/<report_id>", methods=["POST"])
@admin_required
def admin_resolve_report(report_id):
    for report in reports:
        if str(report.get("id")) == str(report_id):
            report["status"] = "resolved"
            report["resolved_at"] = now_text()
            report["resolved_by"] = current_user().get("id")
            save_json(FILES["reports"], reports)
            log_admin_action("رسیدگی به گزارش", "report", report_id, report.get("status", ""))
            return redirect(url_for("admin_panel"))
    return "گزارش پیدا نشد.", 404


@app.route("/admin/users/<user_id>")
@admin_required
def admin_user_detail(user_id):
    target = get_user_by_id(user_id)
    if not target:
        return "کاربر پیدا نشد.", 404
    owned = [x for x in listings if str(x.get("owner_id")) == str(user_id)]
    user_orders = [x for x in payments if str(x.get("user_id")) == str(user_id)]
    user_reports = [x for x in reports if str(x.get("reporter_id", x.get("user_id", ""))) == str(user_id)]
    user_messages = sum(1 for chat in messages.values() if isinstance(chat, list) for msg in chat if str((msg or {}).get("user_id", "")) == str(user_id))
    body = """<div class='card'><h1>👤 جزئیات کاربر</h1><div class='box'><b>{{target.get('display_name') or target.username}}</b><div class='small'>نام کاربری: @{{target.username}}<br>شناسه کامل: <code>{{target.id}}</code><br>نقش: {{target.role}}<br>عضویت: {{target.get('created_at','ثبت نشده')}}<br>وضعیت: {% if target.disabled %}مسدود{% else %}فعال{% endif %}</div></div><div class='statgrid'><div class='stat'><b>{{owned|length}}</b>آگهی</div><div class='stat'><b>{{views}}</b>بازدید آگهی‌ها</div><div class='stat'><b>{{user_messages}}</b>پیام</div><div class='stat'><b>{{user_orders|length}}</b>سفارش</div><div class='stat'><b>{{user_reports|length}}</b>گزارش ثبت‌شده</div></div>{% if target.role!='admin' %}<form method='post' action='{{url_for("admin_toggle_user",user_id=target.id)}}'><button class='{% if target.disabled %}green{% else %}red{% endif %}'>{% if target.disabled %}رفع مسدودی{% else %}مسدود کردن کاربر{% endif %}</button></form>{% endif %}<div class='actions'><a class='btn purple' href='{{url_for("admin_messages_page",user_id=target.id)}}'>📣 ارسال پیام مدیریتی به این کاربر</a></div><h2>آگهی‌های کاربر</h2>{% for x in owned %}<div class='box'>#{{x.id}} · {{x.title}} · {{x.views}} بازدید <a class='btn light' href='{{url_for("admin_edit_listing",listing_id=x.id)}}'>ویرایش</a></div>{% else %}<p>آگهی ندارد.</p>{% endfor %}<h2>سفارش‌ها</h2>{% for p in user_orders %}<div class='box'>{{p.description}} · {{p.amount}} تومان · {{payment_status_label(p.status)}}</div>{% else %}<p>سفارشی ندارد.</p>{% endfor %}<a class='btn light' href='{{url_for("admin_panel")}}'>بازگشت</a></div>"""
    return page("جزئیات کاربر", body, user=current_user(), target=target, owned=owned, views=sum(int(x.get("views",0) or 0) for x in owned), user_orders=user_orders, user_reports=user_reports, user_messages=user_messages)


@app.route("/admin/listings/<int:listing_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_edit_listing(listing_id):
    item = find_listing(listing_id)
    if not item:
        return "آگهی پیدا نشد.", 404
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        price = request.form.get("price", "").strip() or "توافقی"
        category = request.form.get("category", "سایر").strip()
        if not title or len(title) > 100 or len(description) > 2000 or len(price) > 30:
            return "عنوان یا اطلاعات آگهی معتبر نیست.", 400
        if category not in CATEGORIES or category == "همه":
            category = "سایر"
        before = {k: item.get(k) for k in ("title", "description", "price", "category")}
        item.update({"title": title, "description": description, "price": price, "category": category})
        save_json(FILES["listings"], listings)
        log_admin_action("ویرایش آگهی", "listing", listing_id, json.dumps({"before": before, "after": {k:item.get(k) for k in before}}, ensure_ascii=False))
        owner = get_user_by_id(item.get("owner_id"))
        if owner: create_notification(owner.get("id"), "آگهی شما ویرایش شد", "اطلاعات آگهی توسط مدیریت اصلاح شد.", url_for("listing_detail", listing_id=listing_id))
        return redirect(url_for("admin_panel"))
    body = """<div class='card'><h1>ویرایش مدیریتی آگهی #{{item.id}}</h1><form method='post'><label>عنوان</label><input name='title' maxlength='100' required value='{{item.get("title","")}}'><label>دسته‌بندی</label><select name='category'>{% for c in categories if c!='همه' %}<option value='{{c}}' {% if c==item.get('category') %}selected{% endif %}>{{c}}</option>{% endfor %}</select><label>قیمت</label><input name='price' maxlength='30' value='{{item.get("price","")}}'><label>توضیحات</label><textarea name='description' maxlength='2000'>{{item.get('description','')}}</textarea><button class='green'>ذخیره تغییرات</button></form><a class='btn light' href='{{url_for("admin_panel")}}'>انصراف</a></div>"""
    return page("ویرایش آگهی", body, user=current_user(), item=item, categories=CATEGORIES)


@app.route("/admin/top-users")
@admin_required
def admin_top_users():
    rows = _admin_user_activity()
    body = """<div class='card'><h1>🏆 ۱۰ کاربر فعال کالا مود</h1><p class='mini'>امتیاز فعالیت از داده‌های موجود محاسبه می‌شود: تعداد آگهی، بازدید آگهی‌ها، پیام‌ها، علاقه‌مندی‌ها، امتیازدهی و سفارش‌ها. این شاخص، حضور آنلاین یا مدت‌زمان استفاده را اندازه‌گیری نمی‌کند.</p>{% for row in rows %}<div class='box'><b>{{loop.index}}. {{row.user.get('display_name') or row.user.username}}</b><div class='small'>@{{row.user.username}} · شناسه: <code>{{row.user.id}}</code><br>امتیاز فعالیت: {{row.score}} · آگهی: {{row.listings}} · بازدید: {{row.views}} · پیام: {{row.messages}} · علاقه‌مندی: {{row.favorites}} · سفارش: {{row.orders}}</div><a class='btn light' href='{{url_for("admin_user_detail",user_id=row.user.id)}}'>بررسی شناسه و جزئیات</a></div>{% else %}<p>هنوز کاربری برای رتبه‌بندی وجود ندارد.</p>{% endfor %}<a class='btn light' href='{{url_for("admin_panel")}}'>بازگشت به مدیریت</a></div>"""
    return page("۱۰ کاربر فعال", body, user=current_user(), rows=rows)


@app.route("/admin/audit")
@admin_required
def admin_audit_page():
    rows = list(reversed(admin_audit[-300:]))
    body = """<div class='card'><h1>🧾 گزارش فعالیت مدیر</h1><p class='mini'>آخرین ۳۰۰ رویداد مدیریتی ذخیره‌شده.</p>{% for x in rows %}<div class='box'><b>{{x.action}}</b><div class='small'>مدیر: {{x.admin_username}} · شناسه: {{x.admin_id}}<br>هدف: {{x.target_type}} / {{x.target_id}}<br>زمان: {{x.created_at}}</div>{% if x.details %}<p class='mini'>{{x.details}}</p>{% endif %}</div>{% else %}<p>هنوز رویداد مدیریتی ثبت نشده است.</p>{% endfor %}<a class='btn light' href='{{url_for("admin_panel")}}'>بازگشت</a></div>"""
    return page("گزارش فعالیت مدیر", body, user=current_user(), rows=rows)


@app.route("/admin/analytics")
@admin_required
def admin_analytics():
    by_cat = {}
    for x in listings:
        c = x.get("category", "سایر")
        by_cat[c] = by_cat.get(c, 0) + 1
    top = sorted(listings, key=lambda x: int(x.get("views", 0) or 0), reverse=True)[:10]
    total_views = sum(int(x.get("views", 0) or 0) for x in listings)
    active_count = sum(1 for x in listings if active_for_public(x))
    expired_count = sum(1 for x in listings if x.get("status") == "expired")
    sold_count = sum(1 for x in listings if x.get("status") == "sold")
    monthly_users = _admin_monthly_counts(users)
    monthly_listings = _admin_monthly_counts(listings)
    monthly_payments = _admin_monthly_counts(payments)
    monthly_views = _admin_monthly_counts(view_events)
    chart_groups = [("ثبت‌نام کاربران", monthly_users), ("ثبت آگهی‌ها", monthly_listings), ("بازدید آگهی‌ها (از زمان فعال‌شدن ثبت رویداد)", monthly_views), ("سفارش‌ها", monthly_payments)]
    max_count = max([v["count"] for _, group in chart_groups for v in group] + [1])
    body = """<div class='card'><h1>📊 داشبورد مدیریتی کالا مود</h1><div class='statgrid'><div class='stat'><b>{{lc}}</b>کل آگهی</div><div class='stat'><b>{{active}}</b>فعال</div><div class='stat'><b>{{expired}}</b>منقضی</div><div class='stat'><b>{{sold}}</b>فروخته‌شده</div><div class='stat'><b>{{views}}</b>بازدید تجمعی</div><div class='stat'><b>{{users}}</b>کاربر</div><div class='stat'><b>{{reports}}</b>گزارش</div><div class='stat'><b>{{payments_count}}</b>سفارش</div><div class='stat'><b>{{paid_count}}</b>پرداخت تأییدشده</div><div class='stat'><b>{{featured}}</b>ویژه فعال</div></div></div>{% for title,group in chart_groups %}<div class='card'><h2>📈 {{title}} · ۶ ماه اخیر</h2>{% for point in group %}<div class='small' style='display:flex;justify-content:space-between;gap:10px'><span>{{point.label}}</span><b>{{point.count}}</b></div><div style='height:10px;background:var(--line,#e8e1f4);border-radius:20px;overflow:hidden;margin:5px 0 12px'><div style='height:100%;width:{{(point.count / max_count * 100) if max_count else 0}}%;background:linear-gradient(90deg,#6d28d9,#c084fc);border-radius:20px'></div></div>{% endfor %}</div>{% endfor %}<div class='card'><h2>📁 آمار دسته‌بندی</h2>{% for c,n in categories_stats %}<div class='box'><b>{{c}}</b><span style='float:left'>{{n}}</span></div>{% endfor %}</div><div class='card'><h2>🔥 ۱۰ آگهی پربازدید</h2>{% for x in top %}<div class='box'><b>#{{x.id}} — {{x.title}}</b><div class='small'>{{x.views}} بازدید · {{x.category}}</div></div>{% else %}<p>هنوز آماری وجود ندارد.</p>{% endfor %}</div><div class='actions'><a class='btn purple' href='{{url_for("admin_top_users")}}'>🏆 ۱۰ کاربر فعال</a><a class='btn light' href='{{url_for("admin_audit_page")}}'>🧾 گزارش فعالیت مدیر</a><a class='btn light' href='{{url_for("admin_panel")}}'>بازگشت به مدیریت</a></div>"""
    return page("داشبورد مدیریت", body, user=current_user(), categories_stats=sorted(by_cat.items(), key=lambda x:x[1], reverse=True), top=top, lc=len(listings), active=active_count, expired=expired_count, sold=sold_count, views=total_views, users=len(users), reports=len(reports), featured=sum(1 for x in listings if featured_active(x)), payments_count=len(payments), paid_count=sum(1 for p in payments if p.get("status")=="paid"), chart_groups=chart_groups, max_count=max_count)


@app.route("/admin/backup")
@admin_required
def admin_backup():
    log_admin_action("ایجاد پشتیبان", "backup", "", "دانلود نسخه پشتیبان")
    stamp = iran_now().strftime("%Y%m%d_%H%M%S")
    backup_name = f"kalamod_backup_{stamp}.zip"
    backup_path = os.path.join(BASE_DIR, backup_name)
    try:
        with zipfile.ZipFile(backup_path, "w", zipfile.ZIP_DEFLATED) as z:
            for path in FILES.values():
                if os.path.exists(path):
                    z.write(path, arcname=os.path.basename(path))
            if os.path.isdir(UPLOAD_FOLDER):
                for root, _, files in os.walk(UPLOAD_FOLDER):
                    for filename in files:
                        full = os.path.join(root, filename)
                        z.write(full, arcname=os.path.join("uploads", filename))
        return send_from_directory(BASE_DIR, backup_name, as_attachment=True, download_name=backup_name)
    except Exception as exc:
        return f"ساخت پشتیبان ناموفق بود: {exc}", 500


@app.route("/api/message487/receive", methods=["POST"])
def message487_receive():
    """Authenticated Message487 receiver. Notifications are evidence leads only, never payment approval."""
    if not MESSAGE487_BEARER_TOKEN:
        return {"error": "receiver_not_configured"}, 503
    if request.content_length is not None and request.content_length > MESSAGE487_MAX_BODY_BYTES:
        return {"error": "payload_too_large"}, 413
    auth = request.headers.get("Authorization", "")
    expected = "Bearer " + MESSAGE487_BEARER_TOKEN
    if not hmac.compare_digest(auth, expected):
        return {"error": "unauthorized"}, 401
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return {"error": "invalid_json"}, 400
    event_id = str(payload.get("event_id") or "").strip()
    message_type = str(payload.get("message_type") or "").strip().lower()
    if not re.fullmatch(r"[A-Za-z0-9._:-]{8,100}", event_id):
        return {"error": "invalid_event_id"}, 400
    # Message487 test events are stored separately and visibly marked as simulations.
    # They never carry a payment amount and can never approve or activate an order.
    device_code = str(payload.get("device_code") or "").strip()
    if device_code != MESSAGE487_DEVICE_CODE:
        return {"error": "unknown_device"}, 403
    if message_type == "test":
        store_message487_event({
            "event_id": event_id,
            "device_id": str(payload.get("device_id") or "")[:100],
            "device_code": device_code[:100],
            "source": str(payload.get("source") or "")[:200],
            "source_name": "آزمایش NotifyHook (شبیه‌سازی‌شده)",
            "title": str(payload.get("title") or "آزمایش اتصال")[:300],
            "text": str(payload.get("text") or "رویداد آزمایشی؛ اعلان بانکی واقعی نیست.")[:4000],
            "occurred_at": str(payload.get("occurred_at") or "")[:80],
            "received_at": iso_now(),
            "amount_toman": None,
            "transfer_reference": "",
            "review_status": "test_only",
            "is_test": True,
        })
        return {"status": "accepted", "event_id": event_id, "test_only": True}, 200
    if message_type != "notification":
        return {"status": "accepted", "event_id": event_id}, 200
    if not is_allowed_bank_notification(payload):
        return {"status": "accepted", "event_id": event_id}, 200
    text_value = str(payload.get("text") or "")[:4000]
    title = str(payload.get("title") or "")[:300]
    if not text_value.strip():
        return {"error": "empty_notification"}, 400
    amount_toman = parse_bank_notification_amount(text_value)
    occurred_at = str(payload.get("occurred_at") or "")[:80]
    try:
        if occurred_at:
            datetime.fromisoformat(occurred_at.replace("Z", "+00:00"))
    except ValueError:
        occurred_at = ""
    store_message487_event({
        "event_id": event_id,
        "device_id": str(payload.get("device_id") or "")[:100],
        "device_code": str(payload.get("device_code") or "")[:100],
        "source": str(payload.get("source") or "")[:200],
        "source_name": str(payload.get("source_name") or "")[:200],
        "title": title,
        "text": text_value,
        "occurred_at": occurred_at,
        "received_at": iso_now(),
        "amount_toman": amount_toman,
        "transfer_reference": parse_bank_notification_reference(text_value),
        "review_status": "unverified",
    })
    return {"status": "accepted", "event_id": event_id}, 200


@app.route("/admin/bank-notifications")
@admin_required
def admin_bank_notifications():
    rows = sorted(bank_notifications, key=lambda x: x.get("received_at", ""), reverse=True)
    pending_orders = [p for p in payments if p.get("status") in ("awaiting_receipt", "pending_review")]
    body = """<div class='card'><h1>📲 اعلان‌های بانکی دریافتی</h1><p class='mini'>این اطلاعات فقط سرنخ بررسی هستند؛ اعلان گوشی قابل جعل است و به‌تنهایی اثبات واریز نیست. هیچ سفارشی با دریافت اعلان فعال نمی‌شود.</p><div class='small'>وضعیت اتصال: {% if receiver_ready %}<b style='color:green'>توکن دریافت تنظیم شده</b>{% else %}<b style='color:#b45309'>توکن در Environment تنظیم نشده</b>{% endif %}</div><p class='mini'>تعداد اعلان‌های ذخیره‌شده: {{rows|length}}</p>{% for n in rows %}<div class='box'>{% if n.is_test %}<b style='color:#b45309'>🧪 رویداد آزمایشی — اعلان بانکی واقعی نیست</b><br>{% endif %}<b>{{n.source_name or n.source or 'برنامه ناشناس'}}</b><div class='small'>عنوان: {{n.title or '—'}}<br>دریافت: {{n.received_at}}<br>زمان اعلام‌شده: {{n.occurred_at or 'نامشخص'}}<br>مبلغ استخراج‌شده: {% if n.amount_toman is not none %}{{'{:,}'.format(n.amount_toman)}} تومان{% else %}قابل تشخیص نیست{% endif %}<br>شماره پیگیری استخراج‌شده: {{n.transfer_reference or 'یافت نشد'}}<br>شناسه رویداد: {{n.event_id}}</div><div class='box' style='white-space:pre-wrap;direction:rtl'>{{n.text}}</div><b>وضعیت: فقط دریافت شده؛ تأیید بانکی نشده</b>{% if n.amount_toman is not none %}<p class='mini'>سفارش‌های هم‌مبلغ (صرفاً تطبیق اولیه):</p>{% for p in pending_orders if p.amount|int == n.amount_toman %}<div class='small'>{{p.description}} · {{p.id}} · {{payment_status_label(p.status)}}</div>{% else %}<div class='small'>سفارش در انتظار با این مبلغ پیدا نشد.</div>{% endfor %}{% endif %}</div>{% else %}<p>هنوز اعلان بانکی معتبری دریافت نشده است.</p>{% endfor %}<a class='btn light' href='{{url_for("admin_panel")}}'>بازگشت به مدیریت</a></div>"""
    return page("اعلان‌های بانکی", body, user=current_user(), rows=rows, pending_orders=pending_orders, receiver_ready=bool(MESSAGE487_BEARER_TOKEN))


@app.route("/api/listings")
def api_listings():
    q = request.args.get("q", "").strip().lower()
    cat = request.args.get("category", "همه").strip()
    sort = request.args.get("sort", "newest").strip()
    public = []
    for x in listings:
        if not active_for_public(x):
            continue
        if q and q not in (str(x.get("title", "")) + " " + str(x.get("description", ""))).lower():
            continue
        if cat and cat != "همه" and x.get("category") != cat:
            continue
        public.append(x)
    if sort == "popular":
        public.sort(key=lambda x: int(x.get("views", 0) or 0), reverse=True)
    elif sort == "cheapest":
        public.sort(key=lambda x: price_number(x.get("price", "")))
    elif sort == "expensive":
        public.sort(key=lambda x: price_number(x.get("price", "")), reverse=True)
    elif sort == "featured":
        public.sort(key=lambda x: (featured_active(x), x.get("created_at", "")), reverse=True)
    else:
        public.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    data = []
    for x in public[:100]:
        data.append({"id": x.get("id"), "title": x.get("title", ""), "category": x.get("category", "سایر"), "price": x.get("price", "توافقی"), "views": int(x.get("views", 0) or 0), "featured": featured_active(x), "created_at": x.get("created_at", "")})
    return {"status": "ok", "count": len(data), "listings": data}


@app.route("/health")
@app.route("/api/health")
def api_health():
    return {"status": "ok", "app": "kala-mod", "time": iso_now(), "listings": len(listings), "users": len(users), "supabase_configured": SUPABASE_ENABLED, "supabase_last_error": SUPABASE_LAST_ERROR or None}


@app.errorhandler(400)
def bad_request(err):
    return page("درخواست نامعتبر", f"<div class='card center'><h1>درخواست نامعتبر</h1><p>{getattr(err, 'description', 'اطلاعات ارسال‌شده معتبر نیست.')}</p><a class='btn blue' href='{url_for("home")}'>بازگشت به خانه</a></div>", user=current_user()), 400


@app.errorhandler(404)
def not_found(_):
    return page("صفحه پیدا نشد", "<div class='card center'><h1>۴۰۴</h1><p>صفحه‌ای که می‌خواهی پیدا نشد.</p><a class='btn blue' href='{{url_for(\"home\")}}'>بازگشت به خانه</a></div>", user=current_user()), 404


@app.errorhandler(500)
def server_error(_):
    return page("خطای داخلی", "<div class='card center'><h1>خطای داخلی</h1><p>یک خطای موقت در برنامه رخ داد.</p><a class='btn blue' href='{{url_for(\"home\")}}'>بازگشت به خانه</a></div>", user=current_user()), 500


@app.errorhandler(413)
def too_large(_):
    return "حجم مجموع فایل‌های ارسالی بیشتر از ۸۰ مگابایت است. تصاویر را کم‌حجم‌تر انتخاب کن.", 413



# ===== مرحله نهایی: امنیت، قوانین، PWA و آماده‌سازی انتشار =====
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=80 * 1024 * 1024,
)

_LOGIN_ATTEMPTS = {}
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 8


def login_rate_limited(ip):
    now = datetime.now(timezone.utc).timestamp()
    row = _LOGIN_ATTEMPTS.get(ip, [])
    row = [t for t in row if now - t < LOGIN_WINDOW_SECONDS]
    _LOGIN_ATTEMPTS[ip] = row
    return len(row) >= LOGIN_MAX_ATTEMPTS


def record_login_failure(ip):
    now = datetime.now(timezone.utc).timestamp()
    row = _LOGIN_ATTEMPTS.get(ip, [])
    row = [t for t in row if now - t < LOGIN_WINDOW_SECONDS]
    row.append(now)
    _LOGIN_ATTEMPTS[ip] = row


def clear_login_failures(ip):
    _LOGIN_ATTEMPTS.pop(ip, None)


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(self)")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    private_endpoints = {"login", "register", "settings", "change_password", "profile", "edit_profile", "inbox", "chat", "payment_order_page", "submit_payment_receipt", "my_payments", "payment_receipt_file", "admin_payments", "admin_payment_action", "admin_panel"}
    if request.endpoint in private_endpoints or request.path.startswith("/admin/"):
        response.headers["Cache-Control"] = "no-store, private"
    return response


@app.route("/.well-known/assetlinks.json")
def asset_links():
    """Digital Asset Links for the signed Kala Mod Android TWA package."""
    links = [{
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {
            "namespace": "android_app",
            "package_name": "uk.onbelmo.kala_mod_2354.twa",
            "sha256_cert_fingerprints": [
                "0F:80:E6:86:F2:59:D5:90:4A:BF:9C:AD:AD:13:30:A6:4D:12:82:3E:BE:AA:82:80:43:23:6F:A5:52:72:1A:4B"
            ]
        }
    }]
    return app.response_class(
        response=json.dumps(links, ensure_ascii=False),
        mimetype="application/json",
        headers={"Cache-Control": "public, max-age=3600"}
    )


@app.route("/manifest.webmanifest")
def manifest():
    """Install metadata for the Kala Mod progressive web app."""
    return app.response_class(
        response=json.dumps({
            "id": "/",
            "name": "کالا مود",
            "short_name": "کالا مود",
            "description": "بازار آنلاین خرید و فروش کالا؛ ثبت آگهی و پیدا کردن محصولات",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "background_color": "#FFFFFF",
            "theme_color": "#7956c8",
            "lang": "fa",
            "dir": "rtl",
            "icons": [
                {
                    "src": "/static/kalamod-icon-192(1)-2.png",
                    "sizes": "192x192",
                    "type": "image/png",
                    "purpose": "any"
                },
                {
                    "src": "/static/kalamod-icon-512(1)-2.png",
                    "sizes": "512x512",
                    "type": "image/png",
                    "purpose": "any"
                }
            ]
        }, ensure_ascii=False),
        mimetype="application/manifest+json",
        headers={"Cache-Control": "no-cache"}
    )


@app.route("/service-worker.js")
def service_worker():
    # Never cache account pages, listings, chats, payment forms, receipts, or API data.
    # The worker only provides a generic offline message for failed page navigations.
    js = r'''const OFFLINE_HTML = `<!doctype html>
<html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>عدم اتصال - کالا مود</title><body style="font-family:system-ui,sans-serif;background:#f7f4fc;color:#302044;display:grid;place-items:center;min-height:90vh;margin:0;padding:20px;text-align:center">
<main><h2>اتصال اینترنت برقرار نیست</h2><p>برای مشاهده و استفاده از کالا مود، اینترنت را وصل کن و دوباره تلاش کن.</p><a href="/" style="color:#7956c8">تلاش دوباره</a></main></body></html>`;
self.addEventListener('install', event => { event.waitUntil(self.skipWaiting()); });
self.addEventListener('activate', event => { event.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (request.mode !== 'navigate') return;
  event.respondWith(fetch(request).catch(() => new Response(OFFLINE_HTML, {
    status: 503,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
  })));
});'''
    return app.response_class(
        js,
        mimetype="application/javascript",
        headers={
            "Cache-Control": "no-cache",
            "Service-Worker-Allowed": "/",
            "X-Content-Type-Options": "nosniff"
        }
    )


@app.route("/privacy")
def privacy():
    body = """<div class='card'><h1>🔒 حریم خصوصی</h1><p>کالا مود اطلاعاتی را که برای ایجاد حساب، ثبت آگهی، علاقه‌مندی، گفتگو، گزارش و پشتیبانی لازم است در داده‌های برنامه نگهداری می‌کند.</p><p>اطلاعات حساب و محتوای آگهی فقط برای عملکرد سرویس استفاده می‌شود و مدیر برنامه برای رسیدگی به گزارش‌ها و پشتیبانی به داده‌های لازم دسترسی دارد.</p><p>برای حذف حساب می‌توانی از بخش تنظیمات استفاده کنی.</p></div><div class='card'><a class='btn blue' href='{{url_for("home")}}'>بازگشت به خانه</a></div>"""
    return page("حریم خصوصی", body)


@app.route("/terms")
def terms():
    body = """<div class='card'><h1>📜 قوانین استفاده</h1><ul><li>ثبت آگهی باید با اطلاعات واقعی و مرتبط با کالا باشد.</li><li>محتوای توهین‌آمیز، کلاهبرداری، محتوای غیرقانونی و آگهی‌های خلاف قوانین مجاز نیست.</li><li>کاربران باید از اطلاعات شخصی دیگران سوءاستفاده نکنند.</li><li>آگهی‌های گزارش‌شده ممکن است توسط مدیر بررسی و در صورت نیاز غیرفعال شوند.</li><li>کالا مود برای امنیت کاربران، حق حذف یا محدودکردن محتوای خلاف قوانین را دارد.</li></ul></div><div class='card'><a class='btn blue' href='{{url_for("home")}}'>بازگشت به خانه</a></div>"""
    return page("قوانین استفاده", body)


@app.route("/about")
def about():
    body = """<div class='card center'><h1>کالا مود</h1><p>بازار آنلاین خرید و فروش کالا</p><p class='small'>نسخه آزمایشی محلی — آماده تکمیل برای انتشار</p><div class='actions' style='justify-content:center'><a class='btn light' href='{{url_for("privacy")}}'>حریم خصوصی</a><a class='btn light' href='{{url_for("terms")}}'>قوانین</a><a class='btn blue' href='{{url_for("support")}}'>پشتیبانی</a></div></div>"""
    return page("درباره کالا مود", body)

if __name__ == "__main__":
    print("=" * 55)
    print("کالا مود - نسخه کامل در حال اجراست")
    print("آدرس: http://127.0.0.1:5000")
    print("مدیر: admin (در صورت تنظیم KALAMOD_ADMIN_PASSWORD)")
    print("ویژگی‌ها: جستجوی پیشرفته | ویژه | نردبان | بازدید | گزارش | اعلان | مدیریت")
    print("=" * 55)
    app.run(host="0.0.0.0", port=5000, debug=False)
