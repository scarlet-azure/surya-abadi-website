import os
import re
import uuid
import hmac
import time
import math
import secrets
from io import BytesIO
from functools import wraps
from urllib.parse import urlparse, quote

from flask import current_app, request, redirect, url_for, session
from werkzeug.utils import secure_filename

from extensions import db, logger
from models import AdminUser, RateLimitEntry, AuditLog

try:
    from PIL import Image, ImageOps, ImageEnhance, ImageDraw, ImageFont
    Image.MAX_IMAGE_PIXELS = 40_000_000  # Anti-decompression bomb limit (~40 MP)
except ImportError:
    Image = None
    ImageOps = None
    ImageEnhance = None
    ImageDraw = None
    ImageFont = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROTECTED_GALLERY_DIR = os.path.join(BASE_DIR, 'protected', 'gallery')
PROTECTED_THUMBS_DIR = os.path.join(PROTECTED_GALLERY_DIR, 'thumbs')

ALLOWED_IMAGE_EXT = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
MAX_FILE_SIZE_STANDARD = 5 * 1024 * 1024           # 5 MB
MAX_FILE_SIZE_GALLERY = 15 * 1024 * 1024           # 15 MB
MAX_FILE_SIZE_PDF = 15 * 1024 * 1024               # 15 MB
MAX_EDITOR_BASE64_BYTES = 10 * 1024 * 1024         # 10 MB

DANGEROUS_UPLOAD_PATTERNS = (
    b'<?php',
    b'<script',
    b'<!doctype html',
    b'<html',
    b'<svg',
    b'javascript:',
)

EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$')
GA_ID_RE = re.compile(r'^(G-[A-Z0-9]{4,20}|AW-[0-9]{6,20}|UA-[0-9]{4,12}-[0-9]{1,4})$')
ADS_CONV_RE = re.compile(r'^AW-[0-9]{6,20}/[A-Za-z0-9_\-]{6,40}$')
META_PIXEL_RE = re.compile(r'^[0-9]{10,25}$')
ICON_RE = re.compile(r'^bi-[a-z0-9\-]{1,60}$')
SLUG_RE = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')


# ---------------------------------------------------------------------------
# CSRF & Rate Limiting
# ---------------------------------------------------------------------------

def get_csrf_token() -> str:
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_hex(32)
        session['_csrf_token'] = token
    return token


def validate_csrf() -> bool:
    expected = session.get('_csrf_token')
    provided = request.form.get('csrf_token') or request.headers.get('X-CSRFToken') or ''
    if not expected or not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


def get_client_ip() -> str:
    return (request.remote_addr or 'unknown')[:100]


def is_rate_limited(scope: str, key: str, max_attempts: int, window_seconds: int) -> bool:
    cutoff = time.time() - window_seconds
    try:
        RateLimitEntry.query.filter(
            RateLimitEntry.scope == scope,
            RateLimitEntry.created_at < cutoff
        ).delete(synchronize_session=False)
        count = RateLimitEntry.query.filter(
            RateLimitEntry.scope == scope,
            RateLimitEntry.key == key,
            RateLimitEntry.created_at >= cutoff
        ).count()
        db.session.commit()
        return count >= max_attempts
    except Exception as exc:
        db.session.rollback()
        logger.error("Rate limit check error: %s", exc)
        return False


def record_rate_limit_hit(scope: str, key: str) -> None:
    try:
        db.session.add(RateLimitEntry(scope=scope, key=key, created_at=time.time()))
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        logger.error("Rate limit record error: %s", exc)


def clear_rate_limit(scope: str, key: str) -> None:
    try:
        RateLimitEntry.query.filter_by(scope=scope, key=key).delete(synchronize_session=False)
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        logger.error("Rate limit clear error: %s", exc)


# ---------------------------------------------------------------------------
# Auth Decorator
# ---------------------------------------------------------------------------

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        admin_id = session.get('admin_id')
        if not admin_id:
            return redirect(url_for('admin_login', next=request.path))
        user = db.session.get(AdminUser, admin_id)
        if not user:
            session.clear()
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Input Validation & Sanitization
# ---------------------------------------------------------------------------

def parse_int(value, default: int = 0, min_val: int = 0, max_val: int = 999999) -> int:
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(min_val, min(max_val, parsed))


def clean_text(value, max_len: int = 500) -> str:
    text = (value or '').strip()
    return text[:max_len] if len(text) > max_len else text


def strip_header_crlf(value: str) -> str:
    return re.sub(r'[\r\n]+', ' ', (value or '')).strip()


def is_valid_email(email: str) -> bool:
    if not email or len(email) > 200 or '\r' in email or '\n' in email:
        return False
    return bool(EMAIL_RE.match(email))


def sanitize_whatsapp(val: str) -> str:
    return re.sub(r'\D+', '', (val or ''))[:20]


def sanitize_phone_href(val: str) -> str:
    return re.sub(r'[^\d+]', '', (val or ''))[:25]


def sanitize_ga_id(val: str) -> str:
    v = (val or '').strip()
    return v if (v and GA_ID_RE.match(v)) else ''


def sanitize_ads_conv(val: str) -> str:
    v = (val or '').strip()
    return v if (v and ADS_CONV_RE.match(v)) else ''


def sanitize_meta_pixel(val: str) -> str:
    v = (val or '').strip()
    return v if (v and META_PIXEL_RE.match(v)) else ''


def log_admin_audit(action: str, target: str = '', username: str = '') -> None:
    """Persist an admin security/content audit trail event."""
    try:
        actor = username or session.get('admin_username') or 'system'
        db.session.add(AuditLog(
            username=actor[:100],
            action=action[:100],
            target=(target or '')[:250],
            ip_address=get_client_ip(),
        ))
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        logger.warning("Failed to write audit log: %s", exc)


def sanitize_icon(val: str, default: str = '') -> str:
    v = (val or '').strip()
    return v if (v and ICON_RE.match(v)) else default


def sanitize_slug(val: str) -> str:
    s = (val or '').strip().lower()
    s = re.sub(r'[^a-z0-9\-]+', '-', s)
    s = re.sub(r'-{2,}', '-', s).strip('-')
    if not s or len(s) > 100 or not SLUG_RE.match(s):
        return ''
    return s


def csv_safe_cell(val) -> str:
    """Prevent CSV formula injection (Excel/Sheets) by neutralizing leading =,+,-,@."""
    text = str(val if val is not None else '')
    if text and text[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + text
    return text


def send_telegram_alert(message_text: str) -> bool:
    """Optional instant Telegram notification for new leads if configured in .env."""
    bot_token = (os.environ.get('TELEGRAM_BOT_TOKEN') or '').strip()
    chat_id = (os.environ.get('TELEGRAM_CHAT_ID') or '').strip()
    if not bot_token or not chat_id:
        return False
    try:
        import requests
        resp = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            json={'chat_id': chat_id, 'text': message_text[:4000]},
            timeout=6,
        )
        return resp.ok
    except Exception as exc:
        logger.warning("Telegram notification failed: %s", exc)
        return False


def verify_turnstile_token(token: str, remote_ip: str = '', expected_action: str = ''):
    """
    Canonical server-side Cloudflare Turnstile verification.
    Returns (ok: bool, http_status: int, error_message: str).
    """
    secret = (os.environ.get('TURNSTILE_SECRET_KEY') or '').strip()
    if not secret:
        logger.error("TURNSTILE_SECRET_KEY is not configured in environment.")
        return False, 503, 'Layanan verifikasi keamanan sedang dalam pemeliharaan. Silakan hubungi kami via WhatsApp.'

    clean_token = (token or '').strip()
    if not clean_token:
        return False, 400, 'Harap selesaikan verifikasi keamanan Captcha terlebih dahulu.'

    import requests
    try:
        resp = requests.post(
            'https://challenges.cloudflare.com/turnstile/v0/siteverify',
            data={
                'secret': secret,
                'response': clean_token,
                'remoteip': remote_ip,
                'idempotency_key': str(uuid.uuid4()),
            },
            timeout=10,
        )
        resp.raise_for_status()
        result = resp.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error("Turnstile siteverify request failed: %s", exc)
        return False, 502, 'Gagal memverifikasi Captcha. Silakan coba beberapa saat lagi.'

    if result.get('success') is not True:
        logger.warning("Turnstile rejected from %s: %s", remote_ip, result.get('error-codes'))
        return False, 400, 'Validasi keamanan Captcha gagal. Silakan muat ulang halaman.'

    # Action binding: ensure token was issued for this specific form when action is returned
    returned_action = (result.get('action') or '').strip()
    if expected_action and returned_action and returned_action != expected_action:
        logger.warning("Turnstile action mismatch from %s: expected=%s got=%s", remote_ip, expected_action, returned_action)
        return False, 400, 'Token verifikasi tidak sesuai konteks formulir. Silakan coba lagi.'

    # Hostname binding (optional strict allowlist via TURNSTILE_ALLOWED_HOSTNAMES)
    allowed_hosts_env = (os.environ.get('TURNSTILE_ALLOWED_HOSTNAMES') or '').strip()
    returned_host = (result.get('hostname') or '').strip().lower()
    if allowed_hosts_env and returned_host:
        allowed_hosts = {h.strip().lower() for h in allowed_hosts_env.split(',') if h.strip()}
        if returned_host not in allowed_hosts:
            logger.warning("Turnstile hostname mismatch from %s: got=%s", remote_ip, returned_host)
            return False, 400, 'Domain verifikasi tidak valid.'

    return True, 200, ''


def sanitize_url(url: str, allow_relative: bool = False) -> str:
    u = (url or '').strip().strip('"').strip("'")
    if not u or any(ord(ch) < 32 for ch in u):
        return ''
    if allow_relative:
        if u.startswith('#') and len(u) > 1:
            return u
        if u.startswith('/') and not u.startswith('//'):
            return u
    parsed = urlparse(u)
    if parsed.scheme.lower() in ('http', 'https') and parsed.netloc:
        return u
    return ''


def normalize_maps_url(url: str) -> str:
    raw = (url or '').strip()
    if not raw:
        return ''

    iframe_match = re.search(r'src=["\']([^"\']+)["\']', raw, flags=re.IGNORECASE)
    if iframe_match:
        raw = iframe_match.group(1).strip()

    raw = raw.strip().strip('"').strip("'").rstrip('>')
    if not raw or any(ord(ch) < 32 for ch in raw):
        return ''

    parsed = urlparse(raw)
    host = (parsed.hostname or '').lower()
    if parsed.scheme.lower() != 'https' or host not in ('www.google.com', 'maps.google.com', 'google.com'):
        return ''

    if '/maps/embed' in parsed.path or 'output=embed' in (parsed.query or ''):
        return raw

    place_match = re.search(r'google\.com/maps/place/([^/@?]+)', raw)
    if place_match:
        place_q = quote(place_match.group(1), safe='+%')
        return f'https://maps.google.com/maps?q={place_q}&output=embed'

    return ''


def is_safe_admin_next_url(next_url: str) -> bool:
    if not next_url or '\\' in next_url or any(ord(ch) < 32 for ch in next_url):
        return False
    parsed = urlparse(next_url)
    return (
        not parsed.scheme
        and not parsed.netloc
        and next_url.startswith('/admin')
        and not next_url.startswith('//')
    )


def validate_crop_coords(coords: str):
    if not coords or len(coords) > 160:
        return None
    parts = [p.strip() for p in coords.split(',')]
    if len(parts) != 4:
        return None
    try:
        x, y, w, h = [float(p) for p in parts]
    except ValueError:
        return None
    if not all(math.isfinite(v) for v in (x, y, w, h)):
        return None
    if not (0.0 <= x <= 100.0 and 0.0 <= y <= 100.0 and 1.0 <= w <= 100.0 and 1.0 <= h <= 100.0):
        return None
    return f"{x:.4f},{y:.4f},{w:.4f},{h:.4f}"


def parse_crop_coords(coords: str):
    validated = validate_crop_coords(coords)
    if not validated:
        return None
    x, y, w, h = [float(p) for p in validated.split(',')]
    return {'x': x, 'y': y, 'w': w, 'h': h}


def gallery_view_url(image_path: str) -> str:
    if not image_path:
        return ''
    if image_path.startswith('/protected/gallery/'):
        filename = secure_filename(image_path.split('/')[-1])
        file_id = os.path.splitext(filename)[0]
        if file_id:
            return f"/assets/secure/view/{file_id}"
    return image_path


def validate_password_strength(password: str):
    if len(password) < 10:
        return 'Password minimal 10 karakter.'
    if not re.search(r'[A-Z]', password):
        return 'Password harus mengandung minimal 1 huruf besar.'
    if not re.search(r'[a-z]', password):
        return 'Password harus mengandung minimal 1 huruf kecil.'
    if not re.search(r'[0-9]', password):
        return 'Password harus mengandung minimal 1 angka.'
    if not re.search(r'[^A-Za-z0-9]', password):
        return 'Password harus mengandung minimal 1 karakter simbol (misal: @, #, !, $).'
    return None


# ---------------------------------------------------------------------------
# File Upload Validation, Scanning & Safe Deletion
# ---------------------------------------------------------------------------

def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_IMAGE_EXT


def _detect_image_magic(data: bytes):
    if len(data) < 12:
        return None
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'png'
    if data.startswith(b'\xff\xd8\xff'):
        return 'jpeg'
    if data[:6] in (b'GIF87a', b'GIF89a'):
        return 'gif'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'webp'
    return None


def _contains_suspicious_payload(data: bytes) -> bool:
    if data.startswith((b'MZ', b'\x7fELF', b'#!', b'\xca\xfe\xba\xbe', b'PK\x03\x04')):
        return True
    head_tail = (data[:8192] + data[-4096:]).lower()
    return any(sig in head_tail for sig in DANGEROUS_UPLOAD_PATTERNS)


def _is_path_within(base_dir: str, candidate_path: str) -> bool:
    real_base = os.path.realpath(base_dir)
    real_cand = os.path.realpath(candidate_path)
    return os.path.commonpath([real_base, real_cand]) == real_base


def enhance_product_image(img):
    """Gentle auto-enhance for smartphone product photos (autocontrast, vibrancy, sharpness)."""
    if ImageOps is None or ImageEnhance is None:
        return img
    work = img.convert('RGB') if img.mode != 'RGB' else img
    work = ImageOps.autocontrast(work, cutoff=1)
    work = ImageEnhance.Contrast(work).enhance(1.06)
    work = ImageEnhance.Color(work).enhance(1.10)
    work = ImageEnhance.Sharpness(work).enhance(1.18)
    return work


def apply_text_watermark(img, text: str = 'Surya Abadi Printing'):
    """Apply a subtle semi-transparent corner watermark onto a product image."""
    if Image is None or ImageDraw is None or ImageFont is None:
        return img
    base = img.convert('RGBA')
    overlay = Image.new('RGBA', base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    font_size = max(16, int(min(base.width, base.height) * 0.032))
    try:
        font = ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf', font_size)
    except Exception:
        try:
            font = ImageFont.load_default(size=font_size)
        except TypeError:
            font = ImageFont.load_default()

    bbox = draw.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    pad = max(14, int(min(base.width, base.height) * 0.025))
    x = max(pad, base.width - tw - pad)
    y = max(pad, base.height - th - pad)

    # Soft shadow + semi-transparent white text
    draw.text((x + 2, y + 2), text, font=font, fill=(0, 0, 0, 125))
    draw.text((x, y), text, font=font, fill=(255, 255, 255, 185))
    combined = Image.alpha_composite(base, overlay)
    return combined.convert('RGB')


def save_file(file, subfolder: str = 'general', auto_enhance: bool = False, watermark_text: str = ''):
    if not file or not file.filename or not allowed_file(file.filename):
        return None

    safe_subfolder = secure_filename(subfolder) or 'general'
    max_bytes = MAX_FILE_SIZE_GALLERY if safe_subfolder == 'gallery' else MAX_FILE_SIZE_STANDARD

    file.stream.seek(0)
    raw = file.stream.read(max_bytes + 1)
    if not raw or len(raw) > max_bytes:
        logger.warning("Rejected upload (%s): empty or exceeds %d bytes", file.filename, max_bytes)
        return None

    detected_fmt = _detect_image_magic(raw)
    if not detected_fmt:
        logger.warning("Rejected upload (%s): invalid image magic bytes", file.filename)
        return None

    if _contains_suspicious_payload(raw):
        logger.warning("Rejected upload (%s): suspicious executable/script signature", file.filename)
        return None

    if Image is None:
        logger.error("Pillow (PIL) is not available; cannot process image uploads.")
        return None

    try:
        with Image.open(BytesIO(raw)) as verify_img:
            verify_img.verify()
    except Exception as exc:
        logger.warning("Rejected upload (%s): Pillow verify failed: %s", file.filename, exc)
        return None

    try:
        with Image.open(BytesIO(raw)) as img:
            if ImageOps is not None:
                try:
                    img = ImageOps.exif_transpose(img)
                except Exception:
                    pass

            if safe_subfolder == 'gallery':
                os.makedirs(PROTECTED_GALLERY_DIR, exist_ok=True)
                filename = f"{uuid.uuid4().hex}.webp"
                filepath = os.path.join(PROTECTED_GALLERY_DIR, filename)

                if img.mode not in ('RGB', 'RGBA'):
                    img = img.convert('RGB')
                elif img.mode == 'RGBA':
                    bg = Image.new('RGB', img.size, (255, 255, 255))
                    bg.paste(img, mask=img.split()[3])
                    img = bg

                max_size = 3000
                if img.width > max_size or img.height > max_size:
                    img.thumbnail((max_size, max_size), Image.Resampling.LANCZOS)

                if auto_enhance:
                    img = enhance_product_image(img)
                if watermark_text:
                    img = apply_text_watermark(img, watermark_text)

                img.save(filepath, format='WEBP', quality=90, method=6, optimize=True)
                generate_gallery_thumbnail(filepath)
                return f"/protected/gallery/{filename}"

            upload_root = current_app.config['UPLOAD_FOLDER']
            folder = os.path.join(upload_root, safe_subfolder)
            os.makedirs(folder, exist_ok=True)

            max_dim = 2400 if safe_subfolder in ('banners', 'og') else 1600
            if img.width > max_dim or img.height > max_dim:
                img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)

            if detected_fmt == 'png':
                out_ext, pil_fmt = 'png', 'PNG'
                if img.mode not in ('RGB', 'RGBA', 'L', 'LA'):
                    img = img.convert('RGBA')
            elif detected_fmt == 'webp':
                out_ext, pil_fmt = 'webp', 'WEBP'
                if img.mode not in ('RGB', 'RGBA'):
                    img = img.convert('RGBA')
            elif detected_fmt == 'gif':
                out_ext, pil_fmt = 'png', 'PNG'
                img = img.convert('RGBA')
            else:
                out_ext, pil_fmt = 'jpg', 'JPEG'
                if img.mode != 'RGB':
                    img = img.convert('RGB')

            filename = f"{uuid.uuid4().hex}.{out_ext}"
            filepath = os.path.join(folder, filename)

            save_kwargs = {'optimize': True}
            if pil_fmt in ('JPEG', 'WEBP'):
                save_kwargs['quality'] = 88
            img.save(filepath, format=pil_fmt, **save_kwargs)
            return f"/static/uploads/{safe_subfolder}/{filename}"

    except Exception as exc:
        logger.error("Failed to process uploaded image (%s): %s", file.filename, exc)
        return None


def generate_gallery_thumbnail(source_filepath: str, max_dim: int = 640):
    """Generate a lightweight 640px WebP thumbnail for fast mobile gallery loading."""
    if Image is None or not os.path.isfile(source_filepath):
        return None
    try:
        os.makedirs(PROTECTED_THUMBS_DIR, exist_ok=True)
        base_id = os.path.splitext(os.path.basename(source_filepath))[0]
        thumb_path = os.path.join(PROTECTED_THUMBS_DIR, f"{base_id}.webp")
        if not _is_path_within(PROTECTED_THUMBS_DIR, thumb_path):
            return None
        with Image.open(source_filepath) as img:
            thumb = img.copy()
            if thumb.mode != 'RGB':
                thumb = thumb.convert('RGB')
            thumb.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
            thumb.save(thumb_path, format='WEBP', quality=80, method=4, optimize=True)
        return thumb_path
    except Exception as exc:
        logger.warning("Failed to generate thumbnail for %s: %s", source_filepath, exc)
        return None


def save_pdf_file(file, subfolder: str = 'docs'):
    """Validate and save a PDF file (e.g. Company Profile) with magic-byte & size checks."""
    if not file or not file.filename or not file.filename.lower().endswith('.pdf'):
        return None
    file.stream.seek(0)
    raw = file.stream.read(MAX_FILE_SIZE_PDF + 1)
    if not raw or len(raw) > MAX_FILE_SIZE_PDF:
        return None
    if not raw.startswith(b'%PDF-'):
        logger.warning("Rejected PDF upload (%s): invalid magic bytes", file.filename)
        return None
    # Reject embedded JavaScript actions inside PDF
    if b'/JavaScript' in raw or b'/JS ' in raw or b'<script' in raw.lower():
        logger.warning("Rejected PDF upload (%s): contains active script objects", file.filename)
        return None

    safe_sub = secure_filename(subfolder) or 'docs'
    upload_root = current_app.config['UPLOAD_FOLDER']
    folder = os.path.join(upload_root, safe_sub)
    os.makedirs(folder, exist_ok=True)
    filename = f"company-profile-{uuid.uuid4().hex[:12]}.pdf"
    filepath = os.path.join(folder, filename)
    with open(filepath, 'wb') as f:
        f.write(raw)
    return f"/static/uploads/{safe_sub}/{filename}"


def delete_file(path: str):
    if not path:
        return

    full = None
    allowed_root = None

    if path.startswith('/assets/secure/view/'):
        file_id = secure_filename(path.split('/')[-1])
        if file_id:
            allowed_root = PROTECTED_GALLERY_DIR
            full = os.path.join(PROTECTED_GALLERY_DIR, f"{file_id}.webp")
    elif path.startswith('/protected/gallery/'):
        filename = secure_filename(path.split('/')[-1])
        if filename:
            allowed_root = PROTECTED_GALLERY_DIR
            full = os.path.join(PROTECTED_GALLERY_DIR, filename)
    elif path.startswith('/static/uploads/'):
        allowed_root = os.path.join(BASE_DIR, 'static', 'uploads')
        try:
            allowed_root = current_app.config.get('UPLOAD_FOLDER', allowed_root)
        except RuntimeError:
            pass
        full = os.path.join(BASE_DIR, path.lstrip('/'))
    else:
        return

    if not full or not allowed_root or not _is_path_within(allowed_root, full):
        logger.warning("Blocked unsafe file deletion attempt: %s", path)
        return

    if os.path.isfile(full):
        try:
            os.remove(full)
        except OSError as exc:
            logger.error("Gagal menghapus file fisik %s: %s", path, exc)

    # Also remove matching gallery thumbnail if present
    if allowed_root == PROTECTED_GALLERY_DIR:
        base_id = os.path.splitext(os.path.basename(full))[0]
        thumb_path = os.path.join(PROTECTED_THUMBS_DIR, f"{base_id}.webp")
        if _is_path_within(PROTECTED_THUMBS_DIR, thumb_path) and os.path.isfile(thumb_path):
            try:
                os.remove(thumb_path)
            except OSError:
                pass


def apply_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')

    is_admin = request.path.startswith('/admin')
    if is_admin:
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        response.headers['Pragma'] = 'no-cache'
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://scaleflex.cloudimg.io; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
            "font-src 'self' data: https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
            "img-src 'self' data: blob:; "
            "connect-src 'self' https://scaleflex.cloudimg.io; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none';"
        )
        response.headers['Content-Security-Policy'] = csp
    elif request.path.startswith('/static/uploads/') and request.path.lower().endswith('.svg'):
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    else:
        response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://challenges.cloudflare.com https://www.googletagmanager.com https://www.google-analytics.com https://googleads.g.doubleclick.net https://connect.facebook.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
            "font-src 'self' data: https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
            "img-src 'self' data: https://www.google-analytics.com https://www.googletagmanager.com https://www.google.com https://googleads.g.doubleclick.net https://www.facebook.com; "
            "frame-src 'self' https://www.google.com https://maps.google.com https://challenges.cloudflare.com; "
            "connect-src 'self' https://challenges.cloudflare.com https://www.google-analytics.com https://region1.google-analytics.com https://www.googletagmanager.com https://www.facebook.com; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'self';"
        )
        response.headers.setdefault('Content-Security-Policy', csp)

    if request.is_secure:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')

    return response
