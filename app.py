import os
import secrets
import logging
from datetime import datetime, timedelta

from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=os.environ.get('LOG_LEVEL', 'INFO').upper(),
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)

from extensions import db, logger, AdaptiveSecureCookieSessionInterface  # noqa: E402
from models import (  # noqa: E402, F401
    AdminUser, RateLimitEntry, SiteSetting, Banner, Service,
    GalleryItem, ClientLogo, WhyChooseUs, LandingPage, LeadInquiry,
    FaqItem, Testimonial, AuditLog,
    get_settings, seed_data, ensure_schema_migrations
)
from security import (  # noqa: E402, F401
    BASE_DIR, PROTECTED_GALLERY_DIR, PROTECTED_THUMBS_DIR,
    get_csrf_token, validate_csrf, get_client_ip,
    normalize_maps_url, sanitize_url, sanitize_ga_id, sanitize_icon,
    sanitize_ads_conv, sanitize_meta_pixel,
    sanitize_phone_href, sanitize_slug, csv_safe_cell,
    validate_crop_coords, parse_crop_coords,
    parse_int, validate_password_strength, gallery_view_url,
    _detect_image_magic, _contains_suspicious_payload,
    save_file, save_pdf_file, delete_file, generate_gallery_thumbnail,
    enhance_product_image, apply_text_watermark, log_admin_audit,
    apply_security_headers,
)
from routes_public import register_public_routes  # noqa: E402
from routes_admin import register_admin_routes  # noqa: E402


def _load_or_create_secret_key(instance_path: str) -> str:
    env_key = (os.environ.get('SECRET_KEY') or '').strip()
    if len(env_key) >= 32:
        return env_key
    if env_key:
        logger.warning("SECRET_KEY in environment is shorter than 32 characters; please replace with a strong secret.")
        return env_key

    secret_file = os.path.join(instance_path, '.secret_key')
    if os.path.exists(secret_file):
        try:
            with open(secret_file, 'r', encoding='utf-8') as f:
                saved = f.read().strip()
                if len(saved) >= 32:
                    return saved
        except OSError as exc:
            logger.error("Failed to read instance/.secret_key: %s", exc)

    generated = secrets.token_hex(32)
    try:
        fd = os.open(secret_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(generated)
        logger.warning("SECRET_KEY env var not set; generated fallback key in instance/.secret_key.")
    except OSError as exc:
        logger.error("Could not persist fallback secret key: %s", exc)
    return generated


app = Flask(__name__)
app.session_interface = AdaptiveSecureCookieSessionInterface()
os.makedirs(app.instance_path, exist_ok=True)

TRUST_PROXY_COUNT = int(os.environ.get('TRUST_PROXY_COUNT', '1') or '0')
if TRUST_PROXY_COUNT > 0:
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=TRUST_PROXY_COUNT,
        x_proto=TRUST_PROXY_COUNT,
        x_host=TRUST_PROXY_COUNT,
    )

COOKIE_SECURE_ENV = os.environ.get('COOKIE_SECURE', '').strip().lower()
app.config.update(
    SECRET_KEY=_load_or_create_secret_key(app.instance_path),
    SQLALCHEMY_DATABASE_URI=os.environ.get('DATABASE_URL') or ('sqlite:///' + os.path.join(app.instance_path, 'surya_abadi.db')),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    MAX_CONTENT_LENGTH=25 * 1024 * 1024,
    UPLOAD_FOLDER=os.path.join(BASE_DIR, 'static', 'uploads'),
    TEMPLATES_AUTO_RELOAD=os.environ.get('TEMPLATES_AUTO_RELOAD', 'false').lower() == 'true',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=(COOKIE_SECURE_ENV in ('1', 'true', 'yes')),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
    TURNSTILE_SITE_KEY=os.environ.get('TURNSTILE_SITE_KEY', '0x4AAAAAAD0LM9HHwL8_4Afh'),
    BASE_URL=os.environ.get('BASE_URL', 'https://suryaabadiprinting.com').rstrip('/'),
)

db.init_app(app)
with app.app_context():
    try:
        db.create_all()
        ensure_schema_migrations()
    except Exception as exc:
        logger.warning("Initial db.create_all() skipped or failed: %s", exc)


# ---------------------------------------------------------------------------
# Request Hooks & Template Context
# ---------------------------------------------------------------------------

@app.before_request
def enforce_admin_csrf():
    if request.path.startswith('/admin') and request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        if not validate_csrf():
            logger.warning("CSRF validation failed on %s from %s", request.path, get_client_ip())
            flash('Sesi formulir tidak valid atau kedaluwarsa. Silakan muat ulang halaman dan coba lagi.', 'danger')
            if request.path == '/admin/login':
                return render_template('admin/login.html'), 400
            return abort(400)


app.after_request(apply_security_headers)


@app.context_processor
def inject_template_globals():
    now_year = datetime.now().year
    new_leads_count = 0
    if 'admin_id' in session:
        try:
            new_leads_count = LeadInquiry.query.filter_by(status='baru').count()
        except Exception:
            new_leads_count = 0
    return {
        'csrf_token': get_csrf_token,
        'current_year': now_year,
        'years_experience': max(1, now_year - 1987),
        'gallery_view_url': gallery_view_url,
        'parse_crop_coords': parse_crop_coords,
        'phone_href': sanitize_phone_href,
        'turnstile_site_key': app.config['TURNSTILE_SITE_KEY'],
        'new_leads_count': new_leads_count,
    }


# ---------------------------------------------------------------------------
# Register Routes & Error Handlers
# ---------------------------------------------------------------------------

register_public_routes(app)
register_admin_routes(app)


def _safe_error_settings():
    try:
        return get_settings()
    except Exception:
        return None


@app.errorhandler(400)
def handle_400(_error):
    if request.path.startswith(('/kirim-pesan', '/minta-penawaran')) and request.method == 'POST':
        return jsonify({'status': 'error', 'message': 'Permintaan tidak valid.'}), 400
    return render_template('error.html', s=_safe_error_settings(), code=400, title='Permintaan Tidak Valid',
                           message='Permintaan tidak dapat diproses. Silakan muat ulang halaman dan coba lagi.'), 400


@app.errorhandler(403)
def handle_403(_error):
    return render_template('error.html', s=_safe_error_settings(), code=403, title='Akses Ditolak',
                           message='Anda tidak memiliki izin untuk mengakses sumber daya ini.'), 403


@app.errorhandler(404)
def handle_404(_error):
    return render_template('error.html', s=_safe_error_settings(), code=404, title='Halaman Tidak Ditemukan',
                           message='Halaman yang Anda cari tidak tersedia atau telah dipindahkan.'), 404


@app.errorhandler(413)
def handle_413(_error):
    if request.path.startswith('/admin'):
        flash('Gagal unggah! Total ukuran file terlalu besar (Maksimal 25 MB).', 'danger')
        return redirect(url_for('admin_dashboard'))
    return render_template('error.html', s=_safe_error_settings(), code=413, title='Ukuran Data Terlalu Besar',
                           message='Ukuran data yang dikirim melebihi batas maksimal 25 MB.'), 413


@app.errorhandler(429)
def handle_429(_error):
    if request.path.startswith(('/kirim-pesan', '/minta-penawaran')):
        return jsonify({'status': 'error', 'message': 'Terlalu banyak permintaan. Coba lagi nanti.'}), 429
    return render_template('error.html', s=_safe_error_settings(), code=429, title='Terlalu Banyak Permintaan',
                           message='Anda melakukan terlalu banyak permintaan dalam waktu singkat. Silakan tunggu sebentar.'), 429


@app.errorhandler(500)
def handle_500(error):
    logger.exception("Unhandled 500 error on %s: %s", request.path, error)
    db.session.rollback()
    if request.path.startswith(('/kirim-pesan', '/minta-penawaran')):
        return jsonify({'status': 'error', 'message': 'Terjadi kesalahan sistem internal.'}), 500
    return render_template('error.html', s=_safe_error_settings(), code=500, title='Terjadi Kesalahan Server',
                           message='Maaf, terjadi gangguan sementara pada server. Silakan coba lagi nanti.'), 500


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        seed_data()
    app.run(host='127.0.0.1', debug=False, port=int(os.environ.get('PORT', '8090')))
