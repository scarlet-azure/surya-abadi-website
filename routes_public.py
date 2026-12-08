import os
import re
import smtplib
from datetime import datetime
from urllib.parse import urlparse, quote
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import requests
from flask import (
    render_template, request, session, Response,
    send_from_directory, abort, jsonify
)
from werkzeug.utils import secure_filename

from extensions import db, logger
from models import (
    Banner, Service, GalleryItem, ClientLogo, WhyChooseUs,
    LandingPage, LeadInquiry, FaqItem, Testimonial, get_settings
)
from security import (
    BASE_DIR, PROTECTED_GALLERY_DIR, PROTECTED_THUMBS_DIR,
    _is_path_within, generate_gallery_thumbnail,
    get_client_ip, is_rate_limited, record_rate_limit_hit,
    normalize_maps_url, strip_header_crlf, is_valid_email,
    clean_text, sanitize_slug, send_telegram_alert,
    verify_turnstile_token,
)


def _send_smtp_email(subject: str, body: str, reply_to: str = '') -> bool:
    gmail_user = (os.environ.get('GMAIL_USER') or '').strip()
    gmail_app_password = (os.environ.get('GMAIL_APP_PASSWORD') or '').strip()
    s = get_settings()
    to_email = (os.environ.get('CONTACT_TO_EMAIL') or (s.email1 if s and s.email1 else '')).strip()

    if not gmail_user or not gmail_app_password or not to_email:
        logger.warning("SMTP env vars not fully configured; email skipped (lead saved to DB).")
        return False

    msg = MIMEMultipart()
    msg['From'] = gmail_user
    msg['To'] = to_email
    msg['Subject'] = strip_header_crlf(subject)
    if reply_to and is_valid_email(reply_to):
        msg['Reply-To'] = reply_to
    msg.attach(MIMEText(body, 'plain', 'utf-8'))

    try:
        with smtplib.SMTP('smtp.gmail.com', 587, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(gmail_user, gmail_app_password)
            server.sendmail(gmail_user, [to_email], msg.as_string())
        return True
    except Exception as exc:
        logger.error("SMTP send failed: %s", exc)
        return False


def register_public_routes(app):
    @app.route('/favicon.ico')
    def favicon_ico():
        return send_from_directory(BASE_DIR, 'favicon.ico', mimetype='image/png')

    @app.route('/favicon.png')
    def favicon_png():
        return send_from_directory(BASE_DIR, 'favicon.png', mimetype='image/png')

    @app.route('/')
    def index():
        s = get_settings()
        banners    = Banner.query.filter_by(is_active=True).order_by(Banner.sort_order).all()
        services   = Service.query.filter_by(is_active=True).order_by(Service.sort_order).all()
        clients    = ClientLogo.query.filter_by(is_active=True).order_by(ClientLogo.sort_order).all()
        why_items    = WhyChooseUs.query.filter_by(is_active=True).order_by(WhyChooseUs.sort_order).all()
        testimonials = Testimonial.query.filter_by(is_active=True).order_by(Testimonial.sort_order).all()
        misi_items   = [ln.strip() for ln in (s.misi or '').split('\n') if ln.strip()] if s else []
        safe_maps_url = normalize_maps_url(s.maps_embed_url) if s and s.maps_embed_url else ''
        return render_template(
            'index.html',
            s=s,
            banners=banners,
            services=services,
            clients=clients,
            why_items=why_items,
            testimonials=testimonials,
            misi_items=misi_items,
            safe_maps_url=safe_maps_url,
        )

    @app.route('/layanan')
    def layanan():
        s = get_settings()
        services = Service.query.filter_by(is_active=True).order_by(Service.sort_order).all()
        why_items = WhyChooseUs.query.filter_by(is_active=True).order_by(WhyChooseUs.sort_order).all()
        faqs = FaqItem.query.filter_by(is_active=True).order_by(FaqItem.sort_order).all()
        return render_template('layanan.html', s=s, services=services, why_items=why_items, faqs=faqs)

    @app.route('/galeri')
    def galeri():
        s = get_settings()
        gallery = GalleryItem.query.filter_by(is_active=True).order_by(GalleryItem.sort_order).all()
        categories = sorted({g.category for g in gallery if g.category})
        return render_template('galeri.html', s=s, gallery=gallery, categories=categories)

    @app.route('/promo')
    def promo():
        s = get_settings()
        return render_template('promo.html', s=s)

    @app.route('/cetak-static-terpercaya')
    def cetak_static_terpercaya():
        s = get_settings()
        clients = ClientLogo.query.filter_by(is_active=True).order_by(ClientLogo.sort_order).all()
        return render_template('cetak-static-terpercaya.html', s=s, clients=clients)

    @app.route('/lp/<slug>')
    def dynamic_landing_page(slug):
        safe_slug = sanitize_slug(slug)
        if not safe_slug:
            abort(404)
        lp = LandingPage.query.filter_by(slug=safe_slug, is_active=True).first_or_404()
        try:
            lp.views_count = (lp.views_count or 0) + 1
            db.session.commit()
        except Exception:
            db.session.rollback()

        s = get_settings()
        clients = ClientLogo.query.filter_by(is_active=True).order_by(ClientLogo.sort_order).all()
        testimonials = Testimonial.query.filter_by(is_active=True).order_by(Testimonial.sort_order).limit(3).all()
        lp_gallery = []
        if lp.gallery_category:
            lp_gallery = GalleryItem.query.filter_by(
                is_active=True, category=lp.gallery_category
            ).order_by(GalleryItem.sort_order).limit(8).all()

        benefits = []
        for raw_line in (lp.benefits_text or '').splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if '|' in line:
                b_title, b_desc = [p.strip() for p in line.split('|', 1)]
            else:
                b_title, b_desc = line, ''
            benefits.append((b_title, b_desc))

        return render_template(
            'lp_dynamic.html',
            s=s,
            lp=lp,
            clients=clients,
            lp_gallery=lp_gallery,
            benefits=benefits,
            testimonials=testimonials,
        )

    @app.route('/lp/<slug>/track', methods=['POST'])
    def track_landing_page_click(slug):
        safe_slug = sanitize_slug(slug)
        if not safe_slug:
            return '', 404
        lp = LandingPage.query.filter_by(slug=safe_slug, is_active=True).first()
        if not lp:
            return '', 404
        ev = (request.form.get('event') or (request.get_json(silent=True) or {}).get('event') or '').strip().lower()
        if ev == 'wa':
            lp.wa_clicks = (lp.wa_clicks or 0) + 1
            db.session.commit()
        elif ev == 'tel':
            lp.tel_clicks = (lp.tel_clicks or 0) + 1
            db.session.commit()
        return '', 204

    @app.route('/minta-penawaran', methods=['GET', 'POST'])
    def minta_penawaran():
        s = get_settings()
        if request.method == 'GET':
            return render_template('rfq.html', s=s)

        client_ip = get_client_ip()
        if is_rate_limited('rfq_form', client_ip, max_attempts=5, window_seconds=600):
            return jsonify({
                'status': 'error',
                'message': 'Terlalu banyak permintaan penawaran dalam waktu singkat. Silakan coba lagi beberapa menit lagi.'
            }), 429

        if (request.form.get('website_url') or '').strip():
            logger.info("Honeypot triggered on /minta-penawaran from %s", client_ip)
            return jsonify({'status': 'error', 'message': 'Permintaan tidak valid.'}), 400

        nama = strip_header_crlf(clean_text(request.form.get('nama', ''), 120))
        perusahaan = strip_header_crlf(clean_text(request.form.get('perusahaan', ''), 200))
        telepon = strip_header_crlf(clean_text(request.form.get('telepon', ''), 50))
        email = strip_header_crlf(clean_text(request.form.get('email', ''), 200))
        produk = strip_header_crlf(clean_text(request.form.get('produk', ''), 150))
        bahan = strip_header_crlf(clean_text(request.form.get('bahan', ''), 200))
        ukuran = strip_header_crlf(clean_text(request.form.get('ukuran', ''), 120))
        qty = strip_header_crlf(clean_text(request.form.get('qty', ''), 100))
        finishing = strip_header_crlf(clean_text(', '.join(request.form.getlist('finishing')), 200))
        deadline = strip_header_crlf(clean_text(request.form.get('deadline', ''), 100))
        pesan = clean_text(request.form.get('pesan', ''), 4000)

        if not nama or not telepon or not produk or not qty:
            return jsonify({
                'status': 'error',
                'message': 'Nama, Nomor WhatsApp/Telepon, Jenis Produk, dan Estimasi Qty wajib diisi.'
            }), 400

        if email and not is_valid_email(email):
            return jsonify({'status': 'error', 'message': 'Format alamat email tidak valid.'}), 400

        ts_ok, ts_status, ts_err = verify_turnstile_token(
            request.form.get('cf-turnstile-response', ''),
            remote_ip=client_ip,
            expected_action='rfq',
        )
        if not ts_ok:
            return jsonify({'status': 'error', 'message': ts_err}), ts_status

        lead = LeadInquiry(
            lead_type='rfq',
            nama=nama,
            perusahaan=perusahaan,
            telepon=telepon,
            email=email,
            produk=produk,
            bahan=bahan,
            ukuran=ukuran,
            qty=qty,
            finishing=finishing,
            deadline=deadline,
            subjek=f"RFQ: {produk} ({qty})",
            pesan=pesan,
            source_page='/minta-penawaran',
            status='baru',
        )
        db.session.add(lead)
        db.session.commit()
        record_rate_limit_hit('rfq_form', client_ip)

        summary = (
            f"Halo Surya Abadi Printing, saya ingin minta penawaran:\n"
            f"- Nama: {nama}" + (f" ({perusahaan})" if perusahaan else "") + "\n"
            f"- Produk: {produk}\n"
            f"- Qty: {qty}\n"
            + (f"- Bahan: {bahan}\n" if bahan else "")
            + (f"- Ukuran: {ukuran}\n" if ukuran else "")
            + (f"- Finishing: {finishing}\n" if finishing else "")
            + (f"- Target Deadline: {deadline}\n" if deadline else "")
            + (f"- Catatan: {pesan}\n" if pesan else "")
        )

        # Best-effort email & Telegram alert (lead already persisted in DB!)
        _send_smtp_email(
            subject=f"[RFQ Website #{lead.id}] {produk} - {nama}",
            body=(
                f"Permintaan Penawaran (RFQ) Baru #{lead.id}\n"
                f"Tanggal: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}\n"
                f"WA/Telp: {telepon}\n"
                f"Email  : {email or '-'}\n\n"
                f"{summary}"
            ),
            reply_to=email,
        )
        send_telegram_alert(f"📋 RFQ BARU #{lead.id}\nWA: {telepon}\n{summary}")

        wa_num = (s.whatsapp if s and s.whatsapp else '6281118134900')
        wa_url = f"https://wa.me/{wa_num}?text={quote(summary)}"
        return jsonify({
            'status': 'success',
            'message': 'Permintaan penawaran Anda telah tercatat! Klik tombol di bawah untuk langsung terhubung ke tim kami via WhatsApp.',
            'whatsapp_url': wa_url,
            'lead_id': lead.id,
        }), 200

    @app.route('/sitemap.xml')
    def sitemap():
        today = datetime.now().strftime('%Y-%m-%d')
        base = app.config['BASE_URL']
        extra_urls = []
        try:
            active_lps = LandingPage.query.filter_by(is_active=True).order_by(LandingPage.id).all()
            for lp in active_lps:
                extra_urls.append(
                    f"  <url>\n"
                    f"    <loc>{base}/lp/{lp.slug}</loc>\n"
                    f"    <changefreq>monthly</changefreq>\n"
                    f"    <priority>0.8</priority>\n"
                    f"    <lastmod>{today}</lastmod>\n"
                    f"  </url>"
                )
        except Exception:
            pass

        extra_block = ('\n' + '\n'.join(extra_urls)) if extra_urls else ''
        xml = f'''<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>{base}/</loc>
    <changefreq>monthly</changefreq>
    <priority>1.0</priority>
    <lastmod>{today}</lastmod>
  </url>
  <url>
    <loc>{base}/layanan</loc>
    <changefreq>monthly</changefreq>
    <priority>0.9</priority>
    <lastmod>{today}</lastmod>
  </url>
  <url>
    <loc>{base}/galeri</loc>
    <changefreq>weekly</changefreq>
    <priority>0.8</priority>
    <lastmod>{today}</lastmod>
  </url>
  <url>
    <loc>{base}/minta-penawaran</loc>
    <changefreq>monthly</changefreq>
    <priority>0.8</priority>
    <lastmod>{today}</lastmod>
  </url>
  <url>
    <loc>{base}/cetak-static-terpercaya</loc>
    <changefreq>monthly</changefreq>
    <priority>0.8</priority>
    <lastmod>{today}</lastmod>
  </url>{extra_block}
</urlset>'''
        return Response(xml, mimetype='application/xml')

    @app.route('/robots.txt')
    def robots():
        base = app.config['BASE_URL']
        txt = (
            "User-agent: *\n"
            "Allow: /\n"
            "Disallow: /admin\n"
            "Disallow: /assets/secure/\n"
            f"Sitemap: {base}/sitemap.xml\n"
        )
        return Response(txt, mimetype='text/plain')

    @app.route('/assets/secure/view/<file_id>.webp')
    @app.route('/assets/secure/view/<file_id>')
    def protected_gallery(file_id):
        referer = request.headers.get('Referer', '')
        sec_fetch_site = (request.headers.get('Sec-Fetch-Site') or '').lower()
        is_admin_session = 'admin_id' in session
        referer_ok = bool(referer and urlparse(referer).netloc == request.host)
        if not (is_admin_session or sec_fetch_site == 'same-origin' or referer_ok):
            abort(403)

        safe_file_id = secure_filename(file_id)
        if not safe_file_id or not re.match(r'^[A-Za-z0-9_\-]{6,80}$', safe_file_id):
            abort(404)

        filename = None
        source_full = None
        for ext in ('webp', 'jpg', 'jpeg', 'png'):
            cand = f"{safe_file_id}.{ext}"
            full = os.path.join(PROTECTED_GALLERY_DIR, cand)
            if _is_path_within(PROTECTED_GALLERY_DIR, full) and os.path.isfile(full):
                filename = cand
                source_full = full
                break

        if not filename or not source_full:
            abort(404)

        # Serve lightweight 640px WebP thumbnail when ?size=thumb is requested
        serve_dir = PROTECTED_GALLERY_DIR
        serve_name = filename
        if request.args.get('size') == 'thumb':
            thumb_name = f"{safe_file_id}.webp"
            thumb_full = os.path.join(PROTECTED_THUMBS_DIR, thumb_name)
            if not os.path.isfile(thumb_full):
                generate_gallery_thumbnail(source_full)
            if _is_path_within(PROTECTED_THUMBS_DIR, thumb_full) and os.path.isfile(thumb_full):
                serve_dir = PROTECTED_THUMBS_DIR
                serve_name = thumb_name

        response = send_from_directory(serve_dir, serve_name)
        response.headers["Cache-Control"] = "private, no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        return response

    @app.route('/kirim-pesan', methods=['POST'])
    def kirim_pesan():
        client_ip = get_client_ip()

        if is_rate_limited('contact_form', client_ip, max_attempts=5, window_seconds=600):
            return jsonify({
                'status': 'error',
                'message': 'Terlalu banyak pengiriman pesan dalam waktu singkat. Silakan coba lagi beberapa menit lagi.'
            }), 429

        honeypot_value = request.form.get('website_url', '').strip()
        if honeypot_value:
            logger.info("Honeypot triggered on /kirim-pesan from %s", client_ip)
            return jsonify({'status': 'error', 'message': 'Permintaan tidak valid.'}), 400

        nama = strip_header_crlf(request.form.get('nama', ''))
        email_pengirim = strip_header_crlf(request.form.get('email', ''))
        subjek = strip_header_crlf(request.form.get('subjek', ''))
        pesan = (request.form.get('pesan') or '').strip()

        if not nama or not email_pengirim or not subjek or not pesan:
            return jsonify({'status': 'error', 'message': 'Semua kolom formulir wajib diisi.'}), 400

        if len(nama) > 120 or len(subjek) > 200 or len(pesan) > 5000:
            return jsonify({'status': 'error', 'message': 'Panjang teks melebihi batas yang diizinkan.'}), 400

        if not is_valid_email(email_pengirim):
            return jsonify({'status': 'error', 'message': 'Format alamat email tidak valid.'}), 400

        ts_ok, ts_status, ts_err = verify_turnstile_token(
            request.form.get('cf-turnstile-response', ''),
            remote_ip=client_ip,
            expected_action='contact',
        )
        if not ts_ok:
            return jsonify({'status': 'error', 'message': ts_err}), ts_status

        # Persist lead into CRM Inbox first so messages are NEVER lost
        lead = LeadInquiry(
            lead_type='contact',
            nama=nama,
            email=email_pengirim,
            subjek=subjek,
            pesan=pesan,
            source_page='/#kontak',
            status='baru',
        )
        db.session.add(lead)
        db.session.commit()

        body = (
            f"Halo Surya Abadi Printing,\n\n"
            f"Ada pesan baru masuk melalui formulir kontak website (ID #{lead.id}):\n\n"
            f"--------------------------------------------------\n"
            f"Nama Pengirim  : {nama}\n"
            f"Email Pengirim : {email_pengirim}\n"
            f"Subjek         : {subjek}\n"
            f"Tanggal        : {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}\n"
            f"--------------------------------------------------\n\n"
            f"Isi Pesan:\n"
            f"{pesan}\n\n"
            f"--------------------------------------------------\n"
            f"Catatan: Anda dapat langsung membalas email ini untuk merespons pengirim asli ({email_pengirim}).\n"
        )

        sent = _send_smtp_email(
            subject=f"[Contact Form Website] - {subjek}",
            body=body,
            reply_to=email_pengirim,
        )
        send_telegram_alert(f"✉️ PESAN BARU #{lead.id}\nNama: {nama}\nEmail: {email_pengirim}\nSubjek: {subjek}\n\n{pesan[:1000]}")
        record_rate_limit_hit('contact_form', client_ip)
        logger.info("Contact inquiry #%s saved (smtp_sent=%s) from %s (%s)", lead.id, sent, email_pengirim, client_ip)

        return jsonify({
            'status': 'success',
            'message': 'Pesan Anda berhasil dikirim! Kami akan segera menghubungi Anda.'
        }), 200
