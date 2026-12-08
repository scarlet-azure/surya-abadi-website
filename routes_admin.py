import os
import re
import csv
import gzip
import uuid
import base64
import secrets
import sqlite3
import tempfile
from io import BytesIO, StringIO
from datetime import datetime

from flask import render_template, request, redirect, url_for, session, flash, Response, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from extensions import db, logger
from models import (
    AdminUser, SiteSetting, Banner, Service, GalleryItem, ClientLogo,
    WhyChooseUs, LandingPage, LeadInquiry, FaqItem, Testimonial, AuditLog
)
from security import (
    Image, PROTECTED_GALLERY_DIR, PROTECTED_THUMBS_DIR, MAX_EDITOR_BASE64_BYTES,
    _detect_image_magic, _contains_suspicious_payload, _is_path_within,
    get_client_ip, is_rate_limited, record_rate_limit_hit, clear_rate_limit,
    login_required, parse_int, clean_text, is_valid_email,
    sanitize_whatsapp, sanitize_ga_id, sanitize_ads_conv, sanitize_meta_pixel,
    sanitize_icon, sanitize_url, sanitize_slug, csv_safe_cell,
    normalize_maps_url, is_safe_admin_next_url, validate_crop_coords,
    validate_password_strength, save_file, save_pdf_file, delete_file,
    generate_gallery_thumbnail, enhance_product_image, apply_text_watermark,
    log_admin_audit,
)


def register_admin_routes(app):
    # -----------------------------------------------------------------------
    # Auth & Account
    # -----------------------------------------------------------------------

    @app.route('/admin/login', methods=['GET', 'POST'])
    def admin_login():
        if 'admin_id' in session:
            if db.session.get(AdminUser, session['admin_id']):
                return redirect(url_for('admin_dashboard'))
            session.clear()

        if request.method == 'POST':
            client_ip = get_client_ip()
            username = clean_text(request.form.get('username', ''), 100)
            password = request.form.get('password', '')
            rate_key = f"{client_ip}:{username.lower()}"

            if (
                is_rate_limited('admin_login_ip', client_ip, max_attempts=15, window_seconds=900)
                or is_rate_limited('admin_login_user', rate_key, max_attempts=5, window_seconds=900)
            ):
                logger.warning("Rate-limited login attempt for '%s' from %s", username, client_ip)
                flash('Terlalu banyak percobaan login gagal. Silakan tunggu 15 menit lalu coba lagi.', 'danger')
                return render_template('admin/login.html'), 429

            user = AdminUser.query.filter_by(username=username).first()
            if user and check_password_hash(user.password_hash, password):
                clear_rate_limit('admin_login_user', rate_key)
                session.clear()
                session.permanent = True
                session['admin_id'] = user.id
                session['admin_username'] = user.username
                session['admin_name'] = user.display_name or user.username
                session['_csrf_token'] = secrets.token_hex(32)
                session['weak_password_warning'] = (password == 'Admin@123')

                user.last_login = datetime.now()
                db.session.commit()
                log_admin_audit('login_success', f'user={user.username}', username=user.username)
                logger.info("Admin login succeeded for '%s' from %s", user.username, client_ip)

                if session['weak_password_warning']:
                    flash('PERINGATAN KEAMANAN: Anda masih menggunakan password default! Segera ganti password di menu Akun & Password.', 'danger')

                next_url = request.args.get('next', '') or request.form.get('next', '')
                if is_safe_admin_next_url(next_url):
                    return redirect(next_url)
                return redirect(url_for('admin_dashboard'))

            record_rate_limit_hit('admin_login_ip', client_ip)
            record_rate_limit_hit('admin_login_user', rate_key)
            log_admin_audit('login_failed', f'username={username}', username=username or 'anonymous')
            logger.warning("Failed admin login attempt for '%s' from %s", username, client_ip)
            flash('Username atau password salah.', 'danger')
            return render_template('admin/login.html'), 401

        return render_template('admin/login.html')

    @app.route('/admin/logout', methods=['POST'])
    @login_required
    def admin_logout():
        logger.info("Admin logout for '%s'", session.get('admin_username', 'unknown'))
        session.clear()
        return redirect(url_for('admin_login'))

    @app.route('/admin/account', methods=['GET', 'POST'])
    @login_required
    def admin_account():
        user = db.session.get(AdminUser, session['admin_id'])
        if request.method == 'POST':
            display_name = clean_text(request.form.get('display_name', ''), 200)
            current_pw = request.form.get('current_password', '')
            new_pw = request.form.get('new_password', '')
            confirm_pw = request.form.get('confirm_password', '')

            if not check_password_hash(user.password_hash, current_pw):
                flash('Password saat ini salah.', 'danger')
                return render_template('admin/account.html', user=user), 400

            if display_name:
                user.display_name = display_name
                session['admin_name'] = display_name

            if new_pw or confirm_pw:
                if new_pw != confirm_pw:
                    flash('Konfirmasi password baru tidak cocok.', 'danger')
                    return render_template('admin/account.html', user=user), 400
                if new_pw == current_pw:
                    flash('Password baru tidak boleh sama dengan password lama.', 'danger')
                    return render_template('admin/account.html', user=user), 400
                pw_err = validate_password_strength(new_pw)
                if pw_err:
                    flash(pw_err, 'danger')
                    return render_template('admin/account.html', user=user), 400
                user.password_hash = generate_password_hash(new_pw)
                session['weak_password_warning'] = False
                session['_csrf_token'] = secrets.token_hex(32)
                log_admin_audit('password_changed', f'user={user.username}')
                logger.info("Admin '%s' changed password.", user.username)

            db.session.commit()
            flash('Pengaturan akun berhasil diperbarui.', 'success')
            return redirect(url_for('admin_account'))

        return render_template('admin/account.html', user=user)

    # -----------------------------------------------------------------------
    # Dashboard & Settings
    # -----------------------------------------------------------------------

    @app.route('/admin')
    @app.route('/admin/dashboard')
    @login_required
    def admin_dashboard():
        counts = {
            'banners':  Banner.query.filter_by(is_active=True).count(),
            'services': Service.query.filter_by(is_active=True).count(),
            'gallery':  GalleryItem.query.filter_by(is_active=True).count(),
            'clients':  ClientLogo.query.filter_by(is_active=True).count(),
            'leads_new': LeadInquiry.query.filter_by(status='baru').count(),
            'leads_total': LeadInquiry.query.count(),
            'landing_pages': LandingPage.query.filter_by(is_active=True).count(),
        }
        recent_leads = LeadInquiry.query.order_by(LeadInquiry.created_at.desc()).limit(5).all()
        return render_template('admin/dashboard.html', counts=counts, recent_leads=recent_leads)

    @app.route('/admin/settings/delete-company-profile', methods=['POST'])
    @login_required
    def admin_delete_company_profile():
        s = SiteSetting.query.first()
        if s and s.company_profile_path:
            delete_file(s.company_profile_path)
            s.company_profile_path = None
            db.session.commit()
            flash('File Company Profile PDF berhasil dihapus.', 'success')
        return redirect(url_for('admin_settings'))

    @app.route('/admin/settings/delete-logo', methods=['POST'])
    @login_required
    def admin_delete_logo():
        s = SiteSetting.query.first()
        if s and s.logo_path:
            delete_file(s.logo_path)
            s.logo_path = None
            db.session.commit()
            flash('Logo berhasil dihapus.', 'success')
        return redirect(url_for('admin_settings'))

    @app.route('/admin/settings', methods=['GET', 'POST'])
    @login_required
    def admin_settings():
        s = SiteSetting.query.first()
        if not s:
            s = SiteSetting()
            db.session.add(s)
            db.session.commit()

        if request.method == 'POST':
            f = request.form
            company_name = clean_text(f.get('company_name', ''), 200)
            if not company_name:
                flash('Nama perusahaan wajib diisi.', 'danger')
                return render_template('admin/settings.html', s=s), 400

            email1 = clean_text(f.get('email1', ''), 200)
            email2 = clean_text(f.get('email2', ''), 200)
            if email1 and not is_valid_email(email1):
                flash('Format Email Utama tidak valid.', 'danger')
                return render_template('admin/settings.html', s=s), 400
            if email2 and not is_valid_email(email2):
                flash('Format Email Alternatif tidak valid.', 'danger')
                return render_template('admin/settings.html', s=s), 400

            raw_ga = (f.get('ga_id') or '').strip()
            clean_ga = sanitize_ga_id(raw_ga)
            if raw_ga and not clean_ga:
                flash('Format Google Analytics / Ads ID tidak valid (contoh: G-XXXXXXXXXX atau AW-123456789).', 'danger')
                return render_template('admin/settings.html', s=s), 400

            raw_maps = (f.get('maps_embed_url') or '').strip()
            clean_maps = normalize_maps_url(raw_maps)
            if raw_maps and not clean_maps:
                flash('URL Google Maps Embed tidak valid. Harus berasal dari https://www.google.com/maps/embed atau https://maps.google.com.', 'danger')
                return render_template('admin/settings.html', s=s), 400

            raw_fb = (f.get('facebook_url') or '').strip()
            clean_fb = sanitize_url(raw_fb)
            if raw_fb and not clean_fb:
                flash('URL Facebook tidak valid (harus diawali http:// atau https://).', 'danger')
                return render_template('admin/settings.html', s=s), 400

            raw_ig = (f.get('instagram_url') or '').strip()
            clean_ig = sanitize_url(raw_ig)
            if raw_ig and not clean_ig:
                flash('URL Instagram tidak valid (harus diawali http:// atau https://).', 'danger')
                return render_template('admin/settings.html', s=s), 400

            s.company_name     = company_name
            s.tagline          = clean_text(f.get('tagline', ''), 1000)
            s.logo_alt         = clean_text(f.get('logo_alt', ''), 200)
            s.about_title      = clean_text(f.get('about_title', ''), 300)
            s.about_desc1      = clean_text(f.get('about_desc1', ''), 5000)
            s.about_desc2      = clean_text(f.get('about_desc2', ''), 5000)
            s.partner_title    = clean_text(f.get('partner_title', ''), 300)
            s.partner_desc     = clean_text(f.get('partner_desc', ''), 5000)
            s.visi             = clean_text(f.get('visi', ''), 2000)
            s.misi             = clean_text(f.get('misi', ''), 5000)
            s.phone1           = clean_text(f.get('phone1', ''), 50)
            s.phone2           = clean_text(f.get('phone2', ''), 50)
            s.address          = clean_text(f.get('address', ''), 1000)
            s.email1           = email1
            s.email2           = email2
            s.whatsapp         = sanitize_whatsapp(f.get('whatsapp', ''))
            s.footer_desc      = clean_text(f.get('footer_desc', ''), 1000)
            s.footer_copyright = clean_text(f.get('footer_copyright', ''), 500)
            s.seo_title        = clean_text(f.get('seo_title', ''), 200)
            s.seo_description  = clean_text(f.get('seo_description', ''), 500)
            s.seo_keywords     = clean_text(f.get('seo_keywords', ''), 1000)
            s.ga_id            = clean_ga
            s.facebook_url     = clean_fb
            s.instagram_url    = clean_ig
            s.maps_embed_url   = clean_maps

            for field, subfolder in [('logo_file', 'logo'), ('og_image_file', 'og')]:
                uploaded = request.files.get(field)
                if uploaded and uploaded.filename:
                    path = save_file(uploaded, subfolder)
                    if path:
                        if field == 'logo_file':
                            delete_file(s.logo_path)
                            s.logo_path = path
                        else:
                            delete_file(s.og_image_path)
                            s.og_image_path = path
                    else:
                        db.session.rollback()
                        flash('Format file gambar tidak valid (hanya JPG/PNG/WEBP/GIF valid, maks 5MB).', 'danger')
                        return render_template('admin/settings.html', s=s), 400

            compro_file = request.files.get('company_profile_file')
            if compro_file and compro_file.filename:
                pdf_path = save_pdf_file(compro_file, 'docs')
                if pdf_path:
                    delete_file(s.company_profile_path)
                    s.company_profile_path = pdf_path
                else:
                    db.session.rollback()
                    flash('File Company Profile harus berupa PDF valid (maks 15MB, tanpa script).', 'danger')
                    return render_template('admin/settings.html', s=s), 400

            db.session.commit()
            log_admin_audit('settings_updated', s.company_name)
            flash('Pengaturan berhasil disimpan.', 'success')
            return redirect(url_for('admin_settings'))

        return render_template('admin/settings.html', s=s)

    # -----------------------------------------------------------------------
    # Banners
    # -----------------------------------------------------------------------

    @app.route('/admin/banners')
    @login_required
    def admin_banners():
        return render_template('admin/banners.html', banners=Banner.query.order_by(Banner.sort_order).all())

    @app.route('/admin/banners/create', methods=['GET', 'POST'])
    @login_required
    def admin_banner_create():
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 300)
            if not title:
                flash('Judul banner wajib diisi.', 'danger')
                return render_template('admin/edit_banner.html', banner=None), 400

            raw_btn1 = (request.form.get('btn_url') or '').strip()
            btn_url1 = sanitize_url(raw_btn1, allow_relative=True)
            if raw_btn1 and not btn_url1:
                flash('URL Tombol 1 tidak valid (gunakan #anchor, /path, atau https://...).', 'danger')
                return render_template('admin/edit_banner.html', banner=None), 400

            raw_btn2 = (request.form.get('btn_url2') or '').strip()
            btn_url2 = sanitize_url(raw_btn2, allow_relative=True)
            if raw_btn2 and not btn_url2:
                flash('URL Tombol 2 tidak valid (gunakan #anchor, /path, atau https://...).', 'danger')
                return render_template('admin/edit_banner.html', banner=None), 400

            banner = Banner(
                title=title,
                subtitle=clean_text(request.form.get('subtitle', ''), 1000),
                badge_text=clean_text(request.form.get('badge_text', ''), 100),
                btn_text=clean_text(request.form.get('btn_text', ''), 200),
                btn_url=btn_url1,
                btn_text2=clean_text(request.form.get('btn_text2', ''), 200),
                btn_url2=btn_url2,
                is_active=request.form.get('is_active') == 'on',
                sort_order=parse_int(request.form.get('sort_order'), 0),
            )

            img = request.files.get('image_file')
            if img and img.filename:
                p = save_file(img, 'banners')
                if not p:
                    flash('Format file gambar tidak valid (Gunakan PNG/JPG/JPEG/WEBP valid, maks 5MB).', 'danger')
                    return render_template('admin/edit_banner.html', banner=None), 400
                banner.image_path = p

            db.session.add(banner)
            db.session.commit()
            flash('Banner berhasil ditambahkan.', 'success')
            return redirect(url_for('admin_banners'))

        return render_template('admin/edit_banner.html', banner=None)

    @app.route('/admin/banners/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_banner_edit(id):
        banner = db.get_or_404(Banner, id)
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 300)
            if not title:
                flash('Judul banner wajib diisi.', 'danger')
                return render_template('admin/edit_banner.html', banner=banner), 400

            raw_btn1 = (request.form.get('btn_url') or '').strip()
            btn_url1 = sanitize_url(raw_btn1, allow_relative=True)
            if raw_btn1 and not btn_url1:
                flash('URL Tombol 1 tidak valid.', 'danger')
                return render_template('admin/edit_banner.html', banner=banner), 400

            raw_btn2 = (request.form.get('btn_url2') or '').strip()
            btn_url2 = sanitize_url(raw_btn2, allow_relative=True)
            if raw_btn2 and not btn_url2:
                flash('URL Tombol 2 tidak valid.', 'danger')
                return render_template('admin/edit_banner.html', banner=banner), 400

            banner.title      = title
            banner.subtitle   = clean_text(request.form.get('subtitle', ''), 1000)
            banner.badge_text = clean_text(request.form.get('badge_text', ''), 100)
            banner.btn_text   = clean_text(request.form.get('btn_text', ''), 200)
            banner.btn_url    = btn_url1
            banner.btn_text2  = clean_text(request.form.get('btn_text2', ''), 200)
            banner.btn_url2   = btn_url2
            banner.is_active  = request.form.get('is_active') == 'on'
            banner.sort_order = parse_int(request.form.get('sort_order'), 0)

            img = request.files.get('image_file')
            if img and img.filename:
                p = save_file(img, 'banners')
                if not p:
                    db.session.rollback()
                    flash('Format file gambar tidak valid (maks 5MB).', 'danger')
                    return render_template('admin/edit_banner.html', banner=banner), 400
                old_path = banner.image_path
                banner.image_path = p
                db.session.commit()
                delete_file(old_path)
                flash('Banner berhasil diperbarui.', 'success')
                return redirect(url_for('admin_banners'))

            db.session.commit()
            flash('Banner berhasil diperbarui.', 'success')
            return redirect(url_for('admin_banners'))
        return render_template('admin/edit_banner.html', banner=banner)

    @app.route('/admin/banners/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_banner_delete(id):
        banner = db.get_or_404(Banner, id)
        old_path = banner.image_path
        db.session.delete(banner)
        db.session.commit()
        delete_file(old_path)
        flash('Banner berhasil dihapus.', 'success')
        return redirect(url_for('admin_banners'))

    # -----------------------------------------------------------------------
    # Services
    # -----------------------------------------------------------------------

    @app.route('/admin/services')
    @login_required
    def admin_services():
        return render_template('admin/services.html', services=Service.query.order_by(Service.sort_order).all())

    @app.route('/admin/services/create', methods=['GET', 'POST'])
    @login_required
    def admin_service_create():
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 200)
            if not title:
                flash('Judul layanan wajib diisi.', 'danger')
                return render_template('admin/edit_service.html', svc=None), 400

            svc = Service(
                title=title,
                subtitle=clean_text(request.form.get('subtitle', ''), 300),
                description=clean_text(request.form.get('description', ''), 3000),
                icon=sanitize_icon(request.form.get('icon', ''), 'bi-printer'),
                badge_number=clean_text(request.form.get('badge_number', ''), 50),
                is_active=request.form.get('is_active') == 'on',
                sort_order=parse_int(request.form.get('sort_order'), 0),
            )
            img = request.files.get('image_file')
            if img and img.filename:
                p = save_file(img, 'services')
                if not p:
                    flash('Format file gambar tidak valid (maks 5MB).', 'danger')
                    return render_template('admin/edit_service.html', svc=None), 400
                svc.image_path = p
            db.session.add(svc)
            db.session.commit()
            flash('Layanan berhasil ditambahkan.', 'success')
            return redirect(url_for('admin_services'))
        return render_template('admin/edit_service.html', svc=None)

    @app.route('/admin/services/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_service_edit(id):
        svc = db.get_or_404(Service, id)
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 200)
            if not title:
                flash('Judul layanan wajib diisi.', 'danger')
                return render_template('admin/edit_service.html', svc=svc), 400

            svc.title        = title
            svc.subtitle     = clean_text(request.form.get('subtitle', ''), 300)
            svc.description  = clean_text(request.form.get('description', ''), 3000)
            svc.icon         = sanitize_icon(request.form.get('icon', ''), 'bi-printer')
            svc.badge_number = clean_text(request.form.get('badge_number', ''), 50)
            svc.is_active    = request.form.get('is_active') == 'on'
            svc.sort_order   = parse_int(request.form.get('sort_order'), 0)

            img = request.files.get('image_file')
            if img and img.filename:
                p = save_file(img, 'services')
                if not p:
                    db.session.rollback()
                    flash('Format file gambar tidak valid (maks 5MB).', 'danger')
                    return render_template('admin/edit_service.html', svc=svc), 400
                old_path = svc.image_path
                svc.image_path = p
                db.session.commit()
                delete_file(old_path)
                flash('Layanan berhasil diperbarui.', 'success')
                return redirect(url_for('admin_services'))

            db.session.commit()
            flash('Layanan berhasil diperbarui.', 'success')
            return redirect(url_for('admin_services'))
        return render_template('admin/edit_service.html', svc=svc)

    @app.route('/admin/services/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_service_delete(id):
        svc = db.get_or_404(Service, id)
        old_path = svc.image_path
        db.session.delete(svc)
        db.session.commit()
        delete_file(old_path)
        flash('Layanan berhasil dihapus.', 'success')
        return redirect(url_for('admin_services'))

    # -----------------------------------------------------------------------
    # Clients
    # -----------------------------------------------------------------------

    @app.route('/admin/clients')
    @login_required
    def admin_clients():
        return render_template('admin/clients.html', clients=ClientLogo.query.order_by(ClientLogo.sort_order).all())

    @app.route('/admin/clients/create', methods=['GET', 'POST'])
    @login_required
    def admin_client_create():
        if request.method == 'POST':
            name = clean_text(request.form.get('name', ''), 200)
            if not name:
                flash('Nama klien wajib diisi.', 'danger')
                return render_template('admin/edit_client.html', client=None), 400

            raw_url = (request.form.get('website_url') or '').strip()
            clean_url = sanitize_url(raw_url)
            if raw_url and not clean_url:
                flash('URL website klien tidak valid (harus diawali http:// atau https://).', 'danger')
                return render_template('admin/edit_client.html', client=None), 400

            client = ClientLogo(
                name=name,
                website_url=clean_url,
                is_active=request.form.get('is_active') == 'on',
                sort_order=parse_int(request.form.get('sort_order'), 0),
            )
            img = request.files.get('image_file')
            if img and img.filename:
                p = save_file(img, 'clients')
                if p:
                    client.image_path = p
                else:
                    flash('Format file gambar klien tidak valid (gunakan PNG/JPG/WEBP valid, maks 5MB).', 'danger')
                    return render_template('admin/edit_client.html', client=None), 400

            db.session.add(client)
            db.session.commit()
            flash('Klien berhasil ditambahkan.', 'success')
            return redirect(url_for('admin_clients'))

        return render_template('admin/edit_client.html', client=None)

    @app.route('/admin/clients/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_client_edit(id):
        client = db.get_or_404(ClientLogo, id)
        if request.method == 'POST':
            name = clean_text(request.form.get('name', ''), 200)
            if not name:
                flash('Nama klien wajib diisi.', 'danger')
                return render_template('admin/edit_client.html', client=client), 400

            raw_url = (request.form.get('website_url') or '').strip()
            clean_url = sanitize_url(raw_url)
            if raw_url and not clean_url:
                flash('URL website klien tidak valid (harus diawali http:// atau https://).', 'danger')
                return render_template('admin/edit_client.html', client=client), 400

            client.name        = name
            client.website_url = clean_url
            client.is_active   = request.form.get('is_active') == 'on'
            client.sort_order  = parse_int(request.form.get('sort_order'), 0)

            img = request.files.get('image_file')
            if img and img.filename:
                p = save_file(img, 'clients')
                if p:
                    old_path = client.image_path
                    client.image_path = p
                    db.session.commit()
                    delete_file(old_path)
                    flash('Klien berhasil diperbarui.', 'success')
                    return redirect(url_for('admin_clients'))
                db.session.rollback()
                flash('Format file gambar klien tidak valid (gunakan PNG/JPG/WEBP valid, maks 5MB).', 'danger')
                return render_template('admin/edit_client.html', client=client), 400

            db.session.commit()
            flash('Klien berhasil diperbarui.', 'success')
            return redirect(url_for('admin_clients'))

        return render_template('admin/edit_client.html', client=client)

    @app.route('/admin/clients/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_client_delete(id):
        client = db.get_or_404(ClientLogo, id)
        old_path = client.image_path
        db.session.delete(client)
        db.session.commit()
        delete_file(old_path)
        flash('Klien berhasil dihapus.', 'success')
        return redirect(url_for('admin_clients'))

    # -----------------------------------------------------------------------
    # Gallery
    # -----------------------------------------------------------------------

    @app.route('/admin/gallery')
    @login_required
    def admin_gallery():
        items = GalleryItem.query.order_by(GalleryItem.sort_order).all()
        categories_list = sorted({i.category for i in items if i.category})
        return render_template('admin/gallery.html', items=items, categories_list=categories_list)

    @app.route('/admin/gallery/bulk', methods=['POST'])
    @login_required
    def admin_gallery_bulk():
        ids = [parse_int(x, 0) for x in request.form.getlist('item_ids[]')]
        ids = [i for i in ids if i > 0]
        action = (request.form.get('bulk_action') or '').strip().lower()
        if not ids:
            flash('Pilih minimal satu foto terlebih dahulu.', 'warning')
            return redirect(url_for('admin_gallery'))

        items = GalleryItem.query.filter(GalleryItem.id.in_(ids)).all()
        if action == 'activate':
            for it in items:
                it.is_active = True
            db.session.commit()
            flash(f'{len(items)} foto berhasil diaktifkan.', 'success')
        elif action == 'deactivate':
            for it in items:
                it.is_active = False
            db.session.commit()
            flash(f'{len(items)} foto berhasil dinonaktifkan.', 'success')
        elif action == 'set_category':
            new_cat = clean_text(request.form.get('bulk_category', ''), 100)
            for it in items:
                it.category = new_cat
            db.session.commit()
            flash(f'Kategori {len(items)} foto diperbarui menjadi "{new_cat or "(Kosong)"}".', 'success')
        elif action == 'delete':
            paths = [it.image_path for it in items]
            for it in items:
                db.session.delete(it)
            db.session.commit()
            for p in paths:
                delete_file(p)
            log_admin_audit('gallery_bulk_delete', f'count={len(items)}')
            flash(f'{len(items)} foto berhasil dihapus.', 'success')
        else:
            flash('Aksi massal tidak valid.', 'danger')
        return redirect(url_for('admin_gallery'))

    @app.route('/admin/gallery/reorder', methods=['POST'])
    @login_required
    def admin_gallery_reorder():
        raw_order = (request.form.get('ordered_ids') or '').strip()
        ids = [parse_int(x, 0) for x in raw_order.split(',') if x.strip()]
        ids = [i for i in ids if i > 0]
        if not ids:
            flash('Urutan foto tidak valid.', 'danger')
            return redirect(url_for('admin_gallery')), 400
        for idx, item_id in enumerate(ids, 1):
            it = db.session.get(GalleryItem, item_id)
            if it:
                it.sort_order = idx
        db.session.commit()
        flash('Urutan tampil galeri berhasil disimpan.', 'success')
        return redirect(url_for('admin_gallery'))

    @app.route('/admin/gallery/enhance/<int:id>', methods=['POST'])
    @login_required
    def admin_gallery_enhance(id):
        item = db.get_or_404(GalleryItem, id)
        if Image is None:
            flash('Pillow tidak tersedia di server ini.', 'danger')
            return redirect(url_for('admin_gallery_edit', id=id))
        filename = secure_filename(item.image_path.split('/')[-1])
        src_path = os.path.join(PROTECTED_GALLERY_DIR, filename)
        if not _is_path_within(PROTECTED_GALLERY_DIR, src_path) or not os.path.isfile(src_path):
            flash('File gambar fisik tidak ditemukan.', 'danger')
            return redirect(url_for('admin_gallery_edit', id=id))
        try:
            with Image.open(src_path) as img:
                out = enhance_product_image(img)
                new_name = f"{uuid.uuid4().hex}.webp"
                new_path = os.path.join(PROTECTED_GALLERY_DIR, new_name)
                out.save(new_path, format='WEBP', quality=90, method=6, optimize=True)
                generate_gallery_thumbnail(new_path)
            old_path = item.image_path
            item.image_path = f"/protected/gallery/{new_name}"
            db.session.commit()
            delete_file(old_path)
            log_admin_audit('gallery_auto_enhance', f'id={id}')
            flash('Foto berhasil diperindah (Auto-Enhance)!', 'success')
        except Exception as exc:
            db.session.rollback()
            logger.error("Auto-enhance failed id=%s: %s", id, exc)
            flash('Gagal melakukan Auto-Enhance pada foto.', 'danger')
        return redirect(url_for('admin_gallery_edit', id=id))

    @app.route('/admin/gallery/watermark/<int:id>', methods=['POST'])
    @login_required
    def admin_gallery_watermark(id):
        item = db.get_or_404(GalleryItem, id)
        if Image is None:
            flash('Pillow tidak tersedia di server ini.', 'danger')
            return redirect(url_for('admin_gallery_edit', id=id))
        s = SiteSetting.query.first()
        wm_text = clean_text(request.form.get('watermark_text', ''), 80) or (s.company_name if s and s.company_name else 'Surya Abadi Printing')
        filename = secure_filename(item.image_path.split('/')[-1])
        src_path = os.path.join(PROTECTED_GALLERY_DIR, filename)
        if not _is_path_within(PROTECTED_GALLERY_DIR, src_path) or not os.path.isfile(src_path):
            flash('File gambar fisik tidak ditemukan.', 'danger')
            return redirect(url_for('admin_gallery_edit', id=id))
        try:
            with Image.open(src_path) as img:
                out = apply_text_watermark(img, wm_text)
                new_name = f"{uuid.uuid4().hex}.webp"
                new_path = os.path.join(PROTECTED_GALLERY_DIR, new_name)
                out.save(new_path, format='WEBP', quality=90, method=6, optimize=True)
                generate_gallery_thumbnail(new_path)
            old_path = item.image_path
            item.image_path = f"/protected/gallery/{new_name}"
            db.session.commit()
            delete_file(old_path)
            log_admin_audit('gallery_watermark', f'id={id}')
            flash(f'Watermark "{wm_text}" berhasil diterapkan!', 'success')
        except Exception as exc:
            db.session.rollback()
            logger.error("Watermark failed id=%s: %s", id, exc)
            flash('Gagal menerapkan watermark pada foto.', 'danger')
        return redirect(url_for('admin_gallery_edit', id=id))

    @app.route('/admin/gallery/optimize-thumbs', methods=['POST'])
    @login_required
    def admin_gallery_optimize_thumbs():
        if Image is None:
            flash('Pillow tidak tersedia untuk membuat thumbnail.', 'warning')
            return redirect(url_for('admin_gallery'))
        items = GalleryItem.query.all()
        generated = 0
        total_orig = 0
        total_thumb = 0
        for it in items:
            fn = secure_filename(it.image_path.split('/')[-1])
            src = os.path.join(PROTECTED_GALLERY_DIR, fn)
            if os.path.isfile(src):
                total_orig += os.path.getsize(src)
                th = generate_gallery_thumbnail(src)
                if th and os.path.isfile(th):
                    generated += 1
                    total_thumb += os.path.getsize(th)
        saved_mb = max(0.0, (total_orig - total_thumb) / (1024 * 1024))
        log_admin_audit('gallery_optimize_thumbs', f'generated={generated}')
        flash(f'Berhasil mengoptimasi {generated} thumbnail 640px (hemat ~{saved_mb:.1f} MB transfer grid mobile).', 'success')
        return redirect(url_for('admin_gallery'))

    @app.route('/admin/gallery/create', methods=['GET', 'POST'])
    @login_required
    def admin_gallery_create():
        max_order_item = GalleryItem.query.order_by(GalleryItem.sort_order.desc()).first()
        next_suggested_order = (max_order_item.sort_order + 1) if max_order_item else 1
        existing_categories = sorted(c[0] for c in db.session.query(GalleryItem.category).distinct().all() if c[0])

        if request.method == 'POST':
            images = request.files.getlist('image_files[]')
            titles = request.form.getlist('image_titles[]')
            descriptions = request.form.getlist('image_descriptions[]')
            categories = request.form.getlist('image_categories[]')
            sort_orders = request.form.getlist('image_sort_orders[]')
            is_actives = request.form.getlist('image_is_actives[]')

            if not images or (len(images) == 1 and images[0].filename == ''):
                flash('Minimal wajib mengunggah satu gambar.', 'danger')
                return render_template('admin/edit_gallery.html', item=None, next_order=next_suggested_order, categories_list=existing_categories), 400

            if len(images) > 20:
                flash('Maksimal 20 foto per unggahan sekaligus.', 'danger')
                return render_template('admin/edit_gallery.html', item=None, next_order=next_suggested_order, categories_list=existing_categories), 400

            auto_enhance = request.form.get('auto_enhance') == 'on'
            apply_wm = request.form.get('apply_watermark') == 'on'
            s = SiteSetting.query.first()
            wm_text = (s.company_name if s and s.company_name else 'Surya Abadi Printing') if apply_wm else ''

            success_count = 0
            for index, img in enumerate(images):
                if img and img.filename:
                    p = save_file(img, 'gallery', auto_enhance=auto_enhance, watermark_text=wm_text)
                    if p:
                        title_input = clean_text(titles[index], 200) if index < len(titles) else ''
                        if not title_input:
                            orig_name = os.path.splitext(secure_filename(img.filename))[0]
                            item_title = orig_name.replace('-', ' ').replace('_', ' ').title() or 'Foto Produk'
                        else:
                            item_title = title_input

                        item_desc = clean_text(descriptions[index], 2000) if index < len(descriptions) else ''
                        item_cat = clean_text(categories[index], 100) if index < len(categories) else ''
                        raw_order = sort_orders[index] if index < len(sort_orders) else ''
                        item_order = parse_int(raw_order, next_suggested_order + success_count)
                        item_active = (is_actives[index] == '1') if index < len(is_actives) else False

                        db.session.add(GalleryItem(
                            title=item_title,
                            description=item_desc,
                            category=item_cat,
                            image_path=p,
                            is_active=item_active,
                            sort_order=item_order
                        ))
                        success_count += 1
                    else:
                        flash(f'Gagal memproses file {secure_filename(img.filename) or "gambar"} (pastikan gambar valid maks 15MB).', 'warning')

            if success_count > 0:
                db.session.commit()
                flash(f'Berhasil menambahkan {success_count} produk baru ke galeri.', 'success')
                return redirect(url_for('admin_gallery'))

            flash('Tidak ada foto yang berhasil diunggah.', 'danger')
            return render_template('admin/edit_gallery.html', item=None, next_order=next_suggested_order, categories_list=existing_categories), 400

        return render_template('admin/edit_gallery.html', item=None, next_order=next_suggested_order, categories_list=existing_categories)

    @app.route('/admin/gallery/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_gallery_edit(id):
        item = db.get_or_404(GalleryItem, id)
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 200)
            if not title:
                flash('Judul foto wajib diisi.', 'danger')
                return render_template('admin/edit_gallery.html', item=item), 400

            item.title       = title
            item.description = clean_text(request.form.get('description', ''), 2000)
            item.category    = clean_text(request.form.get('category', ''), 100)
            item.is_active   = request.form.get('is_active') == 'on'
            item.sort_order  = parse_int(request.form.get('sort_order'), 0)

            img = request.files.get('image_file')
            if img and img.filename:
                p = save_file(img, 'gallery')
                if not p:
                    db.session.rollback()
                    flash('Format file gambar tidak valid (maks 15MB).', 'danger')
                    return render_template('admin/edit_gallery.html', item=item), 400
                old_path = item.image_path
                item.image_path = p
                item.crop_data = None
                db.session.commit()
                delete_file(old_path)
                flash('Foto galeri berhasil diperbarui.', 'success')
                return redirect(url_for('admin_gallery'))

            db.session.commit()
            flash('Foto galeri berhasil diperbarui.', 'success')
            return redirect(url_for('admin_gallery'))
        return render_template('admin/edit_gallery.html', item=item)

    @app.route('/admin/gallery/edit-image/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_gallery_image_editor(id):
        item = db.get_or_404(GalleryItem, id)

        if request.method == 'POST':
            image_data = request.form.get('edited_image_base64', '')
            if image_data:
                try:
                    if ',' not in image_data:
                        raise ValueError('Format data gambar tidak valid.')
                    header, encoded = image_data.split(',', 1)
                    if not re.match(r'^data:image/(png|jpeg|jpg|webp);base64$', header.strip(), flags=re.IGNORECASE):
                        raise ValueError('Tipe MIME gambar tidak diizinkan.')
                    if len(encoded) > int(MAX_EDITOR_BASE64_BYTES * 1.4):
                        raise ValueError('Ukuran gambar terlalu besar.')

                    data = base64.b64decode(encoded, validate=True)
                    if len(data) > MAX_EDITOR_BASE64_BYTES or not _detect_image_magic(data):
                        raise ValueError('Konten gambar tidak valid.')
                    if _contains_suspicious_payload(data):
                        raise ValueError('Konten file ditolak.')
                    if Image is None:
                        raise RuntimeError('Pillow tidak tersedia.')

                    with Image.open(BytesIO(data)) as verify_img:
                        verify_img.verify()

                    with Image.open(BytesIO(data)) as img:
                        if img.mode != 'RGB':
                            img = img.convert('RGB')
                        max_size = 3000
                        if img.width > max_size or img.height > max_size:
                            img.thumbnail((max_size, max_size), Image.Resampling.LANCZOS)

                        os.makedirs(PROTECTED_GALLERY_DIR, exist_ok=True)
                        new_filename = f"{uuid.uuid4().hex}.webp"
                        new_absolute_path = os.path.join(PROTECTED_GALLERY_DIR, new_filename)
                        img.save(new_absolute_path, format='WEBP', quality=92, method=6, optimize=True)
                        generate_gallery_thumbnail(new_absolute_path)

                    old_path = item.image_path
                    item.image_path = f"/protected/gallery/{new_filename}"
                    item.crop_data = None
                    db.session.commit()

                    if old_path:
                        delete_file(old_path)

                    flash('Foto galeri berhasil disunting!', 'success')
                    return redirect(url_for('admin_gallery'))

                except Exception as exc:
                    db.session.rollback()
                    logger.error("Failed to save edited gallery image id=%s: %s", id, exc)
                    flash('Gagal menyimpan gambar hasil edit. Pastikan file gambar valid.', 'danger')
                    return redirect(url_for('admin_gallery'))

        file_id = secure_filename(item.image_path.split('/')[-1])
        file_id_clean = os.path.splitext(file_id)[0]
        absolute_path = os.path.join(PROTECTED_GALLERY_DIR, f"{file_id_clean}.webp")

        if not os.path.exists(absolute_path) and os.path.exists(PROTECTED_GALLERY_DIR):
            for ext in ('jpg', 'jpeg', 'png'):
                cand = os.path.join(PROTECTED_GALLERY_DIR, f"{file_id_clean}.{ext}")
                if os.path.exists(cand):
                    absolute_path = cand
                    break

        editor_image_base64 = ""
        if Image is not None and os.path.exists(absolute_path) and _is_path_within(PROTECTED_GALLERY_DIR, absolute_path):
            try:
                with Image.open(absolute_path) as orig_img:
                    preview_img = orig_img.copy()
                    if preview_img.mode != 'RGB':
                        preview_img = preview_img.convert('RGB')
                    view_max_size = 2000
                    if preview_img.width > view_max_size or preview_img.height > view_max_size:
                        preview_img.thumbnail((view_max_size, view_max_size), Image.Resampling.LANCZOS)

                    buffered = BytesIO()
                    preview_img.save(buffered, format="JPEG", quality=90, optimize=True)
                    img_str = base64.b64encode(buffered.getvalue()).decode('utf-8')
                    editor_image_base64 = f"data:image/jpeg;base64,{img_str}"
            except Exception as exc:
                logger.error("Gagal generate safe viewport stream id=%s: %s", id, exc)

        return render_template('admin/edit_image_filters.html', item=item, safe_viewport=editor_image_base64)

    @app.route('/admin/gallery/crop/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_gallery_crop(id):
        item = db.get_or_404(GalleryItem, id)
        if request.method == 'POST':
            coords = validate_crop_coords(request.form.get('crop_coords', ''))
            if coords:
                item.crop_data = coords
                db.session.commit()
                flash('Koordinat tampilan foto berhasil diperbarui!', 'success')
                return redirect(url_for('admin_gallery'))
            flash('Gagal: Koordinat fokus foto tidak valid.', 'danger')
            return render_template('admin/crop_gallery.html', item=item), 400
        return render_template('admin/crop_gallery.html', item=item)

    @app.route('/admin/gallery/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_gallery_delete(id):
        item = db.get_or_404(GalleryItem, id)
        old_path = item.image_path
        db.session.delete(item)
        db.session.commit()
        delete_file(old_path)
        flash('Foto berhasil dihapus.', 'success')
        return redirect(url_for('admin_gallery'))

    # -----------------------------------------------------------------------
    # Why Choose Us
    # -----------------------------------------------------------------------

    @app.route('/admin/why')
    @login_required
    def admin_why():
        return render_template('admin/why.html', why_items=WhyChooseUs.query.order_by(WhyChooseUs.sort_order).all())

    @app.route('/admin/why/create', methods=['GET', 'POST'])
    @login_required
    def admin_why_create():
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 200)
            if not title:
                flash('Judul wajib diisi.', 'danger')
                return render_template('admin/edit_why.html', w=None), 400
            db.session.add(WhyChooseUs(
                title=title,
                description=clean_text(request.form.get('description', ''), 2000),
                icon=sanitize_icon(request.form.get('icon', ''), 'bi-check-circle-fill'),
                is_active=request.form.get('is_active') == 'on',
                sort_order=parse_int(request.form.get('sort_order'), 0),
            ))
            db.session.commit()
            flash('Item berhasil ditambahkan.', 'success')
            return redirect(url_for('admin_why'))
        return render_template('admin/edit_why.html', w=None)

    @app.route('/admin/why/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_why_edit(id):
        item = db.get_or_404(WhyChooseUs, id)
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 200)
            if not title:
                flash('Judul wajib diisi.', 'danger')
                return render_template('admin/edit_why.html', w=item), 400
            item.title       = title
            item.description = clean_text(request.form.get('description', ''), 2000)
            item.icon        = sanitize_icon(request.form.get('icon', ''), 'bi-check-circle-fill')
            item.is_active   = request.form.get('is_active') == 'on'
            item.sort_order  = parse_int(request.form.get('sort_order'), 0)
            db.session.commit()
            flash('Item berhasil diperbarui.', 'success')
            return redirect(url_for('admin_why'))
        return render_template('admin/edit_why.html', w=item)

    @app.route('/admin/why/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_why_delete(id):
        item = db.get_or_404(WhyChooseUs, id)
        db.session.delete(item)
        db.session.commit()
        flash('Item berhasil dihapus.', 'success')
        return redirect(url_for('admin_why'))

    # -----------------------------------------------------------------------
    # Inbox Leads / Mini-CRM
    # -----------------------------------------------------------------------

    ALLOWED_LEAD_STATUSES = {'baru', 'followup', 'penawaran', 'deal', 'batal'}

    @app.route('/admin/leads')
    @login_required
    def admin_leads():
        status_filter = (request.args.get('status') or '').strip().lower()
        type_filter = (request.args.get('type') or '').strip().lower()
        q = LeadInquiry.query
        if status_filter in ALLOWED_LEAD_STATUSES:
            q = q.filter_by(status=status_filter)
        if type_filter in ('contact', 'rfq'):
            q = q.filter_by(lead_type=type_filter)
        leads = q.order_by(LeadInquiry.created_at.desc()).all()
        return render_template(
            'admin/leads.html',
            leads=leads,
            status_filter=status_filter,
            type_filter=type_filter,
        )

    @app.route('/admin/leads/update/<int:id>', methods=['POST'])
    @login_required
    def admin_lead_update(id):
        lead = db.get_or_404(LeadInquiry, id)
        new_status = (request.form.get('status') or '').strip().lower()
        if new_status not in ALLOWED_LEAD_STATUSES:
            if request.headers.get('HX-Request') == 'true':
                return '<div class="text-danger small">Status tidak valid.</div>', 400
            flash('Status lead tidak valid.', 'danger')
            return redirect(url_for('admin_leads')), 400
        lead.status = new_status
        lead.notes = clean_text(request.form.get('notes', ''), 2000)
        db.session.commit()

        # HTMX partial response: update status cell cleanly without full page reload
        if request.headers.get('HX-Request') == 'true':
            return render_template('admin/partials/_lead_status_form.html', ld=lead, saved=True)

        flash(f'Status lead #{lead.id} berhasil diperbarui.', 'success')
        return redirect(url_for('admin_leads'))

    @app.route('/admin/leads/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_lead_delete(id):
        lead = db.get_or_404(LeadInquiry, id)
        db.session.delete(lead)
        db.session.commit()
        flash('Data lead berhasil dihapus.', 'success')
        return redirect(url_for('admin_leads'))

    @app.route('/admin/leads/export.csv')
    @login_required
    def admin_leads_export():
        leads = LeadInquiry.query.order_by(LeadInquiry.created_at.desc()).all()
        buf = StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            'ID', 'Tanggal', 'Tipe', 'Status', 'Nama', 'Perusahaan', 'Telepon',
            'Email', 'Produk', 'Bahan', 'Ukuran', 'Qty', 'Finishing', 'Deadline',
            'Subjek', 'Pesan', 'Catatan Admin'
        ])
        for ld in leads:
            writer.writerow([
                ld.id,
                ld.created_at.strftime('%Y-%m-%d %H:%M') if ld.created_at else '',
                csv_safe_cell(ld.lead_type),
                csv_safe_cell(ld.status),
                csv_safe_cell(ld.nama),
                csv_safe_cell(ld.perusahaan),
                csv_safe_cell(ld.telepon),
                csv_safe_cell(ld.email),
                csv_safe_cell(ld.produk),
                csv_safe_cell(ld.bahan),
                csv_safe_cell(ld.ukuran),
                csv_safe_cell(ld.qty),
                csv_safe_cell(ld.finishing),
                csv_safe_cell(ld.deadline),
                csv_safe_cell(ld.subjek),
                csv_safe_cell(ld.pesan),
                csv_safe_cell(ld.notes),
            ])
        filename = f"leads_surya_abadi_{datetime.now().strftime('%Y%m%d')}.csv"
        return Response(
            buf.getvalue(),
            mimetype='text/csv; charset=utf-8',
            headers={'Content-Disposition': f'attachment; filename="{filename}"'}
        )

    # -----------------------------------------------------------------------
    # Quotation Print-to-PDF Generator
    # -----------------------------------------------------------------------

    @app.route('/admin/leads/<int:id>/quotation')
    @login_required
    def admin_lead_quotation(id):
        lead = db.get_or_404(LeadInquiry, id)
        s = SiteSetting.query.first()
        quote_no = f"QT-{datetime.now().strftime('%Y%m')}-{lead.id:04d}"
        today_str = datetime.now().strftime('%d %B %Y')
        return render_template(
            'admin/quotation_print.html',
            lead=lead,
            s=s,
            quote_no=quote_no,
            today_str=today_str,
        )

    # -----------------------------------------------------------------------
    # CMS Landing Page Builder Pro
    # -----------------------------------------------------------------------

    @app.route('/admin/landing-pages')
    @login_required
    def admin_landing_pages():
        pages = LandingPage.query.order_by(LandingPage.created_at.desc()).all()
        return render_template('admin/landing_pages.html', pages=pages)

    @app.route('/admin/landing-pages/create', methods=['GET', 'POST'])
    @login_required
    def admin_landing_page_create():
        categories_list = sorted(c[0] for c in db.session.query(GalleryItem.category).distinct().all() if c[0])
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 200)
            raw_slug = request.form.get('slug') or title
            slug = sanitize_slug(raw_slug)
            if not title or not slug:
                flash('Judul dan Slug URL wajib diisi (huruf kecil, angka, tanda hubung).', 'danger')
                return render_template('admin/edit_landing_page.html', lp=None, categories_list=categories_list), 400
            if LandingPage.query.filter_by(slug=slug).first():
                flash(f'Slug "{slug}" sudah digunakan. Gunakan slug lain.', 'danger')
                return render_template('admin/edit_landing_page.html', lp=None, categories_list=categories_list), 400

            raw_wa_conv = (request.form.get('ads_conv_wa') or '').strip()
            clean_wa_conv = sanitize_ads_conv(raw_wa_conv)
            if raw_wa_conv and not clean_wa_conv:
                flash('Format Google Ads WA Conversion tidak valid (contoh: AW-951813749/AbCdEf12345).', 'danger')
                return render_template('admin/edit_landing_page.html', lp=None, categories_list=categories_list), 400

            raw_tel_conv = (request.form.get('ads_conv_tel') or '').strip()
            clean_tel_conv = sanitize_ads_conv(raw_tel_conv)
            if raw_tel_conv and not clean_tel_conv:
                flash('Format Google Ads Telp Conversion tidak valid (contoh: AW-951813749/AbCdEf12345).', 'danger')
                return render_template('admin/edit_landing_page.html', lp=None, categories_list=categories_list), 400

            raw_pixel = (request.form.get('meta_pixel_id') or '').strip()
            clean_pixel = sanitize_meta_pixel(raw_pixel)
            if raw_pixel and not clean_pixel:
                flash('Format Meta Pixel ID harus 10–25 digit angka.', 'danger')
                return render_template('admin/edit_landing_page.html', lp=None, categories_list=categories_list), 400

            hero_path = None
            hero_img = request.files.get('hero_image_file')
            if hero_img and hero_img.filename:
                hero_path = save_file(hero_img, 'landing')
                if not hero_path:
                    flash('Format Hero Image tidak valid (JPG/PNG/WEBP valid, maks 5MB).', 'danger')
                    return render_template('admin/edit_landing_page.html', lp=None, categories_list=categories_list), 400

            lp = LandingPage(
                slug=slug,
                title=title,
                headline=clean_text(request.form.get('headline', ''), 300),
                subheadline=clean_text(request.form.get('subheadline', ''), 2000),
                whatsapp_text=clean_text(request.form.get('whatsapp_text', ''), 500),
                hero_image_path=hero_path,
                gallery_category=clean_text(request.form.get('gallery_category', ''), 100),
                benefits_text=clean_text(request.form.get('benefits_text', ''), 3000),
                ads_conv_wa=clean_wa_conv,
                ads_conv_tel=clean_tel_conv,
                meta_pixel_id=clean_pixel,
                is_active=request.form.get('is_active') == 'on',
            )
            db.session.add(lp)
            db.session.commit()
            log_admin_audit('lp_created', f'/lp/{lp.slug}')
            flash(f'Landing page /lp/{lp.slug} berhasil dibuat!', 'success')
            return redirect(url_for('admin_landing_pages'))
        return render_template('admin/edit_landing_page.html', lp=None, categories_list=categories_list)

    @app.route('/admin/landing-pages/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_landing_page_edit(id):
        lp = db.get_or_404(LandingPage, id)
        categories_list = sorted(c[0] for c in db.session.query(GalleryItem.category).distinct().all() if c[0])
        if request.method == 'POST':
            title = clean_text(request.form.get('title', ''), 200)
            slug = sanitize_slug(request.form.get('slug') or title)
            if not title or not slug:
                flash('Judul dan Slug URL wajib diisi.', 'danger')
                return render_template('admin/edit_landing_page.html', lp=lp, categories_list=categories_list), 400
            dup = LandingPage.query.filter(LandingPage.slug == slug, LandingPage.id != lp.id).first()
            if dup:
                flash(f'Slug "{slug}" sudah dipakai landing page lain.', 'danger')
                return render_template('admin/edit_landing_page.html', lp=lp, categories_list=categories_list), 400

            raw_wa_conv = (request.form.get('ads_conv_wa') or '').strip()
            clean_wa_conv = sanitize_ads_conv(raw_wa_conv)
            if raw_wa_conv and not clean_wa_conv:
                flash('Format Google Ads WA Conversion tidak valid.', 'danger')
                return render_template('admin/edit_landing_page.html', lp=lp, categories_list=categories_list), 400

            raw_tel_conv = (request.form.get('ads_conv_tel') or '').strip()
            clean_tel_conv = sanitize_ads_conv(raw_tel_conv)
            if raw_tel_conv and not clean_tel_conv:
                flash('Format Google Ads Telp Conversion tidak valid.', 'danger')
                return render_template('admin/edit_landing_page.html', lp=lp, categories_list=categories_list), 400

            raw_pixel = (request.form.get('meta_pixel_id') or '').strip()
            clean_pixel = sanitize_meta_pixel(raw_pixel)
            if raw_pixel and not clean_pixel:
                flash('Format Meta Pixel ID harus 10–25 digit angka.', 'danger')
                return render_template('admin/edit_landing_page.html', lp=lp, categories_list=categories_list), 400

            lp.slug = slug
            lp.title = title
            lp.headline = clean_text(request.form.get('headline', ''), 300)
            lp.subheadline = clean_text(request.form.get('subheadline', ''), 2000)
            lp.whatsapp_text = clean_text(request.form.get('whatsapp_text', ''), 500)
            lp.gallery_category = clean_text(request.form.get('gallery_category', ''), 100)
            lp.benefits_text = clean_text(request.form.get('benefits_text', ''), 3000)
            lp.ads_conv_wa = clean_wa_conv
            lp.ads_conv_tel = clean_tel_conv
            lp.meta_pixel_id = clean_pixel
            lp.is_active = request.form.get('is_active') == 'on'

            hero_img = request.files.get('hero_image_file')
            if hero_img and hero_img.filename:
                new_hero = save_file(hero_img, 'landing')
                if not new_hero:
                    db.session.rollback()
                    flash('Format Hero Image tidak valid.', 'danger')
                    return render_template('admin/edit_landing_page.html', lp=lp, categories_list=categories_list), 400
                old_hero = lp.hero_image_path
                lp.hero_image_path = new_hero
                db.session.commit()
                delete_file(old_hero)
                log_admin_audit('lp_updated', f'/lp/{lp.slug}')
                flash('Landing page berhasil diperbarui.', 'success')
                return redirect(url_for('admin_landing_pages'))

            db.session.commit()
            log_admin_audit('lp_updated', f'/lp/{lp.slug}')
            flash('Landing page berhasil diperbarui.', 'success')
            return redirect(url_for('admin_landing_pages'))
        return render_template('admin/edit_landing_page.html', lp=lp, categories_list=categories_list)

    @app.route('/admin/landing-pages/duplicate/<int:id>', methods=['POST'])
    @login_required
    def admin_landing_page_duplicate(id):
        orig = db.get_or_404(LandingPage, id)
        base_slug = sanitize_slug(f"{orig.slug}-copy")
        cand_slug = base_slug
        n = 2
        while LandingPage.query.filter_by(slug=cand_slug).first():
            cand_slug = sanitize_slug(f"{orig.slug}-copy-{n}")
            n += 1
        clone = LandingPage(
            slug=cand_slug,
            title=f"{orig.title} (Salinan)",
            headline=orig.headline,
            subheadline=orig.subheadline,
            whatsapp_text=orig.whatsapp_text,
            hero_image_path=orig.hero_image_path,
            gallery_category=orig.gallery_category,
            benefits_text=orig.benefits_text,
            ads_conv_wa=orig.ads_conv_wa,
            ads_conv_tel=orig.ads_conv_tel,
            meta_pixel_id=orig.meta_pixel_id,
            is_active=False,
        )
        db.session.add(clone)
        db.session.commit()
        log_admin_audit('lp_duplicated', f'/lp/{orig.slug} -> /lp/{clone.slug}')
        flash(f'Landing page berhasil diduplikasi ke /lp/{clone.slug} (status Nonaktif).', 'success')
        return redirect(url_for('admin_landing_pages'))

    @app.route('/admin/landing-pages/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_landing_page_delete(id):
        lp = db.get_or_404(LandingPage, id)
        slug = lp.slug
        db.session.delete(lp)
        db.session.commit()
        log_admin_audit('lp_deleted', f'/lp/{slug}')
        flash('Landing page berhasil dihapus.', 'success')
        return redirect(url_for('admin_landing_pages'))

    # -----------------------------------------------------------------------
    # CMS FAQ & Testimonials
    # -----------------------------------------------------------------------

    @app.route('/admin/faqs')
    @login_required
    def admin_faqs():
        return render_template('admin/faqs.html', faqs=FaqItem.query.order_by(FaqItem.sort_order).all())

    @app.route('/admin/faqs/create', methods=['GET', 'POST'])
    @login_required
    def admin_faq_create():
        if request.method == 'POST':
            q = clean_text(request.form.get('question', ''), 300)
            a = clean_text(request.form.get('answer', ''), 3000)
            if not q or not a:
                flash('Pertanyaan dan Jawaban wajib diisi.', 'danger')
                return render_template('admin/edit_faq.html', faq=None), 400
            db.session.add(FaqItem(
                question=q,
                answer=a,
                is_active=request.form.get('is_active') == 'on',
                sort_order=parse_int(request.form.get('sort_order'), 0),
            ))
            db.session.commit()
            flash('FAQ berhasil ditambahkan.', 'success')
            return redirect(url_for('admin_faqs'))
        return render_template('admin/edit_faq.html', faq=None)

    @app.route('/admin/faqs/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_faq_edit(id):
        faq = db.get_or_404(FaqItem, id)
        if request.method == 'POST':
            q = clean_text(request.form.get('question', ''), 300)
            a = clean_text(request.form.get('answer', ''), 3000)
            if not q or not a:
                flash('Pertanyaan dan Jawaban wajib diisi.', 'danger')
                return render_template('admin/edit_faq.html', faq=faq), 400
            faq.question = q
            faq.answer = a
            faq.is_active = request.form.get('is_active') == 'on'
            faq.sort_order = parse_int(request.form.get('sort_order'), 0)
            db.session.commit()
            flash('FAQ berhasil diperbarui.', 'success')
            return redirect(url_for('admin_faqs'))
        return render_template('admin/edit_faq.html', faq=faq)

    @app.route('/admin/faqs/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_faq_delete(id):
        faq = db.get_or_404(FaqItem, id)
        db.session.delete(faq)
        db.session.commit()
        flash('FAQ berhasil dihapus.', 'success')
        return redirect(url_for('admin_faqs'))

    @app.route('/admin/testimonials')
    @login_required
    def admin_testimonials():
        return render_template(
            'admin/testimonials.html',
            testimonials=Testimonial.query.order_by(Testimonial.sort_order).all()
        )

    @app.route('/admin/testimonials/create', methods=['GET', 'POST'])
    @login_required
    def admin_testimonial_create():
        if request.method == 'POST':
            client_name = clean_text(request.form.get('client_name', ''), 150)
            quote_text = clean_text(request.form.get('quote', ''), 2000)
            if not client_name or not quote_text:
                flash('Nama klien dan isi testimoni wajib diisi.', 'danger')
                return render_template('admin/edit_testimonial.html', t=None), 400
            db.session.add(Testimonial(
                client_name=client_name,
                company=clean_text(request.form.get('company', ''), 200),
                rating=parse_int(request.form.get('rating'), 5, min_val=1, max_val=5),
                quote=quote_text,
                is_active=request.form.get('is_active') == 'on',
                sort_order=parse_int(request.form.get('sort_order'), 0),
            ))
            db.session.commit()
            flash('Testimoni berhasil ditambahkan.', 'success')
            return redirect(url_for('admin_testimonials'))
        return render_template('admin/edit_testimonial.html', t=None)

    @app.route('/admin/testimonials/edit/<int:id>', methods=['GET', 'POST'])
    @login_required
    def admin_testimonial_edit(id):
        t = db.get_or_404(Testimonial, id)
        if request.method == 'POST':
            client_name = clean_text(request.form.get('client_name', ''), 150)
            quote_text = clean_text(request.form.get('quote', ''), 2000)
            if not client_name or not quote_text:
                flash('Nama klien dan isi testimoni wajib diisi.', 'danger')
                return render_template('admin/edit_testimonial.html', t=t), 400
            t.client_name = client_name
            t.company = clean_text(request.form.get('company', ''), 200)
            t.rating = parse_int(request.form.get('rating'), 5, min_val=1, max_val=5)
            t.quote = quote_text
            t.is_active = request.form.get('is_active') == 'on'
            t.sort_order = parse_int(request.form.get('sort_order'), 0)
            db.session.commit()
            flash('Testimoni berhasil diperbarui.', 'success')
            return redirect(url_for('admin_testimonials'))
        return render_template('admin/edit_testimonial.html', t=t)

    @app.route('/admin/testimonials/delete/<int:id>', methods=['POST'])
    @login_required
    def admin_testimonial_delete(id):
        t = db.get_or_404(Testimonial, id)
        db.session.delete(t)
        db.session.commit()
        flash('Testimoni berhasil dihapus.', 'success')
        return redirect(url_for('admin_testimonials'))

    # -----------------------------------------------------------------------
    # Security Center: Audit Log & 1-Click WAL-Safe DB Backup Download
    # -----------------------------------------------------------------------

    @app.route('/admin/security')
    @login_required
    def admin_security():
        logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(60).all()
        db_uri = current_app.config.get('SQLALCHEMY_DATABASE_URI', '')
        db_size_kb = 0.0
        if db_uri.startswith('sqlite:///'):
            db_path = db_uri.replace('sqlite:///', '', 1)
            if os.path.isfile(db_path):
                db_size_kb = os.path.getsize(db_path) / 1024.0
        return render_template('admin/security.html', logs=logs, db_size_kb=db_size_kb)

    @app.route('/admin/security/backup-db', methods=['POST'])
    @login_required
    def admin_security_backup_db():
        db_uri = current_app.config.get('SQLALCHEMY_DATABASE_URI', '')
        if not db_uri.startswith('sqlite:///'):
            flash('Fitur backup langsung hanya untuk database SQLite.', 'warning')
            return redirect(url_for('admin_security'))

        src_path = db_uri.replace('sqlite:///', '', 1)
        if not os.path.isfile(src_path):
            flash('File database tidak ditemukan.', 'danger')
            return redirect(url_for('admin_security'))

        tmp_fd, tmp_path = tempfile.mkstemp(suffix='.db')
        os.close(tmp_fd)
        try:
            src_conn = sqlite3.connect(src_path, timeout=20.0)
            dst_conn = sqlite3.connect(tmp_path)
            try:
                with dst_conn:
                    src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()

            with open(tmp_path, 'rb') as f:
                raw_db = f.read()
            gz_bytes = gzip.compress(raw_db, compresslevel=9)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        log_admin_audit('db_backup_downloaded', f'size={len(gz_bytes)}B')
        fname = f"surya_abadi_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db.gz"
        return Response(
            gz_bytes,
            mimetype='application/gzip',
            headers={'Content-Disposition': f'attachment; filename="{fname}"'}
        )
