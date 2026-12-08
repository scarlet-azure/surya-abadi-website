import os
import re
import sys
import json
import shutil
import tempfile
import unittest
from io import BytesIO
from unittest.mock import patch, MagicMock

# Isolate test suite onto a temporary SQLite DB BEFORE importing app!
TEST_TMPDIR = tempfile.mkdtemp(prefix='sap_qa_suite_')
TEST_DB_PATH = os.path.join(TEST_TMPDIR, 'test_qa.db')
os.environ['DATABASE_URL'] = f'sqlite:///{TEST_DB_PATH}'
os.environ['SECRET_KEY'] = 'qa-test-secret-key-at-least-32-characters-long-0123456789'

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)
venv_site = os.path.join(ROOT_DIR, 'venv', 'lib', 'python3.12', 'site-packages')
if os.path.isdir(venv_site) and venv_site not in sys.path:
    sys.path.append(venv_site)

from app import (  # noqa: E402
    app, db, AdminUser, SiteSetting, Banner, Service,
    GalleryItem, ClientLogo, WhyChooseUs, RateLimitEntry,
    LandingPage, LeadInquiry, FaqItem, Testimonial, AuditLog,
    normalize_maps_url, sanitize_url, sanitize_ga_id, sanitize_icon,
    sanitize_ads_conv, sanitize_meta_pixel,
    sanitize_slug, csv_safe_cell,
    validate_crop_coords, parse_int, validate_password_strength,
    _detect_image_magic, _contains_suspicious_payload, delete_file,
)
from werkzeug.security import generate_password_hash  # noqa: E402


def tearDownModule():
    with app.app_context():
        db.session.remove()
        db.engine.dispose()
    shutil.rmtree(TEST_TMPDIR, ignore_errors=True)


def extract_csrf(html_bytes: bytes) -> str:
    html = html_bytes.decode('utf-8', errors='replace')
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    return m.group(1) if m else ''


class TestSecurityHelpersAndEdgeCases(unittest.TestCase):
    def test_sanitize_url_blocks_dangerous_schemes(self):
        self.assertEqual(sanitize_url('javascript:alert(1)', allow_relative=True), '')
        self.assertEqual(sanitize_url('data:text/html,<script>alert(1)</script>', allow_relative=True), '')
        self.assertEqual(sanitize_url('vbscript:msgbox(1)', allow_relative=True), '')
        self.assertEqual(sanitize_url('//evil.com/phish', allow_relative=True), '')
        self.assertEqual(sanitize_url('#layanan', allow_relative=True), '#layanan')
        self.assertEqual(sanitize_url('/galeri', allow_relative=True), '/galeri')
        self.assertEqual(sanitize_url('https://example.com/a', allow_relative=False), 'https://example.com/a')
        self.assertEqual(sanitize_url('/galeri', allow_relative=False), '')

    def test_normalize_maps_url_strips_iframe_and_quotes_and_blocks_evil_hosts(self):
        broken_db_val = 'https://www.google.com/maps/embed?pb=!1m18!5m2!1sen!2sid"'
        self.assertEqual(
            normalize_maps_url(broken_db_val),
            'https://www.google.com/maps/embed?pb=!1m18!5m2!1sen!2sid'
        )
        iframe_html = '<iframe src="https://www.google.com/maps/embed?pb=abc123" width="600"></iframe>'
        self.assertEqual(normalize_maps_url(iframe_html), 'https://www.google.com/maps/embed?pb=abc123')
        self.assertEqual(normalize_maps_url('https://evil.com/maps/embed?pb=1'), '')
        self.assertEqual(normalize_maps_url('javascript:alert(1)'), '')
        place_url = 'https://www.google.com/maps/place/Surya+Abadi+Printing/@-6.15,106.8,17z'
        out = normalize_maps_url(place_url)
        self.assertIn('output=embed', out)
        self.assertNotIn('YOUR_API_KEY', out)

    def test_ga_id_and_icon_validation(self):
        self.assertEqual(sanitize_ga_id('G-ABC1234567'), 'G-ABC1234567')
        self.assertEqual(sanitize_ga_id('AW-951813749'), 'AW-951813749')
        self.assertEqual(sanitize_ga_id("G-123');alert(1);//"), '')
        self.assertEqual(sanitize_icon('bi-printer-fill'), 'bi-printer-fill')
        self.assertEqual(sanitize_icon('bi-x" onclick="alert(1)', 'bi-printer'), 'bi-printer')

    def test_crop_coords_edge_cases(self):
        self.assertEqual(validate_crop_coords('0,0,100,100'), '0.0000,0.0000,100.0000,100.0000')
        self.assertIsNone(validate_crop_coords('0,0,0,0'))
        self.assertIsNone(validate_crop_coords('10,10,-5,50'))
        self.assertIsNone(validate_crop_coords('NaN,0,50,50'))
        self.assertIsNone(validate_crop_coords('inf,0,50,50'))
        self.assertIsNone(validate_crop_coords('1,2,3'))
        self.assertIsNone(validate_crop_coords('a,b,c,d'))

    def test_parse_int_edge_cases(self):
        self.assertEqual(parse_int('42'), 42)
        self.assertEqual(parse_int('abc', default=5), 5)
        self.assertEqual(parse_int('-10', default=0, min_val=0), 0)
        self.assertEqual(parse_int('9999999999', max_val=999999), 999999)
        self.assertEqual(parse_int(None, default=1), 1)

    def test_password_policy(self):
        self.assertIsNotNone(validate_password_strength('short'))
        self.assertIsNotNone(validate_password_strength('alllowercase1!'))
        self.assertIsNotNone(validate_password_strength('ALLUPPERCASE1!'))
        self.assertIsNotNone(validate_password_strength('NoDigitsHere!!'))
        self.assertIsNotNone(validate_password_strength('NoSymbols12345'))
        self.assertIsNone(validate_password_strength('Str0ng!Pass2026'))

    def test_file_magic_and_payload_scanning(self):
        png_magic = b'\x89PNG\r\n\x1a\n' + b'\x00' * 32
        jpg_magic = b'\xff\xd8\xff\xe0' + b'\x00' * 32
        webp_magic = b'RIFF\x10\x00\x00\x00WEBP' + b'\x00' * 16
        svg_xss = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
        php_polyglot = png_magic + b'<?php system($_GET["c"]); ?>'
        exe_fake = b'MZ\x90\x00' + b'\x00' * 32

        self.assertEqual(_detect_image_magic(png_magic), 'png')
        self.assertEqual(_detect_image_magic(jpg_magic), 'jpeg')
        self.assertEqual(_detect_image_magic(webp_magic), 'webp')
        self.assertIsNone(_detect_image_magic(svg_xss))
        self.assertIsNone(_detect_image_magic(exe_fake))

        self.assertFalse(_contains_suspicious_payload(png_magic))
        self.assertTrue(_contains_suspicious_payload(php_polyglot))
        self.assertTrue(_contains_suspicious_payload(svg_xss))
        self.assertTrue(_contains_suspicious_payload(exe_fake))

    def test_delete_file_prevents_path_traversal(self):
        db_file = os.path.join(app.instance_path, 'surya_abadi.db')
        existed_before = os.path.exists(db_file)
        delete_file('/static/uploads/../../instance/surya_abadi.db')
        delete_file('/protected/gallery/../../instance/surya_abadi.db')
        self.assertEqual(os.path.exists(db_file), existed_before)


class TestAppIsolatedQA(unittest.TestCase):
    def setUp(self):
        self.upload_dir = tempfile.mkdtemp(prefix='sap_uploads_', dir=TEST_TMPDIR)
        self.orig_upload = app.config['UPLOAD_FOLDER']
        app.config['UPLOAD_FOLDER'] = self.upload_dir
        app.config['TESTING'] = True

        with app.app_context():
            db.drop_all()
            db.create_all()
            db.session.add(AdminUser(
                username='testadmin',
                password_hash=generate_password_hash('Admin@123'),
                display_name='QA Admin'
            ))
            db.session.add(SiteSetting(
                company_name='Surya Abadi "Test" <Printing>',
                phone1='081 118 1349',
                email1='info@suryaabadiprinting.com',
                whatsapp='6281118134900',
                maps_embed_url='https://www.google.com/maps/embed?pb=test123',
                seo_description='Desc with "quotes" and </script> test',
            ))
            db.session.add(Banner(title='Banner Satu', btn_text='Layanan', btn_url='#layanan', sort_order=1))
            db.session.add(Banner(title='Banner Dua', btn_text='Galeri', btn_url='/galeri', sort_order=2))
            db.session.add(Service(title='Service "Quoted" & <Tag>', icon='bi-layers', sort_order=1))
            db.session.add(GalleryItem(
                title='Sample Sticker',
                description='Detail stiker uji QA',
                image_path='/protected/gallery/nonexistent_qa.webp',
                category='Sticker',
                crop_data='0,0,0,0',  # Corrupt zero crop_data edge case!
                sort_order=1,
            ))
            db.session.commit()

        self.client = app.test_client()

    def tearDown(self):
        app.config['UPLOAD_FOLDER'] = self.orig_upload
        shutil.rmtree(self.upload_dir, ignore_errors=True)

    def _login(self, username='testadmin', password='Admin@123', next_url=''):
        url = '/admin/login' + (f'?next={next_url}' if next_url else '')
        r = self.client.get(url)
        token = extract_csrf(r.data)
        return self.client.post(url, data={
            'csrf_token': token,
            'username': username,
            'password': password,
            'next': next_url,
        }, follow_redirects=False)

    def test_public_pages_security_headers_and_seo(self):
        for route in ['/', '/layanan', '/galeri', '/promo', '/cetak-static-terpercaya', '/sitemap.xml', '/robots.txt', '/favicon.ico', '/favicon.png']:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f'Route {route} failed with {res.status_code}')
            self.assertEqual(res.headers.get('X-Content-Type-Options'), 'nosniff')
            self.assertIn('Content-Security-Policy', res.headers)
            res.close()

        # Verify HSTS and Secure cookie flags when behind HTTPS proxy
        https_res = self.client.get('/admin/login', headers={'X-Forwarded-Proto': 'https'})
        self.assertIn('Strict-Transport-Security', https_res.headers)
        self.assertEqual(https_res.headers.get('X-Frame-Options'), 'DENY')
        self.assertIn('no-store', https_res.headers.get('Cache-Control', ''))
        set_cookies = https_res.headers.getlist('Set-Cookie')
        self.assertTrue(any('Secure' in c and 'HttpOnly' in c for c in set_cookies))

    def test_homepage_jsonld_xss_and_single_h1(self):
        res = self.client.get('/')
        html = res.data.decode('utf-8')
        # Single H1 even with 2 banners
        self.assertEqual(len(re.findall(r'<h1\b', html)), 1)
        # Valid JSON-LD despite quotes and </script> in DB values
        ld_match = re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S)
        self.assertIsNotNone(ld_match)
        parsed = json.loads(ld_match.group(1))
        self.assertEqual(parsed['@type'], 'LocalBusiness')
        self.assertIn('Surya Abadi', parsed['name'])

    def test_promo_no_dummy_phone_and_galeri_canonical(self):
        promo_html = self.client.get('/promo').data.decode('utf-8')
        self.assertNotIn('6281234567890', promo_html)
        self.assertIn('6281118134900', promo_html)
        self.assertEqual(len(re.findall(r'<title>', promo_html)), 1)

        galeri_html = self.client.get('/galeri').data.decode('utf-8')
        self.assertIn('<link rel="canonical"', galeri_html)
        self.assertNotIn('class="canonical"', galeri_html)
        self.assertIn('/assets/secure/view/nonexistent_qa', galeri_html)

        layanan_html = self.client.get('/layanan').data.decode('utf-8')
        self.assertNotIn('Tes Jasa Percetakan', layanan_html)

    def test_empty_database_public_pages_do_not_crash(self):
        with app.app_context():
            SiteSetting.query.delete()
            Banner.query.delete()
            Service.query.delete()
            GalleryItem.query.delete()
            ClientLogo.query.delete()
            WhyChooseUs.query.delete()
            db.session.commit()
        for route in ['/', '/layanan', '/galeri', '/promo', '/cetak-static-terpercaya']:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f'Empty DB crashed on {route}')

    def test_custom_404_no_traceback(self):
        res = self.client.get('/halaman-tidak-ada-xyz')
        self.assertEqual(res.status_code, 404)
        body = res.data.decode('utf-8')
        self.assertIn('Halaman Tidak Ditemukan', body)
        self.assertNotIn('Traceback', body)

    def test_server_side_auth_guards_all_admin_routes(self):
        protected_get = [
            '/admin', '/admin/dashboard', '/admin/settings', '/admin/account',
            '/admin/banners', '/admin/banners/create', '/admin/services',
            '/admin/clients', '/admin/gallery', '/admin/gallery/create', '/admin/why',
        ]
        for route in protected_get:
            res = self.client.get(route, follow_redirects=False)
            self.assertEqual(res.status_code, 302, f'{route} did not redirect unauthenticated user')
            self.assertIn('/admin/login', res.headers['Location'])

    def test_csrf_blocks_unprotected_admin_posts(self):
        r = self.client.post('/admin/login', data={'username': 'testadmin', 'password': 'Admin@123'})
        self.assertEqual(r.status_code, 400)

        login_res = self._login()
        self.assertEqual(login_res.status_code, 302)
        del_res = self.client.post('/admin/banners/delete/1')
        self.assertEqual(del_res.status_code, 400)

    def test_open_redirect_protection(self):
        for evil in ['https://evil.com', '//evil.com/admin', '/admin\\@evil.com']:
            res = self._login(next_url=evil)
            self.assertEqual(res.status_code, 302)
            self.assertTrue(res.headers['Location'].endswith('/admin/dashboard'), f'Open redirect bypass for {evil}')
            dash = self.client.get('/admin/dashboard')
            self.client.post('/admin/logout', data={'csrf_token': extract_csrf(dash.data)})

    def test_login_bruteforce_rate_limit(self):
        r = self.client.get('/admin/login')
        token = extract_csrf(r.data)
        for i in range(5):
            resp = self.client.post('/admin/login', data={
                'csrf_token': token,
                'username': 'testadmin',
                'password': f'WrongPass{i}'
            })
            self.assertEqual(resp.status_code, 401)
        blocked = self.client.post('/admin/login', data={
            'csrf_token': token,
            'username': 'testadmin',
            'password': 'Admin@123'
        })
        self.assertEqual(blocked.status_code, 429)

    def test_sqli_in_login_blocked(self):
        res = self._login(username="' OR 1=1;--", password="anything")
        self.assertEqual(res.status_code, 401)

    def test_admin_change_password_flow(self):
        self.assertEqual(self._login().status_code, 302)
        page = self.client.get('/admin/account')
        self.assertEqual(page.status_code, 200)
        token = extract_csrf(page.data)

        r_weak = self.client.post('/admin/account', data={
            'csrf_token': token,
            'display_name': 'QA Admin',
            'current_password': 'Admin@123',
            'new_password': 'weak',
            'confirm_password': 'weak',
        })
        self.assertEqual(r_weak.status_code, 400)

        r_ok = self.client.post('/admin/account', data={
            'csrf_token': token,
            'display_name': 'QA Superadmin',
            'current_password': 'Admin@123',
            'new_password': 'NewStr0ng!Password2026',
            'confirm_password': 'NewStr0ng!Password2026',
        }, follow_redirects=False)
        self.assertEqual(r_ok.status_code, 302)

        acc = self.client.get('/admin/account')
        self.client.post('/admin/logout', data={'csrf_token': extract_csrf(acc.data)})
        self.assertEqual(self._login(password='Admin@123').status_code, 401)
        self.assertEqual(self._login(password='NewStr0ng!Password2026').status_code, 302)

    def test_admin_input_validation_and_upload_rejections(self):
        self.assertEqual(self._login().status_code, 302)

        s_page = self.client.get('/admin/settings')
        token = extract_csrf(s_page.data)
        bad_ga = self.client.post('/admin/settings', data={
            'csrf_token': token,
            'company_name': 'Surya Abadi',
            'ga_id': "G-123');alert(1);//",
        })
        self.assertEqual(bad_ga.status_code, 400)

        bad_maps = self.client.post('/admin/settings', data={
            'csrf_token': token,
            'company_name': 'Surya Abadi',
            'maps_embed_url': 'https://evil.com/phish',
        })
        self.assertEqual(bad_maps.status_code, 400)

        b_page = self.client.get('/admin/banners/create')
        token = extract_csrf(b_page.data)
        r_svg = self.client.post('/admin/banners/create', data={
            'csrf_token': token,
            'title': 'SVG Attack',
            'image_file': (BytesIO(b'<svg><script>alert(1)</script></svg>'), 'xss.svg'),
        }, content_type='multipart/form-data')
        self.assertEqual(r_svg.status_code, 400)

        r_fake_png = self.client.post('/admin/banners/create', data={
            'csrf_token': token,
            'title': 'Fake PNG',
            'image_file': (BytesIO(b'<?php echo 1; ?>'), 'shell.png'),
        }, content_type='multipart/form-data')
        self.assertEqual(r_fake_png.status_code, 400)

        r_js_url = self.client.post('/admin/banners/create', data={
            'csrf_token': token,
            'title': 'JS URL',
            'btn_url': 'javascript:alert(1)',
        })
        self.assertEqual(r_js_url.status_code, 400)

        r_order = self.client.post('/admin/banners/create', data={
            'csrf_token': token,
            'title': 'Valid Banner With Bad Order',
            'sort_order': 'not-a-number',
            'is_active': 'on',
        })
        self.assertEqual(r_order.status_code, 302)

        g_crop = self.client.get('/admin/gallery/crop/1')
        self.assertEqual(g_crop.status_code, 200)
        self.assertIn('/assets/secure/view/nonexistent_qa', g_crop.data.decode('utf-8'))
        token = extract_csrf(g_crop.data)
        bad_crop = self.client.post('/admin/gallery/crop/1', data={
            'csrf_token': token,
            'crop_coords': '0,0,0,0',
        })
        self.assertEqual(bad_crop.status_code, 400)

        # Verify empty title is blocked on edit
        e_banner = self.client.get('/admin/banners/edit/1')
        token = extract_csrf(e_banner.data)
        r_empty = self.client.post('/admin/banners/edit/1', data={
            'csrf_token': token,
            'title': '   ',
        })
        self.assertEqual(r_empty.status_code, 400)

    def test_protected_gallery_access_control(self):
        res = self.client.get('/assets/secure/view/nonexistent_qa')
        self.assertEqual(res.status_code, 403)
        res_trav = self.client.get(
            '/assets/secure/view/..%2F..%2Finstance%2Fsurya_abadi.db',
            headers={'Sec-Fetch-Site': 'same-origin'}
        )
        self.assertEqual(res_trav.status_code, 404)

    def test_contact_form_validations_and_rate_limit(self):
        r1 = self.client.post('/kirim-pesan', data={'website_url': 'http://spam.bot'})
        self.assertEqual(r1.status_code, 400)

        r2 = self.client.post('/kirim-pesan', data={'nama': 'Budi'})
        self.assertEqual(r2.status_code, 400)

        r3 = self.client.post('/kirim-pesan', data={
            'nama': 'Budi',
            'email': 'budi@example.com\r\nBcc: evil@attacker.com',
            'subjek': 'Test',
            'pesan': 'Halo',
            'cf-turnstile-response': 'tok',
        })
        self.assertEqual(r3.status_code, 400)

        r4 = self.client.post('/kirim-pesan', data={
            'nama': 'Budi',
            'email': 'budi@example.com',
            'subjek': 'Test',
            'pesan': 'A' * 5500,
            'cf-turnstile-response': 'tok',
        })
        self.assertEqual(r4.status_code, 400)

        with patch.dict(os.environ, {'TURNSTILE_SECRET_KEY': ''}, clear=False):
            r5 = self.client.post('/kirim-pesan', data={
                'nama': 'Budi',
                'email': 'budi@example.com',
                'subjek': 'Order Stiker',
                'pesan': 'Butuh 1000 pcs',
                'cf-turnstile-response': 'tok',
            })
            self.assertEqual(r5.status_code, 503)

        mock_cf_resp = MagicMock()
        mock_cf_resp.json.return_value = {'success': True}
        mock_cf_resp.raise_for_status.return_value = None

        mock_smtp = MagicMock()
        mock_smtp.__enter__.return_value = mock_smtp

        env_vars = {
            'TURNSTILE_SECRET_KEY': 'test-secret',
            'GMAIL_USER': 'sender@example.com',
            'GMAIL_APP_PASSWORD': 'app-password',
            'CONTACT_TO_EMAIL': 'owner@example.com',
        }
        with patch.dict(os.environ, env_vars, clear=False), \
             patch('requests.post', return_value=mock_cf_resp), \
             patch('routes_public.smtplib.SMTP', return_value=mock_smtp):
            for _ in range(5):
                ok = self.client.post('/kirim-pesan', data={
                    'nama': 'Budi',
                    'email': 'budi@example.com',
                    'subjek': 'Order Stiker',
                    'pesan': 'Butuh 1000 pcs',
                    'cf-turnstile-response': 'valid-tok',
                })
                self.assertEqual(ok.status_code, 200)
            limited = self.client.post('/kirim-pesan', data={
                'nama': 'Budi',
                'email': 'budi@example.com',
                'subjek': 'Order Stiker',
                'pesan': 'Butuh 1000 pcs',
                'cf-turnstile-response': 'valid-tok',
            })
            self.assertEqual(limited.status_code, 429)

    def test_rfq_crm_csv_export_and_formula_injection_guard(self):
        self.assertEqual(self.client.get('/minta-penawaran').status_code, 200)

        # Honeypot rejected
        hp = self.client.post('/minta-penawaran', data={'website_url': 'http://bot.test'})
        self.assertEqual(hp.status_code, 400)

        # Action mismatch rejected by Turnstile verification
        bad_action_resp = MagicMock()
        bad_action_resp.json.return_value = {'success': True, 'action': 'contact', 'hostname': 'suryaabadiprinting.com'}
        bad_action_resp.raise_for_status.return_value = None
        with patch.dict(os.environ, {'TURNSTILE_SECRET_KEY': 'test-secret', 'TURNSTILE_ALLOWED_HOSTNAMES': 'suryaabadiprinting.com'}, clear=False), \
             patch('requests.post', return_value=bad_action_resp):
            bad_act = self.client.post('/minta-penawaran', data={
                'nama': 'Andi Wijaya',
                'telepon': '08123456789',
                'produk': 'Offset Printing',
                'qty': '1.000 pcs',
                'cf-turnstile-response': 'tok',
            })
            self.assertEqual(bad_act.status_code, 400)

        # Valid RFQ with Excel formula injection payload in perusahaan + valid Turnstile
        ok_rfq_resp = MagicMock()
        ok_rfq_resp.json.return_value = {'success': True, 'action': 'rfq', 'hostname': 'suryaabadiprinting.com'}
        ok_rfq_resp.raise_for_status.return_value = None
        with patch.dict(os.environ, {'TURNSTILE_SECRET_KEY': 'test-secret', 'TURNSTILE_ALLOWED_HOSTNAMES': 'suryaabadiprinting.com'}, clear=False), \
             patch('requests.post', return_value=ok_rfq_resp):
            res = self.client.post('/minta-penawaran', data={
                'nama': 'Andi Wijaya',
                'perusahaan': '=CMD|\'/C calc\'!A0',
                'telepon': '08123456789',
                'email': 'andi@company.co.id',
                'produk': 'Sablon Vinyl Static Cling (Tanpa Lem)',
                'qty': '10.000 – 50.000 pcs',
                'bahan': 'Vinyl Static 150gsm',
                'ukuran': '10x5 cm',
                'finishing': ['Cutting / Kiss-Cut', 'Pond / Die-Cut'],
                'deadline': '5 hari kerja',
                'pesan': 'Mohon penawaran resmi PDF',
                'cf-turnstile-response': 'valid-rfq-tok',
            })
        self.assertEqual(res.status_code, 200)
        payload = res.get_json()
        self.assertEqual(payload['status'], 'success')
        self.assertIn('wa.me/', payload['whatsapp_url'])
        lead_id = payload['lead_id']

        # Admin CRM view, update status, and export CSV
        self.assertEqual(self._login().status_code, 302)
        leads_page = self.client.get('/admin/leads')
        self.assertEqual(leads_page.status_code, 200)
        self.assertIn('Andi Wijaya', leads_page.data.decode('utf-8'))

        token = extract_csrf(leads_page.data)
        # Verify HTMX partial update returns 200 HTML fragment without page reload
        htmx_upd = self.client.post(
            f'/admin/leads/update/{lead_id}',
            data={'csrf_token': token, 'status': 'followup', 'notes': 'Sudah dihubungi via WA'},
            headers={'HX-Request': 'true'},
        )
        self.assertEqual(htmx_upd.status_code, 200)
        self.assertIn('Tersimpan', htmx_upd.data.decode('utf-8'))
        self.assertIn('FOLLOWUP', htmx_upd.data.decode('utf-8'))

        upd = self.client.post(f'/admin/leads/update/{lead_id}', data={
            'csrf_token': token,
            'status': 'penawaran',
            'notes': 'Sudah kirim penawaran via WA',
        }, follow_redirects=False)
        self.assertEqual(upd.status_code, 302)

        csv_res = self.client.get('/admin/leads/export.csv')
        self.assertEqual(csv_res.status_code, 200)
        csv_text = csv_res.data.decode('utf-8')
        self.assertIn("'=CMD|", csv_text)
        self.assertIn('penawaran', csv_text)

    def test_dynamic_landing_page_crud_and_sitemap(self):
        self.assertEqual(self._login().status_code, 302)
        p = self.client.get('/admin/landing-pages/create')
        self.assertEqual(p.status_code, 200)
        token = extract_csrf(p.data)

        create = self.client.post('/admin/landing-pages/create', data={
            'csrf_token': token,
            'title': 'Cetak Packaging Mika PVC',
            'slug': 'cetak-packaging-mika',
            'headline': 'Jasa Cetak Kemasan Mika PVC Presisi',
            'subheadline': 'Kualitas pabrik sejak 1987.',
            'whatsapp_text': 'Halo, mau tanya cetak packaging mika',
            'is_active': 'on',
        }, follow_redirects=False)
        self.assertEqual(create.status_code, 302)

        # Duplicate slug rejected
        dup = self.client.post('/admin/landing-pages/create', data={
            'csrf_token': token,
            'title': 'Duplikat',
            'slug': 'cetak-packaging-mika',
        })
        self.assertEqual(dup.status_code, 400)

        # Public dynamic LP renders cleanly without Bootstrap bloat
        lp_res = self.client.get('/lp/cetak-packaging-mika')
        self.assertEqual(lp_res.status_code, 200)
        lp_html = lp_res.data.decode('utf-8')
        self.assertIn('Jasa Cetak Kemasan Mika PVC Presisi', lp_html)
        self.assertNotIn('bootstrap', lp_html.lower())

        # Included in sitemap.xml
        sm = self.client.get('/sitemap.xml').data.decode('utf-8')
        self.assertIn('/lp/cetak-packaging-mika', sm)
        self.assertIn('/minta-penawaran', sm)

    def test_company_profile_pdf_security_and_faq_schema(self):
        # FAQPage JSON-LD exists on /layanan
        layanan_html = self.client.get('/layanan').data.decode('utf-8')
        ld_blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', layanan_html, re.S)
        types = [json.loads(b)['@type'] for b in ld_blocks]
        self.assertIn('Service', types)
        self.assertIn('FAQPage', types)

        # PDF upload rejects fake PDF & PDF with /JavaScript, accepts clean PDF
        self.assertEqual(self._login().status_code, 302)
        s_page = self.client.get('/admin/settings')
        token = extract_csrf(s_page.data)

        fake_pdf = self.client.post('/admin/settings', data={
            'csrf_token': token,
            'company_name': 'Surya Abadi Printing',
            'company_profile_file': (BytesIO(b'<html><script>alert(1)</script></html>'), 'compro.pdf'),
        }, content_type='multipart/form-data')
        self.assertEqual(fake_pdf.status_code, 400)

        js_pdf = self.client.post('/admin/settings', data={
            'csrf_token': token,
            'company_name': 'Surya Abadi Printing',
            'company_profile_file': (BytesIO(b'%PDF-1.4\n/JavaScript (alert(1))\n%%EOF'), 'evil.pdf'),
        }, content_type='multipart/form-data')
        self.assertEqual(js_pdf.status_code, 400)

        ok_pdf = self.client.post('/admin/settings', data={
            'csrf_token': token,
            'company_name': 'Surya Abadi Printing',
            'company_profile_file': (BytesIO(b'%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF'), 'company-profile.pdf'),
        }, content_type='multipart/form-data', follow_redirects=False)
        self.assertEqual(ok_pdf.status_code, 302)

        home_html = self.client.get('/').data.decode('utf-8')
        self.assertIn('Download Company Profile (PDF)', home_html)

    def test_lp_pro_analytics_duplicate_gallery_bulk_quotation_faq_testimonial_and_backup(self):
        import gzip, sqlite3
        self.assertEqual(self._login().status_code, 302)

        # 1. LP Pro: create with ads conversion + gallery_category + benefits, view + track clicks + duplicate
        p = self.client.get('/admin/landing-pages/create')
        token = extract_csrf(p.data)
        self.assertEqual(self.client.post('/admin/landing-pages/create', data={
            'csrf_token': token,
            'title': 'Cetak Stiker Helm Pro',
            'slug': 'cetak-stiker-helm',
            'headline': 'Cetak Stiker Helm Static Cling',
            'subheadline': 'Kualitas pabrik 500k pcs/bulan',
            'gallery_category': 'Sticker',
            'benefits_text': 'Bebas Lem | Menempel statis\nTahan UV | Warna awet',
            'ads_conv_wa': 'AW-951813749/WhpaCPjX9bwcEPWM7sUD',
            'meta_pixel_id': '123456789012345',
            'is_active': 'on',
        }, follow_redirects=False).status_code, 302)

        lp_page = self.client.get('/lp/cetak-stiker-helm')
        self.assertEqual(lp_page.status_code, 200)
        lp_html = lp_page.data.decode('utf-8')
        self.assertIn('Bebas Lem', lp_html)
        self.assertIn('Sample Sticker', lp_html)
        self.assertIn('AW-951813749/WhpaCPjX9bwcEPWM7sUD', lp_html)
        self.assertIn('123456789012345', lp_html)

        self.assertEqual(self.client.post('/lp/cetak-stiker-helm/track', data={'event': 'wa'}).status_code, 204)
        self.assertEqual(self.client.post('/lp/cetak-stiker-helm/track', data={'event': 'tel'}).status_code, 204)

        with app.app_context():
            lp_obj = LandingPage.query.filter_by(slug='cetak-stiker-helm').first()
            self.assertEqual(lp_obj.views_count, 1)
            self.assertEqual(lp_obj.wa_clicks, 1)
            self.assertEqual(lp_obj.tel_clicks, 1)
            lp_id = lp_obj.id

        # Duplicate LP
        lp_list = self.client.get('/admin/landing-pages')
        token = extract_csrf(lp_list.data)
        self.assertEqual(self.client.post(f'/admin/landing-pages/duplicate/{lp_id}', data={'csrf_token': token}).status_code, 302)
        with app.app_context():
            self.assertIsNotNone(LandingPage.query.filter_by(slug='cetak-stiker-helm-copy').first())

        # 2. Gallery Bulk Category & Reorder
        g_page = self.client.get('/admin/gallery')
        token = extract_csrf(g_page.data)
        self.assertEqual(self.client.post('/admin/gallery/bulk', data={
            'csrf_token': token,
            'item_ids[]': ['1'],
            'bulk_action': 'set_category',
            'bulk_category': 'Static Cling',
        }).status_code, 302)
        self.assertEqual(self.client.post('/admin/gallery/reorder', data={
            'csrf_token': token,
            'ordered_ids': '1',
        }).status_code, 302)
        with app.app_context():
            self.assertEqual(db.session.get(GalleryItem, 1).category, 'Static Cling')

        # 3. FAQ & Testimonials CMS reflected on public site
        faq_p = self.client.get('/admin/faqs/create')
        token = extract_csrf(faq_p.data)
        self.assertEqual(self.client.post('/admin/faqs/create', data={
            'csrf_token': token,
            'question': 'Apakah bisa kirim sampel fisik?',
            'answer': 'Bisa, kami menyediakan proofing sebelum produksi massal.',
            'is_active': 'on',
            'sort_order': '1',
        }).status_code, 302)
        self.assertIn('Apakah bisa kirim sampel fisik?', self.client.get('/layanan').data.decode('utf-8'))

        t_p = self.client.get('/admin/testimonials/create')
        token = extract_csrf(t_p.data)
        self.assertEqual(self.client.post('/admin/testimonials/create', data={
            'csrf_token': token,
            'client_name': 'Budi Hartono',
            'company': 'PT Otomotif Nusantara',
            'rating': '5',
            'quote': 'Hasil cetak stiker static sangat presisi dan tepat waktu!',
            'is_active': 'on',
            'sort_order': '1',
        }).status_code, 302)
        self.assertIn('Budi Hartono', self.client.get('/').data.decode('utf-8'))

        # 4. Quotation Print-to-PDF sheet from Lead
        ok_rfq_resp = MagicMock()
        ok_rfq_resp.json.return_value = {'success': True, 'action': 'rfq'}
        ok_rfq_resp.raise_for_status.return_value = None
        with patch.dict(os.environ, {'TURNSTILE_SECRET_KEY': 'test-secret'}, clear=False), \
             patch('requests.post', return_value=ok_rfq_resp):
            rfq = self.client.post('/minta-penawaran', data={
                'nama': 'Siti',
                'telepon': '081999888777',
                'produk': 'Offset Printing',
                'qty': '5.000 pcs',
                'cf-turnstile-response': 'valid-tok',
            })
        lead_id = rfq.get_json()['lead_id']
        q_res = self.client.get(f'/admin/leads/{lead_id}/quotation')
        self.assertEqual(q_res.status_code, 200)
        self.assertIn('SURAT PENAWARAN', q_res.data.decode('utf-8'))

        # 5. Security Audit Log & 1-Click WAL-Safe DB Backup Download
        sec_p = self.client.get('/admin/security')
        self.assertEqual(sec_p.status_code, 200)
        self.assertIn('login_success', sec_p.data.decode('utf-8'))
        token = extract_csrf(sec_p.data)
        bk = self.client.post('/admin/security/backup-db', data={'csrf_token': token})
        self.assertEqual(bk.status_code, 200)
        self.assertEqual(bk.mimetype, 'application/gzip')
        raw_db = gzip.decompress(bk.data)
        self.assertTrue(raw_db.startswith(b'SQLite format 3\x00'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
