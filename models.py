import os
import secrets
from datetime import datetime
from werkzeug.security import generate_password_hash
from extensions import db, logger


class AdminUser(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    display_name  = db.Column(db.String(200))
    created_at    = db.Column(db.DateTime, default=datetime.now)
    last_login    = db.Column(db.DateTime)


class RateLimitEntry(db.Model):
    """Persistent rate-limit tracker shared across all Gunicorn worker processes."""
    id         = db.Column(db.Integer, primary_key=True)
    scope      = db.Column(db.String(50), nullable=False, index=True)
    key        = db.Column(db.String(200), nullable=False, index=True)
    created_at = db.Column(db.Float, nullable=False, index=True)


class SiteSetting(db.Model):
    id               = db.Column(db.Integer, primary_key=True)
    company_name     = db.Column(db.String(200), default='Surya Abadi Printing')
    tagline          = db.Column(db.Text)
    logo_path        = db.Column(db.String(500))
    logo_alt         = db.Column(db.String(200))
    # About
    about_title      = db.Column(db.String(300))
    about_desc1      = db.Column(db.Text)
    about_desc2      = db.Column(db.Text)
    partner_title    = db.Column(db.String(300))
    partner_desc     = db.Column(db.Text)
    # Visi Misi
    visi             = db.Column(db.Text)
    misi             = db.Column(db.Text)   # satu poin per baris
    # Kontak
    phone1           = db.Column(db.String(50))
    phone2           = db.Column(db.String(50))
    address          = db.Column(db.Text)
    email1           = db.Column(db.String(200))
    email2           = db.Column(db.String(200))
    whatsapp         = db.Column(db.String(50))
    # Footer
    footer_desc      = db.Column(db.Text)
    footer_copyright = db.Column(db.String(500))
    # SEO
    seo_title        = db.Column(db.String(200))
    seo_description  = db.Column(db.Text)
    seo_keywords     = db.Column(db.Text)
    og_image_path    = db.Column(db.String(500))
    ga_id            = db.Column(db.String(100))
    # Social
    facebook_url         = db.Column(db.String(500))
    instagram_url        = db.Column(db.String(500))
    maps_embed_url       = db.Column(db.Text)
    company_profile_path = db.Column(db.String(500))
    updated_at           = db.Column(db.DateTime, default=datetime.now, onupdate=datetime.now)


class Banner(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    title      = db.Column(db.String(300), nullable=False)
    subtitle   = db.Column(db.Text)
    image_path = db.Column(db.String(500))
    badge_text = db.Column(db.String(100))
    btn_text   = db.Column(db.String(200))
    btn_url    = db.Column(db.String(500))
    btn_text2  = db.Column(db.String(200))
    btn_url2   = db.Column(db.String(500))
    is_active  = db.Column(db.Boolean, default=True)
    sort_order = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.now)


class Service(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    title        = db.Column(db.String(200), nullable=False)
    subtitle     = db.Column(db.String(300))
    description  = db.Column(db.Text)
    image_path   = db.Column(db.String(500))
    icon         = db.Column(db.String(100))
    badge_number = db.Column(db.String(50))
    is_active    = db.Column(db.Boolean, default=True)
    sort_order   = db.Column(db.Integer, default=0)


class GalleryItem(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    title       = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    image_path  = db.Column(db.String(500), nullable=False)
    category    = db.Column(db.String(100))
    is_active   = db.Column(db.Boolean, default=True)
    sort_order  = db.Column(db.Integer, default=0)
    created_at  = db.Column(db.DateTime, default=datetime.now)
    crop_data   = db.Column(db.String(200), nullable=True)


class ClientLogo(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(200), nullable=False)
    image_path  = db.Column(db.String(500))
    website_url = db.Column(db.String(500))
    is_active   = db.Column(db.Boolean, default=True)
    sort_order  = db.Column(db.Integer, default=0)


class WhyChooseUs(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    title       = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    icon        = db.Column(db.String(100))
    is_active   = db.Column(db.Boolean, default=True)
    sort_order  = db.Column(db.Integer, default=0)


class LandingPage(db.Model):
    __tablename__ = 'landing_page'
    id               = db.Column(db.Integer, primary_key=True)
    slug             = db.Column(db.String(100), unique=True, nullable=False)
    title            = db.Column(db.String(200), nullable=False)
    headline         = db.Column(db.String(300))
    subheadline      = db.Column(db.Text)
    whatsapp_text    = db.Column(db.String(500))
    hero_image_path  = db.Column(db.String(500))
    gallery_category = db.Column(db.String(100))
    benefits_text    = db.Column(db.Text)
    ads_conv_wa      = db.Column(db.String(120))
    ads_conv_tel     = db.Column(db.String(120))
    meta_pixel_id    = db.Column(db.String(60))
    views_count      = db.Column(db.Integer, default=0)
    wa_clicks        = db.Column(db.Integer, default=0)
    tel_clicks       = db.Column(db.Integer, default=0)
    is_active        = db.Column(db.Boolean, default=True)
    created_at       = db.Column(db.DateTime, default=datetime.now)


class FaqItem(db.Model):
    __tablename__ = 'faq_item'
    id         = db.Column(db.Integer, primary_key=True)
    question   = db.Column(db.String(300), nullable=False)
    answer     = db.Column(db.Text, nullable=False)
    is_active  = db.Column(db.Boolean, default=True)
    sort_order = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.now)


class Testimonial(db.Model):
    __tablename__ = 'testimonial'
    id          = db.Column(db.Integer, primary_key=True)
    client_name = db.Column(db.String(150), nullable=False)
    company     = db.Column(db.String(200))
    rating      = db.Column(db.Integer, default=5)
    quote       = db.Column(db.Text, nullable=False)
    is_active   = db.Column(db.Boolean, default=True)
    sort_order  = db.Column(db.Integer, default=0)
    created_at  = db.Column(db.DateTime, default=datetime.now)


class AuditLog(db.Model):
    __tablename__ = 'audit_log'
    id         = db.Column(db.Integer, primary_key=True)
    username   = db.Column(db.String(100), nullable=False)
    action     = db.Column(db.String(100), nullable=False, index=True)
    target     = db.Column(db.String(250))
    ip_address = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=datetime.now, index=True)


class LeadInquiry(db.Model):
    __tablename__ = 'lead_inquiry'
    id          = db.Column(db.Integer, primary_key=True)
    lead_type   = db.Column(db.String(20), nullable=False, default='contact', index=True)  # 'contact' | 'rfq'
    nama        = db.Column(db.String(120), nullable=False)
    perusahaan  = db.Column(db.String(200))
    telepon     = db.Column(db.String(50))
    email       = db.Column(db.String(200))
    produk      = db.Column(db.String(150))
    bahan       = db.Column(db.String(200))
    ukuran      = db.Column(db.String(120))
    qty         = db.Column(db.String(100))
    finishing   = db.Column(db.String(200))
    deadline    = db.Column(db.String(100))
    subjek      = db.Column(db.String(200))
    pesan       = db.Column(db.Text)
    source_page = db.Column(db.String(200))
    status      = db.Column(db.String(30), nullable=False, default='baru', index=True)
    notes       = db.Column(db.Text)
    created_at  = db.Column(db.DateTime, default=datetime.now, index=True)
    updated_at  = db.Column(db.DateTime, default=datetime.now, onupdate=datetime.now)


DEFAULT_FAQS = [
    (
        "Apa perbedaan stiker Vinyl Static Cling dengan stiker biasa?",
        "Stiker Vinyl Static Cling menempel pada permukaan kaca menggunakan gaya statis tanpa lem sama sekali, sehingga 100% bebas bekas lem, mudah dilepas-pasang berulang kali, dan ideal untuk stiker kaca helm, servis mobil/oli, serta promosi kaca toko."
    ),
    (
        "Berapa minimal order (MOQ) untuk cetak di Surya Abadi Printing?",
        "Untuk kebutuhan Digital Printing kami melayani cetak satuan maupun partai kecil. Untuk Sablon Vinyl Static, Offset Printing, dan Packaging skala industri, kami mendukung produksi dari ratusan hingga 300.000–500.000 pcs per bulan."
    ),
    (
        "Format file desain apa yang disarankan agar hasil cetak tajam?",
        "Kami menyarankan file siap cetak berformat PDF, CorelDRAW (CDR), Adobe Illustrator (AI), atau PNG/TIFF resolusi minimal 300 DPI dengan mode warna CMYK. Jika belum punya file siap cetak, tim kami siap membantu konsultasi teknis."
    ),
    (
        "Berapa lama estimasi waktu pengerjaan (lead time)?",
        "Digital printing dapat selesai dalam 1–2 hari kerja. Untuk offset printing, sablon vinyl static, dan packaging dengan finishing khusus (pond, hot stamping, emboss), rata-rata 3–7 hari kerja tergantung jumlah dan antrean produksi."
    ),
    (
        "Apakah melayani pengiriman ke luar Jabodetabek?",
        "Ya. Basis pabrik kami di Tambora, Jakarta Barat melayani pengiriman langsung ke seluruh Jabodetabek serta ekspedisi kargo/udara ke seluruh Indonesia."
    ),
]


def ensure_schema_migrations():
    """Safely add new columns to existing SQLite tables without losing data."""
    from sqlalchemy import text, inspect
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())

    if 'site_setting' in tables:
        cols = {c['name'] for c in inspector.get_columns('site_setting')}
        if 'company_profile_path' not in cols:
            db.session.execute(text('ALTER TABLE site_setting ADD COLUMN company_profile_path VARCHAR(500)'))
            db.session.commit()
            logger.info("Migrated site_setting: added column company_profile_path")

    if 'landing_page' in tables:
        lp_cols = {c['name'] for c in inspector.get_columns('landing_page')}
        new_lp_cols = [
            ('hero_image_path', 'VARCHAR(500)'),
            ('gallery_category', 'VARCHAR(100)'),
            ('benefits_text', 'TEXT'),
            ('ads_conv_wa', 'VARCHAR(120)'),
            ('ads_conv_tel', 'VARCHAR(120)'),
            ('meta_pixel_id', 'VARCHAR(60)'),
            ('views_count', 'INTEGER DEFAULT 0'),
            ('wa_clicks', 'INTEGER DEFAULT 0'),
            ('tel_clicks', 'INTEGER DEFAULT 0'),
        ]
        migrated = False
        for col_name, col_type in new_lp_cols:
            if col_name not in lp_cols:
                db.session.execute(text(f'ALTER TABLE landing_page ADD COLUMN {col_name} {col_type}'))
                migrated = True
        if migrated:
            db.session.commit()
            logger.info("Migrated landing_page with Pro Ads columns")

    if 'faq_item' in tables and FaqItem.query.count() == 0:
        for idx, (q, a) in enumerate(DEFAULT_FAQS, 1):
            db.session.add(FaqItem(question=q, answer=a, is_active=True, sort_order=idx))
        db.session.commit()
        logger.info("Seeded default FAQ items")


def get_settings():
    return SiteSetting.query.first()


def seed_data():
    if not AdminUser.query.first():
        init_username = (os.environ.get('ADMIN_INIT_USERNAME') or 'admin').strip()
        init_password = (os.environ.get('ADMIN_INIT_PASSWORD') or '').strip()
        if not init_password:
            init_password = secrets.token_urlsafe(16)
            logger.warning(
                "Created initial admin account '%s' with generated one-time password: %s "
                "(change immediately via /admin/account!)",
                init_username, init_password
            )
        db.session.add(AdminUser(
            username=init_username,
            password_hash=generate_password_hash(init_password),
            display_name='Administrator'
        ))

    if not SiteSetting.query.first():
        db.session.add(SiteSetting(
            company_name='Surya Abadi Printing',
            tagline='Solusi percetakan terintegrasi yang mencakup vinyl sticker, printing digital, dan offset printing untuk kebutuhan branding, promosi, dan kemasan dengan hasil berkualitas.',
            logo_alt='Logo Surya Abadi Printing',
            about_title='Mengenal Kami Lebih Dekat',
            about_desc1='SURYA ABADI merupakan usaha yang bergerak di bidang percetakan yang telah berdiri sejak tahun 1987 di Jakarta. Dengan pengalaman lebih dari tiga dekade, kami terus berkembang secara konsisten menjadi mitra terpercaya dalam menyediakan solusi cetak yang berkualitas, presisi, berstandar profesional, serta mampu memenuhi berbagai kebutuhan pelanggan.',
            about_desc2='Kami memiliki spesialisasi pada sablon bahan vinyl static dan sticker yang dapat digunakan untuk berbagai kebutuhan promosi dan identitas visual secara efektif dan menarik. Seiring berkembangnya kebutuhan pasar, kami juga menghadirkan layanan digital printing dan offset printing, dengan fokus pada produk seperti brosur, flyer, banner, katalog, serta berbagai jenis packaging berbahan kertas maupun mika (PVC, PET, dan PP).',
            partner_title='Partner Cetak yang Terpercaya',
            partner_desc='Didukung mesin cetak offset, digital printing, serta mesin pendukung seperti pond, hot stamping, dan emboss high frequency, kami mampu menghasilkan produk yang presisi dan konsisten. Kapasitas produksi kami mendukung skala besar dengan output mencapai 300.000 hingga 500.000 pcs per bulan. Berbasis di Jakarta, SURYA ABADI melayani wilayah Jabodetabek dengan komitmen pada kualitas, ketepatan waktu, dan pelayanan responsif.',
            visi='Visi kami adalah untuk menjadi usaha percetakan yang profesional, terpercaya, dan unggul dalam menyediakan solusi cetak berkualitas untuk mendukung kebutuhan promosi dan pengemasan di wilayah Jabodetabek.',
            misi='Menghadirkan produk percetakan dengan kualitas terbaik, presisi, dan konsisten.\nMemberikan pelayanan yang responsif, komunikatif, optimal, dan tepat waktu.\nMengembangkan kemampuan produksi untuk memenuhi kebutuhan skala kecil hingga besar.\nMenjaga kepercayaan pelanggan melalui hasil kerja yang profesional dan berkualitas.',
            phone1='081 118 1349',
            phone2='081 7684 9460',
            address='Jalan Duri Selatan 8 No.9 RT/RW 10/06, Kel. Duri Selatan, Kec. Tambora, Jakarta Barat, Kode Pos 11270',
            email1='info@suryaabadiprinting.com',
            email2='sap.tsm@yahoo.com',
            whatsapp='6281118134900',
            footer_desc='Jasa percetakan profesional di Jakarta Barat sejak 1987. Spesialis vinyl sticker, digital printing, dan offset printing untuk kebutuhan branding dan promosi.',
            footer_copyright=f'© {datetime.now().year} Surya Abadi Printing. All Rights Reserved.',
            seo_title='Surya Abadi Printing - Jasa Percetakan Jakarta Barat | Sticker, Digital & Offset Printing',
            seo_description='Surya Abadi Printing, jasa percetakan profesional di Jakarta Barat sejak 1987. Layanan vinyl sticker, digital printing, offset printing untuk branding & promosi. Kapasitas 300.000–500.000 pcs/bulan.',
            seo_keywords='percetakan jakarta barat, jasa cetak sticker jakarta, digital printing jakarta barat, offset printing jakarta, surya abadi printing, cetak banner jakarta barat, percetakan tambora jakarta',
            maps_embed_url='',
        ))

    if not Banner.query.first():
        db.session.add_all([
            Banner(title='Solusi Percetakan Profesional di Jakarta Barat',
                   subtitle='Vinyl Sticker · Digital Printing · Offset Printing · Packaging — Sejak 1987',
                   badge_text='Percetakan Terpercaya', btn_text='Lihat Layanan Kami',
                   btn_url='#layanan', btn_text2='Hubungi Kami', btn_url2='#kontak', sort_order=1),
            Banner(title='Kapasitas Produksi 300.000 – 500.000 Pcs/Bulan',
                   subtitle='Didukung mesin offset, digital printing & hot stamping untuk hasil presisi dan konsisten.',
                   badge_text='Skala Industri', btn_text='Konsultasi Sekarang',
                   btn_url='#kontak', btn_text2='Lihat Galeri', btn_url2='/galeri', sort_order=2),
        ])

    if not Service.query.first():
        db.session.add_all([
            Service(title='Sablon Bahan Vinyl Static & Sticker',
                    subtitle='Layanan unggulan untuk branding & promosi',
                    description='Layanan utama kami pada media vinyl static dan sticker untuk kebutuhan branding, promosi, serta identitas visual. Menghasilkan cetakan dengan warna tajam, detail presisi yang didukung proses cutting dan finishing yang rapi.',
                    badge_number='01', icon='bi-layers', sort_order=1),
            Service(title='Digital Printing',
                    subtitle='Solusi cetak cepat dan fleksibel',
                    description='Solusi cetak cepat dan fleksibel untuk berbagai kebutuhan seperti brosur, flyer, banner, dan katalog. Didukung teknologi digital printing modern, menghasilkan cetakan dengan detail tinggi, warna konsisten, dan waktu produksi yang efisien.',
                    badge_number='02', icon='bi-printer', sort_order=2),
            Service(title='Offset Printing',
                    subtitle='Layanan cetak skala besar berkualitas',
                    description='Layanan cetak skala besar dengan standar kualitas yang stabil, presisi, dan efisien untuk berbagai kebutuhan produksi tinggi seperti brosur, flyer, katalog, dan berbagai materi cetak lainnya.',
                    badge_number='03', icon='bi-gear', sort_order=3),
        ])

    if not WhyChooseUs.query.first():
        db.session.add_all([
            WhyChooseUs(title='Berpengalaman & Terpercaya',
                        description='Didukung pengalaman sejak 1987, kami memahami kebutuhan pelanggan dan mampu memberikan solusi cetak yang tepat.',
                        icon='bi-shield-check', sort_order=1),
            WhyChooseUs(title='Kualitas Presisi & Konsisten',
                        description='Setiap proses produksi dilakukan dengan standar yang terjaga untuk menghasilkan cetakan yang rapi, detail, dan profesional.',
                        icon='bi-gem', sort_order=2),
            WhyChooseUs(title='Kapasitas Produksi Skala Besar',
                        description='Mampu menangani kebutuhan hingga ratusan ribu pcs per bulan tanpa mengorbankan kualitas dan ketepatan waktu.',
                        icon='bi-boxes', sort_order=3),
            WhyChooseUs(title='Pelayanan Responsif & Tepat Waktu',
                        description='Kami mengutamakan komunikasi yang jelas serta proses kerja yang efisien untuk memastikan setiap pekerjaan selesai sesuai target.',
                        icon='bi-clock-history', sort_order=4),
        ])

    if not ClientLogo.query.first():
        clients = [
            'PT Suzuki Indomobil Sales', 'PT Sarana Karya Masino', 'PT Indomotor Lestari',
            'PT Sandimas Intimitra', 'PT Jaya Plastik Mandiri', 'PT Tara Citra Kusuma',
            'PT Tara Kusuma Indah', 'INK Helmet', 'NHK Helmet', 'GM Helmet',
            'MAZ Helmet', 'VOG Helmet', 'Cargloss Helmet', 'Niels Helmet',
            'DYR & Gamex Helmet', 'GT Man Underwear', 'Playboy Underwear',
            'Junior Chamber International Indonesia',
            'Junior Chamber International Chapter Jakarta', 'Comfort & Deluxe Carpet',
        ]
        for i, name in enumerate(clients, 1):
            db.session.add(ClientLogo(name=name, sort_order=i))

    db.session.commit()
