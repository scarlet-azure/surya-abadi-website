FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install minimal runtime deps for Pillow (WebP/JPEG/PNG) and curl for healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends \
    libjpeg62-turbo \
    zlib1g \
    libwebp7 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Use uv (Rust-based installer) for ~10-20x faster dependency installs than pip
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

COPY requirements.txt .
RUN uv pip install --system --no-cache --only-binary=:all: -r requirements.txt

# Copy modular application code
COPY app.py extensions.py models.py security.py routes_public.py routes_admin.py wsgi.py init_db.py favicon.ico favicon.png ./
COPY templates/ ./templates/
COPY static/ ./static/

# Create non-root user and writable mount points
RUN useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/instance /app/protected/gallery /app/static/uploads \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8090/robots.txt > /dev/null || exit 1

ENV GUNICORN_WORKERS=2 \
    GUNICORN_THREADS=2 \
    GUNICORN_TIMEOUT=120

CMD ["sh", "-c", "exec gunicorn --workers ${GUNICORN_WORKERS} --threads ${GUNICORN_THREADS} --bind 0.0.0.0:8090 --timeout ${GUNICORN_TIMEOUT} --access-logfile - --error-logfile - wsgi:app"]
