import logging
from flask import request
from flask.sessions import SecureCookieSessionInterface
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event
from sqlalchemy.engine import Engine

logger = logging.getLogger('surya_abadi')

db = SQLAlchemy()


class AdaptiveSecureCookieSessionInterface(SecureCookieSessionInterface):
    """Automatically mark session cookies Secure whenever served over HTTPS."""
    def get_cookie_secure(self, app):
        if app.config.get('SESSION_COOKIE_SECURE'):
            return True
        try:
            return bool(request.is_secure)
        except RuntimeError:
            return False


@event.listens_for(Engine, 'connect')
def _set_sqlite_pragmas(dbapi_connection, _connection_record):
    """Enable WAL mode and busy timeout so multiple Gunicorn workers do not collide."""
    if dbapi_connection.__class__.__module__.startswith('sqlite3'):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute('PRAGMA journal_mode=WAL;')
            cursor.execute('PRAGMA synchronous=NORMAL;')
            cursor.execute('PRAGMA busy_timeout=5000;')
            cursor.execute('PRAGMA foreign_keys=ON;')
        except Exception:
            pass
        finally:
            cursor.close()
