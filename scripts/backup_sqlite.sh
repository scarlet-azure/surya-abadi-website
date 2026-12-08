#!/usr/bin/env bash
# WAL-safe daily SQLite backup script (works for both Docker volumes and venv)
# Usage: /path/to/scripts/backup_sqlite.sh [DB_PATH] [BACKUP_DIR] [RETENTION_DAYS]

set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DB_PATH="${1:-${APP_DIR}/instance/surya_abadi.db}"
BACKUP_DIR="${2:-${APP_DIR}/backups}"
RETENTION_DAYS="${3:-14}"

if [[ ! -f "$DB_PATH" ]]; then
  echo "[ERROR] Database not found: $DB_PATH" >&2
  exit 1
fi

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

TIMESTAMP="$(date +%Y-%m-%d_%H%M%S)"
TMP_BACKUP="${BACKUP_DIR}/surya_abadi_${TIMESTAMP}.db"
FINAL_BACKUP="${TMP_BACKUP}.gz"

# Use Python's built-in sqlite3 online backup API (100% safe while WAL mode is active)
python3 - "$DB_PATH" "$TMP_BACKUP" <<'PYEOF'
import sqlite3, sys
src_path, dst_path = sys.argv[1], sys.argv[2]
src = sqlite3.connect(src_path, timeout=30.0)
dst = sqlite3.connect(dst_path)
try:
    with dst:
        src.backup(dst)
finally:
    dst.close()
    src.close()
PYEOF

gzip -9 "$TMP_BACKUP"
chmod 600 "$FINAL_BACKUP"

# Prune backups older than RETENTION_DAYS
find "$BACKUP_DIR" -type f -name "surya_abadi_*.db.gz" -mtime +"$RETENTION_DAYS" -delete

echo "[OK] Backup saved: $FINAL_BACKUP ($(du -h "$FINAL_BACKUP" | cut -f1))"
