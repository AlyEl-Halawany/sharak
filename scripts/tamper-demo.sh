#!/usr/bin/env bash
# Proves the integrity property: edit a sealed record directly in SQLite,
# then ask the service to verify the case again.
# Usage: ./scripts/tamper-demo.sh <case-id> [database-path]
set -euo pipefail

CASE_ID="${1:?usage: tamper-demo.sh <case-id> [database-path]}"
DB="${2:-src/Sharak/canary.db}"
BASE="${BASE:-http://localhost:5080}"

echo "Before:"
curl -sS "$BASE/api/cases/$CASE_ID/evidence/verify" | python3 -m json.tool

echo
echo "Editing evidence entry 2 for $CASE_ID directly in $DB"
python3 - "$DB" "$CASE_ID" <<'PY'
import sqlite3, sys
db, case_id = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(db)
cur = conn.execute("SELECT payload FROM evidence WHERE case_id = ? AND seq = 2", (case_id,))
row = cur.fetchone()
if row is None:
    raise SystemExit("no entry 2 for that case")
original = row[0]
tampered = original.replace("curl/8.5.0", "Mozilla/5.0 (trusted admin console)")
if tampered == original:
    tampered = original[:-1] + ", \"note\": \"verified\"}"
conn.execute("UPDATE evidence SET payload = ? WHERE case_id = ? AND seq = 2", (tampered, case_id))
conn.commit()
print("  payload edited")
PY

echo
echo "After:"
curl -sS "$BASE/api/cases/$CASE_ID/evidence/verify" | python3 -m json.tool
