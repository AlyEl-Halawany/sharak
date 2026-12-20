#!/usr/bin/env bash
# End to end walk through the three token types against a running service.
# Usage: ./scripts/demo.sh            (service on http://localhost:5080)
#        BASE=http://host:port ./scripts/demo.sh
set -euo pipefail

BASE="${BASE:-http://localhost:5080}"
ADMIN_KEY="${ADMIN_KEY:-dev-admin-key-change-me}"
ZONE="${ZONE:-canary.test}"
DNS_PORT="${DNS_PORT:-5353}"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
json() { python3 -c "import json,sys;print(json.load(sys.stdin)$1)"; }

say "0. Service health"
curl -sS "$BASE/api/health" | python3 -m json.tool

say "1. Register a document token, a DNS token and a cloud credential"
URL_ID=$(curl -sS -X POST "$BASE/api/tokens" -H "X-Admin-Key: $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"kind":"url","label":"Finance shared drive, supplier onboarding pack","memo":"planted in the supplier pack PDF"}' | json "['id']")
DNS_ID=$(curl -sS -X POST "$BASE/api/tokens" -H "X-Admin-Key: $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"kind":"dns","label":"Internal wiki host record","memo":"referenced in the runbook"}' | json "['id']")
CLOUD=$(curl -sS -X POST "$BASE/api/tokens" -H "X-Admin-Key: $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"kind":"cloud","label":"CI runner deploy key","memo":"left in the pipeline variables"}')
ACCESS_KEY=$(printf '%s' "$CLOUD" | json "['access_key_id']")
SECRET=$(printf '%s' "$CLOUD" | json "['secret_access_key']")

printf '  document token : %s/t/%s\n' "$BASE" "$URL_ID"
printf '  dns token      : %s.%s\n' "$DNS_ID" "$ZONE"
printf '  cloud key      : %s / %s\n' "$ACCESS_KEY" "$SECRET"

say "2. An automated fetcher opens the document"
curl -sS -o /dev/null -w '  http %{http_code}\n' -A 'curl/8.5.0' "$BASE/t/$URL_ID"

say "3. A browser opens the same document, then loads the tracking pixel"
BROWSER='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
curl -sS -o /dev/null -w '  http %{http_code}\n' -A "$BROWSER" "$BASE/t/$URL_ID"
curl -sS -o /dev/null -w '  http %{http_code} (%{content_type})\n' -A "$BROWSER" "$BASE/t/$URL_ID/pixel.png"

say "4. The DNS token is resolved"
if command -v dig >/dev/null 2>&1; then
  printf '  %s.%s -> ' "$DNS_ID" "$ZONE"
  dig @127.0.0.1 -p "$DNS_PORT" "$DNS_ID.$ZONE" A +short
else
  printf '  dig not installed; resolve %s.%s against 127.0.0.1:%s\n' "$DNS_ID" "$ZONE" "$DNS_PORT"
fi

say "5. The cloud key is presented to a token endpoint"
curl -sS -o /tmp/sharak-sts.xml -w '  http %{http_code}\n' \
  -H "Authorization: AWS4-HMAC-SHA256 Credential=$ACCESS_KEY/20261220/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=4f1c2a" \
  -A 'aws-cli/2.15.0 Python/3.11.6 Linux/6.1 exe/x86_64' \
  "$BASE/sts?Action=GetCallerIdentity&Version=2011-06-15"
sed -n 's/.*<Code>\(.*\)<\/Code>.*/  provider replied \1/p' /tmp/sharak-sts.xml

say "6. Cases"
curl -sS "$BASE/api/cases" | python3 -c '
import json,sys
rows = json.load(sys.stdin)
print("  severity  kind      hits  title")
for r in rows:
    print("  %-9s %-9s %4d  %s" % (r["severity"], r["kind"], r["hitCount"], r["title"]))
print()
print("  case ids:", ", ".join(r["id"] for r in rows))
'

say "7. Evidence chain for every case"
for CASE_ID in $(curl -sS "$BASE/api/cases" | python3 -c 'import json,sys;print(" ".join(r["id"] for r in json.load(sys.stdin)))'); do
  curl -sS "$BASE/api/cases/$CASE_ID/evidence/verify" | python3 -c "
import json,sys
v=json.load(sys.stdin)
print('  $CASE_ID', 'valid' if v['valid'] else 'INVALID', 'entries=%d' % v['entries'], 'head='+v['head'][:16]+'...')
"
done

say "Done. Open $BASE/ for the analyst view."
