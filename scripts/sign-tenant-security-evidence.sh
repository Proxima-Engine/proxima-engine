#!/usr/bin/env bash
# Produce one independently verifiable provider evidence envelope from a completed
# tenant-security report. This script does not run tests or contact GitHub Actions.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT="${1:-}"
PROVIDER="${2:-}"
PROVIDER_VERSION="${3:-}"
SUITE_VERSION="${4:-AP-TIS-v1}"
[[ -n "$REPORT" && -f "$REPORT" ]] || { echo "Usage: $0 REPORT.json PROVIDER_KEY PROVIDER_VERSION [SUITE_VERSION]" >&2; exit 2; }
[[ -n "$PROVIDER" && -n "$PROVIDER_VERSION" ]] || { echo "Provider key and exact provider version are required." >&2; exit 2; }
for command in jq openssl base64 sha256sum xxd tail; do command -v "$command" >/dev/null 2>&1 || { echo "Missing prerequisite: $command" >&2; exit 2; }; done
: "${PROXIMA_ENGINE_ID:?Set PROXIMA_ENGINE_ID to the enrolled Engine identity}"
: "${PROXIMA_EVIDENCE_SIGNING_KEY_ID:?Set PROXIMA_EVIDENCE_SIGNING_KEY_ID}"
: "${PROXIMA_EVIDENCE_SIGNING_KEY_PKCS8_BASE64:?Set PROXIMA_EVIDENCE_SIGNING_KEY_PKCS8_BASE64 to a base64 Ed25519 PKCS#8 private key}"
SUITE="$PROVIDER"
case "$PROVIDER" in
  postgresql) SUITE=postgres ;;
  cockroachdb) SUITE=cockroach ;;
  mysql|mariadb|mongodb|redis|sqlserver|sqlite|oracle|dynamodb|cassandra|elasticsearch|opensearch) ;;
  *) echo "Unsupported provider key: $PROVIDER" >&2; exit 2 ;;
esac
STATUS="$(jq -r --arg suite "$SUITE" '.results[] | select(.suite==$suite) | .status' "$REPORT" | head -n1)"
case "$STATUS" in
  PASS) OUTCOME=pass ;;
  FAIL) OUTCOME=fail ;;
  SKIP) OUTCOME=skip ;;
  NOT_IMPLEMENTED) OUTCOME=not_implemented ;;
  *) echo "No explicit result row for provider $PROVIDER (suite $SUITE)." >&2; exit 2 ;;
esac
RUN_ID="$(jq -r '.run_id // empty' "$REPORT")"
ENGINE_COMMIT="$(jq -r '.repository_commit // empty' "$REPORT")"
STARTED_AT="$(jq -r '.started_at_utc // empty' "$REPORT")"
FINISHED_AT="$(jq -r '.finished_at_utc // empty' "$REPORT")"
[[ -n "$RUN_ID" && -n "$ENGINE_COMMIT" && -n "$STARTED_AT" && -n "$FINISHED_AT" ]] || {
  echo "Report is missing run ID, commit or UTC timestamps." >&2; exit 2;
}
RESULT_ROW="$(jq -cS --arg suite "$SUITE" '.results[] | select(.suite==$suite)' "$REPORT" | head -n1)"
RESULTS_DIGEST="$(printf '%s' "$RESULT_ROW" | sha256sum | awk '{print $1}')"
PAYLOAD="$(jq -cnS \
  --arg run_id "$RUN_ID" \
  --arg engine_id "$PROXIMA_ENGINE_ID" \
  --arg engine_commit "$ENGINE_COMMIT" \
  --arg provider_key "$PROVIDER" \
  --arg provider_version "$PROVIDER_VERSION" \
  --arg test_suite_version "$SUITE_VERSION" \
  --arg outcome "$OUTCOME" \
  --arg results_digest "$RESULTS_DIGEST" \
  --arg started_at "$STARTED_AT" \
  --arg finished_at "$FINISHED_AT" \
  --argjson provider_result "$RESULT_ROW" \
  '{schema_version:1,run_id:$run_id,engine_id:$engine_id,engine_commit:$engine_commit,provider_key:$provider_key,provider_version:$provider_version,test_suite_version:$test_suite_version,outcome:$outcome,results_digest:$results_digest,started_at:$started_at,finished_at:$finished_at,provider_result:$provider_result}')"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf '%s' "$PROXIMA_EVIDENCE_SIGNING_KEY_PKCS8_BASE64" | base64 -d > "$TMP/key.der"
openssl pkey -inform DER -in "$TMP/key.der" -out "$TMP/key.pem" >/dev/null 2>&1
openssl pkey -in "$TMP/key.pem" -pubout -outform DER -out "$TMP/public.der" >/dev/null 2>&1
PUBLIC_KEY_HEX="$(tail -c 32 "$TMP/public.der" | xxd -p -c 64)"
printf '%s' "$PAYLOAD" > "$TMP/payload.json"
openssl pkeyutl -sign -rawin -inkey "$TMP/key.pem" -in "$TMP/payload.json" -out "$TMP/signature.bin"
SIGNATURE="$(base64 -w0 "$TMP/signature.bin")"
OUTPUT="$(dirname "$REPORT")/evidence-${PROVIDER}-${RUN_ID}.json"
jq -cnS \
  --arg key_id "$PROXIMA_EVIDENCE_SIGNING_KEY_ID" \
  --arg public_key_hex "$PUBLIC_KEY_HEX" \
  --arg signature "$SIGNATURE" \
  --argjson payload "$PAYLOAD" \
  --argjson provider_result "$RESULT_ROW" \
  '{attestation:{key_id:$key_id,public_key_hex:$public_key_hex,signature:$signature,payload:$payload},provider_result:$provider_result}' > "$OUTPUT"
chmod 600 "$OUTPUT"
echo "Signed provider evidence: $OUTPUT"
echo "Provider: $PROVIDER $PROVIDER_VERSION | outcome=$OUTCOME | engine_commit=$ENGINE_COMMIT"
