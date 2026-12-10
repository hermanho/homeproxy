#!/bin/sh
# Run with OpenWrt ucode installed.
set -eu
TEST_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM
cat >"$TMP_DIR/old" <<'JSON'
{"dns":{"rules":[{"query_type":["A"],"rule_set":["remote"],"domain_suffix":["a.test"]}]},"route":{"rule_set":[{"tag":"remote","type":"remote","url":"http://127.0.0.1/first","format":"binary"}]}}
JSON
sed 's/a.test/b.test/' "$TMP_DIR/old" >"$TMP_DIR/rule-edit"
sed 's@/first@/second@' "$TMP_DIR/old" >"$TMP_DIR/new-url"
sed 's/"query_type":\["A"\],//' "$TMP_DIR/old" >"$TMP_DIR/legacy"
sed 's/"rule_set":\["remote"\]/"match_response":true,"rule_set":["remote"]/' "$TMP_DIR/new-url" >"$TMP_DIR/response"
GUARD="$TEST_DIR/root/etc/homeproxy/scripts/check_remote_dns_reload.uc"
ucode -S "$GUARD" "$TMP_DIR/old" "$TMP_DIR/rule-edit"
ucode -S "$GUARD" "$TMP_DIR/old" "$TMP_DIR/response"
if ucode -S "$GUARD" "$TMP_DIR/old" "$TMP_DIR/new-url" 2>/dev/null; then exit 1; fi
if ucode -S "$GUARD" "$TMP_DIR/legacy" "$TMP_DIR/old" 2>/dev/null; then exit 1; fi
echo "Remote DNS reload guard checks passed"
