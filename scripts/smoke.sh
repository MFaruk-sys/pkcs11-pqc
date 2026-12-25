#!/bin/sh
set -eu
BASE="${BASE:-http://127.0.0.1:8080}"
KEY="$(tr -d '\r\n' < secrets/api_key)"
auth() { curl -fsS -H "X-Api-Key: $KEY" -H "Content-Type: application/json" "$@"; }

echo "== health =="
curl -fsS "$BASE/health"
echo
echo "== token =="
auth "$BASE/v1/token" | head -c 400; echo
echo "== list demo keys =="
KEYS=$(auth "$BASE/v1/keys")
echo "$KEYS"
python3 - <<'PY' "$KEYS"
import json,sys
keys={k["label"]:k for k in json.loads(sys.argv[1])}
assert keys["demo-ecdsa"]["canSign"] and not keys["demo-ecdsa"]["canEncrypt"]
assert keys["demo-mldsa"]["canSign"] and not keys["demo-mldsa"]["canEncrypt"]
assert keys["demo-mlkem"]["canEncapsulate"] and not keys["demo-mlkem"]["canSign"]
assert keys["demo-aes"]["canEncrypt"] and not keys["demo-aes"]["canSign"]
print("usage-ok")
PY
echo "== wrong purpose is 400 =="
CODE=$(curl -sS -o /tmp/kripta-wrong.json -w "%{http_code}" -H "X-Api-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"data":"aGVsbG8="}' "$BASE/v1/keys/demo-mldsa/encrypt")
test "$CODE" = "400"
grep -q "not permitted to encrypt" /tmp/kripta-wrong.json

echo "== classic AES =="
auth -X POST "$BASE/v1/keys/demo-aes/encrypt" -d '{"data":"aGVsbG8="}'
echo
NONCE=$(auth -X POST "$BASE/v1/keys/demo-aes/encrypt" -d '{"data":"aGVsbG8="}')
echo "$NONCE"
# decrypt last encrypt
python3 - <<'PY' "$NONCE"
import json,os,sys,urllib.request
enc=json.loads(sys.argv[1])
key=open('secrets/api_key').read().strip()
req=urllib.request.Request('http://127.0.0.1:8080/v1/keys/demo-aes/decrypt', data=json.dumps(enc).encode(), headers={'X-Api-Key':key,'Content-Type':'application/json'})
print(urllib.request.urlopen(req).read().decode())
PY

sign_verify() {
  label="$1"
  echo "== sign/verify $label =="
  SIG=$(auth -X POST "$BASE/v1/keys/$label/sign" -d '{"data":"aGVsbG8="}')
  echo "$SIG"
  SIGB64=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['signature'])" "$SIG")
  auth -X POST "$BASE/v1/keys/$label/verify" -d "{\"data\":\"aGVsbG8=\",\"signature\":\"$SIGB64\"}"
  echo
}

sign_verify demo-rsa
sign_verify demo-ecdsa
sign_verify demo-mldsa
sign_verify demo-slh

echo "== encapsulate/decapsulate =="
ENC=$(auth -X POST "$BASE/v1/keys/demo-mlkem/encapsulate")
echo "$ENC"
CT=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['ciphertext'])" "$ENC")
auth -X POST "$BASE/v1/keys/demo-mlkem/decapsulate" -d "{\"ciphertext\":\"$CT\"}"
echo

echo "== wrap/unwrap =="
auth "$BASE/v1/keys/smoke-aes" >/dev/null 2>&1 || auth -X POST "$BASE/v1/keys" -d '{"label":"smoke-aes","algorithm":"AES-256"}'
WRAP=$(auth -X POST "$BASE/v1/keys/demo-aes/wrap" -d '{"keyLabel":"smoke-aes"}')
echo "$WRAP"
WB64=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['wrapped'])" "$WRAP")
auth -X POST "$BASE/v1/unwrap" -d "{\"wrappingLabel\":\"demo-aes\",\"newLabel\":\"smoke-unwrapped-$(date +%s)\",\"wrapped\":\"$WB64\"}"
echo

echo "== kcv =="
auth "$BASE/v1/keys/demo-aes/kcv"; echo
echo "== cbom =="
auth "$BASE/v1/inventory/cbom" | head -c 300; echo
echo "== pqc readiness =="
auth "$BASE/v1/reports/pqc-readiness"; echo
echo "== audit verify =="
auth "$BASE/v1/audit/verify"; echo
echo "== metrics =="
curl -fsS "$BASE/metrics" | head -c 200; echo

echo "== hybrid =="
auth "$BASE/v1/keys/demo-x25519" >/dev/null 2>&1 || auth -X POST "$BASE/v1/keys" -d '{"label":"demo-x25519","algorithm":"X25519"}'
PEER="peer-x25519-$(date +%s)"
HY=$(auth -X POST "$BASE/v1/hybrid/encapsulate" -d "{\"mlKemLabel\":\"demo-mlkem\",\"x25519Label\":\"demo-x25519\",\"peerLabel\":\"$PEER\"}")
echo "$HY"
HCT=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['ciphertext'])" "$HY")
auth -X POST "$BASE/v1/hybrid/decapsulate" -d "{\"mlKemLabel\":\"demo-mlkem\",\"x25519Label\":\"demo-x25519\",\"ciphertext\":\"$HCT\",\"sharedSecretLabel\":\"hy-ss-$(date +%s)\"}"
echo
HS=$(auth -X POST "$BASE/v1/hybrid/sign" -d '{"mlDsaLabel":"demo-mldsa","ecdsaLabel":"demo-ecdsa","data":"aGVsbG8="}')
echo "$HS"
HSB=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['signature'])" "$HS")
auth -X POST "$BASE/v1/hybrid/verify" -d "{\"mlDsaLabel\":\"demo-mldsa\",\"ecdsaLabel\":\"demo-ecdsa\",\"data\":\"aGVsbG8=\",\"signature\":\"$HSB\"}"
echo

echo "== dual control =="
auth -X POST "$BASE/v1/keys/split" -d '{"label":"demo-aes","n":3}'; echo
DC=$(auth -X POST "$BASE/v1/dual-control" -d '{"label":"demo-aes","m":2,"n":3}')
echo "$DC"
ID=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['id'])" "$DC")
auth -X POST "$BASE/v1/dual-control/$ID/approve" -d '{"actor":"alice"}'; echo
auth -X POST "$BASE/v1/dual-control/$ID/approve" -d '{"actor":"bob"}'; echo

echo "== TR-31 =="
auth -X POST "$BASE/v1/tr31/wrap" -d '{"kbpkLabel":"demo-aes","keyLabel":"smoke-aes"}'; echo

echo "== payment TEST/DEMO via PayShieldSim =="
auth "$BASE/v1/payment/health"; echo
auth -X POST "$BASE/v1/payment/cvv" -d '{"pan":"4992739871649999","expiry":"2912","serviceCode":"101"}'; echo
auth -X POST "$BASE/v1/payment/pin-block" -d '{"pin":"1234","pan":"4992739871649999","format":"0"}'; echo
auth -X POST "$BASE/v1/payment/pin-block" -d '{"pin":"1234","pan":"4992739871649999","format":"4"}'; echo
auth -X POST "$BASE/v1/payment/pin-translate" -d '{"pin":"1234","pan":"4992739871649999"}'; echo
auth -X POST "$BASE/v1/payment/dukpt" -d '{"pin":"1234","pan":"4992739871649999"}'; echo
auth -X POST "$BASE/v1/payment/pvv" -d '{"pan":"4992739871649999","pin":"1234","pvki":1}'; echo

echo "== cleanup temporary keys =="
auth -X POST "$BASE/v1/keys/cleanup"; echo

echo SMOKE_OK
