# Security

Kripta.Pkcs11 is a development library and local PKCS#11 service. SoftHSM2 and PayShieldSim are software simulators. They are not certified HSMs, not PCI PTS devices, and not a substitute for a production payment HSM.

## Secrets

- PINs, API keys, and key material must never be committed, logged, or baked into images.
- Compose mounts `secrets/user_pin`, `secrets/so_pin`, and `secrets/api_key`. If those files are missing, the container generates them on first start. `scripts/bootstrap.sh` can also create them. The directory is gitignored. `secrets.example/` holds placeholders only.
- The API reads secrets from files (`*_FILE`) or environment variables. Prefer files.
- Audit records store actor, operation, key label, result, and correlation id. They do not store PINs, payloads, or key bytes.

## API

- `/health`, `/docs`, `/openapi.json`, `/metrics`, and the static UI are unauthenticated.
- Responses send CSP, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, and `Permissions-Policy`. Script sources stay `'self'`. Style sources allow `'unsafe-inline'` because the React Flow graph positions nodes with inline styles.
- `/v1/events` is an authenticated Server-Sent Events stream of operation name, algorithm, latency, and result. It does not carry payloads or key material.
- Every `/v1` route requires `X-Api-Key`, compared in constant time.
- Request bodies are limited to 64 KiB.
- Labels are restricted to a small character set.
- Algorithm policy rejects algorithms outside the allow-list. RSA below 3072 bits is rejected.
- Each key has one purpose. Signature keys cannot encrypt, ML-KEM keys cannot sign, and AES keys cannot sign. The API returns HTTP 400 with a clear message when a caller asks for the wrong operation.
- Cryptoperiods are stored as PKCS#11 start/end dates. Expired keys cannot sign, encrypt, wrap, or encapsulate.
- `/metrics` exposes operation counts and latency only. It does not include key labels, PINs, or payloads. The error rate counts real failures. Validation rejects and negative-test 4xx results are reported separately as rejections.
- The audit log stores actor, operation, key label, result, and correlation id. The console log viewer never displays secrets or key material.

## Token and process

- The container initializes SoftHSM2, then drops to uid 10001.
- The API process is not meant to run as root after startup.
- Demo AES keys are extractable so wrap, KCV fallback, dual-control split, and TEST TR-31 can run. Private keys are not extractable.

## Payment operations

All `/v1/payment/*` routes and TR-31 helpers are **TEST/DEMO ONLY**.

- The payment interface talks TCP to PayShieldSim or a real payShield host. Swap host and port to point at hardware.
- PayShieldSim never returns clear keys. Smoke tests unwrap simulator blobs with the published deterministic test LMK so a PIN block can be encrypted for CA/CI. A real terminal sends PIN blocks already encrypted.
- Format 4 PIN blocks, PVV, AES-DUKPT, and TR-31 version D are implemented in-process because PayShieldSim does not provide those commands.
- Do not use these paths with live PANs, PINs, or production keys.

## Reporting

Report suspected vulnerabilities privately through [GitHub security advisories](https://github.com/MFaruk-sys/pkcs11-pqc/security/advisories/new). Do not open a public issue that includes secrets, PINs, or key material.
