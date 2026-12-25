<p align="center">
  <img src="docs/images/hero.jpg" alt="Kripta.Pkcs11 — post-quantum crypto over PKCS#11 3.2" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/MFaruk-sys/pkcs11-pqc/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-0f766e" /></a>
  <img alt=".NET 10" src="https://img.shields.io/badge/.NET-10-512BD4" />
  <img alt="PKCS#11 3.2" src="https://img.shields.io/badge/PKCS%2311-3.2-115e59" />
  <img alt="Docker Compose" src="https://img.shields.io/badge/Docker-compose-2496ED" />
</p>

# Kripta.Pkcs11

**Post-quantum crypto over PKCS#11 3.2 — docker compose up and ready**

Source: [https://github.com/MFaruk-sys/pkcs11-pqc](https://github.com/MFaruk-sys/pkcs11-pqc)

Kripta.Pkcs11 is a lean C# / .NET 10 PKCS#11 3.2 library with ML-KEM, ML-DSA, and SLH-DSA, a small REST API, and a local console. SoftHSM2 and PayShieldSim run beside it in Docker Compose.

Inspired by Pkcs11Interop. This is a from-scratch rewrite, not a fork, and it is not affiliated with that project.

SoftHSM2 and PayShieldSim are **software simulators**. They are not certified HSMs and not PCI PTS devices. Payment routes are **TEST/DEMO ONLY**.

<p align="center">
  <img src="docs/images/demo-mode.gif" alt="Demo mode animating a post-quantum request from the client to SoftHSM" width="100%" />
</p>

## Screenshots

| Overview | Post-Quantum |
| --- | --- |
| ![Overview](docs/images/overview.png) | ![Post-Quantum](docs/images/post-quantum.png) |

| Live request flow | Playground |
| --- | --- |
| ![Live request flow](docs/images/live-flow.png) | ![Playground](docs/images/playground.png) |

| Observability | Compliance |
| --- | --- |
| ![Observability](docs/images/observability.png) | ![Compliance](docs/images/compliance.png) |

<p align="center">
  <img src="docs/images/mobile.png" alt="Mobile overview" width="320" />
</p>

## Quick start

```sh
git clone https://github.com/MFaruk-sys/pkcs11-pqc.git
cd pkcs11-pqc
docker compose up --build
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080).

On first start the API container creates local demo secrets if they are missing:

- API key: `secrets/api_key`
- User PIN: `secrets/user_pin`
- SO PIN: `secrets/so_pin`

Those files are gitignored. `secrets.example/` holds placeholders only. You can also run `./scripts/bootstrap.sh` before compose.

Paste the API key into the console. OpenAPI is at `/docs`. Prometheus metrics are at `/metrics`.

```sh
KEY=$(tr -d '\r\n' < secrets/api_key)
curl -fsS http://127.0.0.1:8080/health
curl -fsS -H "X-Api-Key: $KEY" http://127.0.0.1:8080/v1/keys
```

Smoke test after the stack is healthy:

```sh
./scripts/smoke.sh
```

## Ready functions

```sh
KEY=$(tr -d '\r\n' < secrets/api_key)

# ML-DSA-65 sign
curl -fsS -H "X-Api-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"data":"aGVsbG8="}' http://127.0.0.1:8080/v1/keys/demo-mldsa/sign

# ML-KEM-768 encapsulate
curl -fsS -H "X-Api-Key: $KEY" -X POST \
  http://127.0.0.1:8080/v1/keys/demo-mlkem/encapsulate

# SLH-DSA-SHA2-128S sign
curl -fsS -H "X-Api-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"data":"aGVsbG8="}' http://127.0.0.1:8080/v1/keys/demo-slh/sign

# AES-256-GCM encrypt
curl -fsS -H "X-Api-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"data":"aGVsbG8="}' http://127.0.0.1:8080/v1/keys/demo-aes/encrypt

# Hybrid X25519 + ML-KEM-768
curl -fsS -H "X-Api-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"mlKemLabel":"demo-mlkem","x25519Label":"demo-x25519","peerLabel":"peer-readme"}' \
  http://127.0.0.1:8080/v1/hybrid/encapsulate
```

Verify and decapsulate take the signature or ciphertext from the previous response. The console Playground runs the same calls and shows a copyable curl example.

## Architecture

```mermaid
flowchart LR
  Client[Console or curl] --> API[REST API]
  API --> Lib[Kripta.Pkcs11]
  Lib --> Token[SoftHSM2 token]
  API --> Pay[PayShieldSim TEST/DEMO]
```

The console is a static Vite build served by the ASP.NET API. `docker compose up --build` compiles the UI, builds SoftHSM2 against OpenSSL 3.5, and starts PayShieldSim.

## Features

- Classic: AES-256-GCM, RSA-3072-PSS, ECDSA P-256, X25519
- Hybrid: X25519 + ML-KEM-768, composite ML-DSA-65 + ECDSA
- Key lifecycle, cryptoperiod, algorithm policy, KCV, wrap/unwrap
- Hash-chained audit log, CycloneDX CBOM, NIST IR 8547 PQC readiness report
- Dual control (XOR split + M-of-N approval)
- TR-31 version D with an AES KBPK (**TEST/DEMO ONLY**)
- Payment TCP client for PayShieldSim / payShield (**TEST/DEMO ONLY**)
- One purpose per key. Wrong-purpose calls return HTTP 400.
- Console: Overview, Post-Quantum, Keys, Playground, Observability, Compliance, Payments TEST/DEMO. Turkish and English. Dark theme by default.

### Post-quantum algorithms

| Algorithm | Family | Role on this token |
| --- | --- | --- |
| ML-KEM-512 | FIPS 203 | encapsulate / decapsulate |
| ML-KEM-768 | FIPS 203 | encapsulate / decapsulate |
| ML-KEM-1024 | FIPS 203 | encapsulate / decapsulate |
| ML-DSA-44 | FIPS 204 | sign / verify |
| ML-DSA-65 | FIPS 204 | sign / verify |
| ML-DSA-87 | FIPS 204 | sign / verify |
| SLH-DSA-SHA2-128S | FIPS 205 | sign / verify |

LMS/HSS/XMSS are omitted because SoftHSM2 does not implement them. See Limitations.

## PCI and OWASP measures

This is a lab stack, not a certified payment system. The service still applies a small set of controls:

- API key required on every `/v1` route, compared in constant time
- PINs and the API key read from files, never from image layers or committed defaults
- Request body limit, label allow-list, algorithm policy, RSA minimum 3072
- CSP, `nosniff`, frame denial, and a restrictive permissions policy
- No secrets, payloads, or key bytes in logs, audit records, or `/metrics`
- Container drops to uid 10001 after token initialization
- Payment helpers stay behind a **TEST/DEMO ONLY** warning

Read [`SECURITY.md`](https://github.com/MFaruk-sys/pkcs11-pqc/blob/main/SECURITY.md) before any non-lab use.

## Library

```csharp
using var token = new Pkcs11Token(new TokenOptions {
    LibraryPath = "/usr/local/lib/softhsm/libsofthsm2.so",
    TokenLabel = "kripta",
    UserPin = pin
});
token.GenerateKey("app-mldsa", "ML-DSA-65");
var sig = token.Sign("app-mldsa", "hello"u8);
```

Handles never leave `Pkcs11Token`. Callers use labels.

## Tests

```sh
dotnet test Kripta.Pkcs11.slnx -c Release
```

Integration tests run when `PKCS11_LIB` and `PKCS11_USER_PIN` point at a live token.

## Layout

- `src/Kripta.Pkcs11` — library
- `src/Kripta.Pkcs11.Api` — REST + static console host
- `console/` — shadcn-admin based UI (Vite, React, TypeScript)
- `src/Kripta.Pkcs11.Cli` — `kripta-pkcs11 list|info|gen|sign|verify|encrypt|encapsulate|kcv`
- `bench/Kripta.Pkcs11.Bench` — BenchmarkDotNet timings
- `docker/` — SoftHSM2 built against OpenSSL 3.5.10
- `compose.yml` — API + PayShieldSim
- `docs/images/` — README screenshots and demo GIF

## How Ponytail was applied

This library is a from-scratch rewrite inspired by Pkcs11Interop. No Pkcs11Interop source was copied. Pkcs11Interop 5.3.0 is about 949 C# files and roughly 147,000 lines, mostly four platform copies of LowLevelAPI (~7,820 lines each) and HighLevelAPI (~16,239 lines each). This repository is 4,571 lines of C# in total. The PKCS#11 library itself is 2,514 lines.

What was cut or reused:

- **Platform variants.** One Linux x64 path with `CK_ULONG` as `nuint`. No Win32/Unix32 copies, no Pack=1 duplicates, no runtime ulong-width switch.
- **API surface.** Only the Cryptoki calls the ready functions need: initialize, slot/token info, session, login, find, attributes, generate, sign/verify, encrypt/decrypt, wrap/unwrap, derive, encapsulate/decapsulate, destroy, random. No PKCS#11 URI parser, no message-based APIs, no vendor extensions.
- **Abstractions.** One concrete `Pkcs11Token` keyed by label. No factory layer, no `ISession`/`IObject` hierarchy, no LowLevel vs HighLevel split. Handles never leave the token type.
- **Marshalling.** .NET 10 `LibraryImport` and a `DllImportResolver` instead of hand-built delegate tables from `CK_FUNCTION_LIST`.
- **Stdlib / .NET 10 crypto.** Token operations stay on PKCS#11. Host helpers reuse the BCL: `SHA256` for the audit chain, `HKDF` for the X25519+ML-KEM combiner, `Aes` and `TripleDES` only in TEST/DEMO payment and TR-31 helpers, `RandomNumberGenerator` and `CryptographicOperations` for nonces and zeroization. ML-DSA in unit tests uses `System.Security.Cryptography.MLDsa` as an independent check, not as a second production path.
- **PayShieldSim reuse.** Compose builds the public PayShieldSim image and the payment client speaks its TCP framing and existing NC/A0/AS/CW/CY/CA/CI commands. Only gaps the simulator does not provide (TR-31 D, format 4 PIN, PVV, AES-DUKPT) are filled in-process and labeled TEST/DEMO ONLY.
- **Console.** The UI reuses the MIT shadcn-admin layout, cards, tables, command palette, and theme switch instead of a hand-rolled dashboard.

What was deliberately not cut:

- Input validation at the API and library boundary (labels, body size, algorithm allow-list, RSA minimum, one purpose per key).
- Secret handling: PIN and API key from files, constant-time compare, no secrets in logs, audit, metrics, or images.
- Cryptoperiod enforcement, hash-chained audit, and wrong-purpose rejection.
- Unit, integration, and negative tests. The suite is part of the deliverable, not an optional extra.

## Limitations

- SoftHSM2 is a software token, not a certified HSM.
- LMS/HSS/XMSS are omitted because SoftHSM2 does not implement them. The pinned SoftHSM commit exposes no `CKM_HSS`, `CKM_XMSS`, or `CKM_XMSSMT` mechanisms, and stateful signatures need token-side state tracking that this software token does not provide.
- PayShieldSim is a simulator. Payment, PIN, PVV, DUKPT, and TR-31 paths are **TEST/DEMO ONLY**. Do not use live PANs, PINs, or production keys.
- Linux x64 is the supported library path.

## Credits and licenses

| Component | License | Notes |
| --- | --- | --- |
| Kripta.Pkcs11 | MIT | This repository. See [`LICENSE`](https://github.com/MFaruk-sys/pkcs11-pqc/blob/main/LICENSE). |
| [shadcn-admin](https://github.com/satnaing/shadcn-admin) | MIT | Console layout. Copyright (c) 2024 Sat Naing. See `console/LICENSE`. |
| [React Flow](https://reactflow.dev) (`@xyflow/react`) | MIT | Live request graph. Copyright (c) 2019-2025 webkid GmbH. The canvas attribution is hidden; this credit remains. |
| [SoftHSM2](https://github.com/softhsm/SoftHSMv2) | BSD-2-Clause | Software PKCS#11 token used by Compose. |
| [PayShieldSim](https://github.com/MFaruk-sys/PayShieldSim) | See upstream | Payment simulator used only for TEST/DEMO routes. |
| OpenSSL 3.5 | Apache-2.0 | Built into the SoftHSM image for ML-KEM, ML-DSA, and SLH-DSA. |

## Roadmap

- Hardware PKCS#11 token profiles, once a lab token with ML-KEM and ML-DSA is available
- LMS/HSS or XMSS only if a token implements the mechanisms and state
- Optional NuGet package publish
- Additional console languages beyond Turkish and English

## Türkçe

**PKCS#11 3.2 üzerinde post-kuantum kripto — docker compose up ve hazır**

Kaynak: [https://github.com/MFaruk-sys/pkcs11-pqc](https://github.com/MFaruk-sys/pkcs11-pqc)

Kripta.Pkcs11, ML-KEM, ML-DSA ve SLH-DSA destekleyen yalın bir C# / .NET 10 PKCS#11 3.2 kütüphanesidir. Yanında küçük bir REST API ve yerel bir konsol vardır.

```sh
git clone https://github.com/MFaruk-sys/pkcs11-pqc.git
cd pkcs11-pqc
docker compose up --build
```

Arayüz: [http://127.0.0.1:8080](http://127.0.0.1:8080). API anahtarı ilk açılışta `secrets/api_key` dosyasına yazılır. Bu dosyalar gitignore içindedir.

Konsol sayfaları: Özet, Post-Kuantum, Anahtarlar, Deneme alanı, Gözlemlenebilirlik, Uyum, Ödeme TEST/DEMO. Demo modu canlı bir PQC dizisi çalıştırır.

Ödeme uçları yalnızca **TEST/DEMO** içindir. Canlı PAN, PIN veya üretim anahtarı kullanmayın. SoftHSM2 ve PayShieldSim yazılım simülatörüdür; sertifikalı HSM değildir.

LMS/HSS ve XMSS, sabitlenen SoftHSM sürümünde olmadığı için yoktur.

Katkı için [`CONTRIBUTING.md`](https://github.com/MFaruk-sys/pkcs11-pqc/blob/main/CONTRIBUTING.md), güvenlik için [`SECURITY.md`](https://github.com/MFaruk-sys/pkcs11-pqc/blob/main/SECURITY.md) dosyasına bakın.
