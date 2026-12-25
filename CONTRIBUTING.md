# Contributing

Thanks for looking at Kripta.Pkcs11.

## Development

1. Install the .NET 10 SDK, Docker, and Node 22 with pnpm.
2. Clone [https://github.com/MFaruk-sys/pkcs11-pqc](https://github.com/MFaruk-sys/pkcs11-pqc) and start the local stack with `docker compose up --build`. The first start generates demo PINs and an API key under `secrets/`.
3. Run the library tests with `dotnet test Kripta.Pkcs11.slnx -c Release`.
4. Build the console with `cd console && pnpm install && pnpm build`.

Integration tests that need a token run when `PKCS11_LIB` and `PKCS11_USER_PIN` point at a live SoftHSM token.

## Pull requests

- Keep secrets, PINs, API keys, and key material out of commits, logs, screenshots, and issues.
- Payment, TR-31, PIN, and DUKPT paths stay labeled **TEST/DEMO ONLY**.
- Do not add live PANs or production keys to tests. Use the published test values already in the smoke script.
- Prefer a small change with a test over a large rewrite.

## Security

Report suspected vulnerabilities privately through [GitHub security advisories](https://github.com/MFaruk-sys/pkcs11-pqc/security/advisories/new). Do not open a public issue that includes secrets.
