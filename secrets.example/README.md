# Local demo secrets

These files are templates only. They are not real PINs or API keys.

On first `docker compose up`, the API container creates `secrets/user_pin`, `secrets/so_pin`, and `secrets/api_key` if they are missing. The generated values stay on the host and are gitignored.

You can also create them yourself:

```sh
./scripts/bootstrap.sh
```

Never commit the generated files.
