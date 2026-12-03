# Headscale 0.29.8 with Certbot TLS rotation

This image uses the official Headscale binary. `inotifywait` watches the Certbot lineage directory so it sees symlink replacements. After a one-second quiet period, the supervisor checks the certificate chain against the image's trusted roots, verifies the IP SAN and validity dates, and checks that the private key matches. It stages the validated files in a private directory on `/tmp` (a tmpfs in Compose), stops Headscale with SIGTERM, and starts it again. Headscale 0.29.8 only reloads its ACL policy on SIGHUP. Invalid updates leave the running server alone, and identical chains do not trigger a restart.

## Deploy

Use Docker Engine 26+ and Docker Compose 2.26+ for volume subpaths.

1. Copy `.env.example` to `.env`. Set `HEADSCALE_IP` to the certificate's IP and adjust the paths if your Certbot lineage uses a different name. For IPv6, use brackets in `HEADSCALE_SERVER_URL` only.
2. Set `HEADSCALE_CONFIG_DIR` and `HEADSCALE_DATA_DIR` to your existing directories. Keep `config.yaml`, the database, and keys in place. If the existing deployment uses a named data volume, use that same volume at `/var/lib/headscale` in `compose.yaml` instead of the bind mount. Stop the old Headscale instance before starting this one.
3. Ensure the external volume `amnezia-admin_amnezia-admin-data` already contains `letsencrypt/live/` and `letsencrypt/archive/`. Compose mounts the `letsencrypt` subpath read-only so the relative symlinks resolve.
4. Use `docker compose up -d`. For a local image, set `HEADSCALE_IMAGE=headscale-tls:local` in `.env` and first run `docker build -t headscale-tls:local .`.

Compose sets the public URL and listens on TCP 8443. UDP 3478 is published for STUN when the embedded DERP server is enabled and configured to listen there. Leave `tls_letsencrypt_hostname` empty in Headscale's YAML; Certbot supplies the files. An invalid initial pair fails startup. Docker restarts the container after a failure or host reboot unless it was explicitly stopped.

## Test and release

On Linux with Docker, Python 3.9+, and OpenSSL:

```sh
docker compose --env-file .env.example config --quiet
docker build -t headscale-tls:test .
python3 tests/integration.py
```

GitHub Actions builds the image and runs the integration test on pushes to `main` and on `v*` tags. Only successful tag builds publish to `ghcr.io/ivengurcev/headscale` for amd64 and arm64.
