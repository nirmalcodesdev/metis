# Deploying the Metis console

Target: one Ubuntu 24.04 host with Docker, running the console on loopback and
Caddy in front of it. Everything here is written for that box; none of it is
exercised by the test suite, which runs on a laptop without a public domain.

## What has been verified, and what has not

Verified by tests: routing, auth, roles, membership, profiles, retention,
backup/restore round-trip, and the browser proxy against two live sandbox
containers (HTTP + websocket).

Not verified: TLS issuance, DNS, the systemd unit, and `deploy.sh` itself.
Treat those as review-needed on first run.

## First install

```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin metis
sudo mkdir -p /opt/metis /var/lib/metis/console /var/backups
sudo chown -R metis:metis /opt/metis /var/lib/metis

sudo -u metis git clone https://github.com/nirmalcodesdev/metis.git /opt/metis
cd /opt/metis && sudo -u metis uv sync --frozen

# Owner account. The password is read from stdin, never from argv.
printf '%s\n' "$OWNER_PASSWORD" | sudo -u metis /opt/metis/.venv/bin/metis web init \
  --data-dir /var/lib/metis/console \
  --email you@example.com \
  --password-stdin
```

## Service

```bash
sudo cp deploy/metis-console.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now metis-console
systemctl status metis-console
```

The unit runs as `metis` and needs the Docker socket — grant it deliberately:

```bash
sudo usermod -aG docker metis   # simplest; a socket proxy is stricter
sudo systemctl restart metis-console
```

## Edge and the wildcard

`deploy/Caddyfile` serves both the console and `<ticket>.b.<domain>`. The
wildcard needs a **DNS-01** challenge; HTTP-01 cannot issue for `*.b.example.com`.

```bash
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Set DNS before starting: `A console.example.com -> <host>` and
`A *.b.example.com -> <host>`. Then set `METIS_BROWSER_BASE_DOMAIN=example.com`
in the unit so the console hands out subdomain URLs instead of path URLs.

Without a wildcard, drop `METIS_BROWSER_BASE_DOMAIN`: desktops then use
`/b/<ticket>/` on the console origin, which also works through a tunnel.

## Backup and restore

The database and `secrets.key` must travel together — ciphertext without the key
is a brick, and the key without the database is a loose secret.

```bash
metis web backup  --data-dir /var/lib/metis/console --out /var/backups/metis-$(date +%F).tar.gz
metis web restore --data-dir /var/lib/metis/console-restored --from /var/backups/metis-2026-11-29.tar.gz
```

Run directories are **not** copied: they are large and already one directory per
run. Archive `/var/lib/metis/console/runs` separately if you need the evidence.

Restore refuses archives without a manifest and refuses members that would
escape the target directory.

## Upgrades

```bash
./deploy/deploy.sh --check   # tests, lint, types; changes nothing
./deploy/deploy.sh           # ff-only merge, sync, rebuild bundle, restart, health
```

Health reports the commit the process actually loaded. A console serving old
code looks like a missing feature, so check `build.commit` against `git rev-parse
HEAD` when a page 404s — that is what the "stale" warning in Settings is for.
