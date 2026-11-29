#!/usr/bin/env bash
# Deploy the console to a host that already has Docker and this repo checked out.
#
#   ./deploy/deploy.sh            # update, build, restart
#   ./deploy/deploy.sh --check    # verify only, change nothing
#
# Deliberately boring: no secrets in here, no curl | bash, no silent sudo.

set -euo pipefail

REPO_DIR="${METIS_REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
SERVICE="${METIS_SERVICE:-metis-console}"
FRONTEND="$REPO_DIR/metis/interface/web/frontend"
CHECK_ONLY=0
[[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

say "Environment"
command -v docker >/dev/null || die "docker is not installed"
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable"
command -v uv >/dev/null || die "uv is not installed"
[[ -d "$REPO_DIR/.git" ]] || die "$REPO_DIR is not a git checkout"
echo "repo:    $REPO_DIR"
echo "service: $SERVICE"

if [[ $CHECK_ONLY -eq 1 ]]; then
	say "Backend tests"
	(cd "$REPO_DIR" && uv run --no-sync pytest -q -m "not docker" tests/test_web_auth.py \
		tests/test_web_server.py tests/test_web_protocol.py tests/test_web_runs.py \
		tests/test_web_api.py tests/test_web_engagements.py tests/test_web_profiles.py \
		tests/test_web_probe.py tests/test_web_accounts.py tests/test_web_membership.py \
		tests/test_web_retention.py tests/test_web_browser.py tests/test_web_backup.py \
		tests/test_novnc_template.py)
	say "Lint and types"
	(cd "$REPO_DIR" && uv run --no-sync ruff check metis/interface/web)
	(cd "$REPO_DIR" && uv run --no-sync mypy metis/interface/web)
	echo
	echo "Checks passed. Nothing was changed."
	exit 0
fi

say "Update"
git -C "$REPO_DIR" fetch --quiet origin
git -C "$REPO_DIR" merge --ff-only origin/main
REVISION="$(git -C "$REPO_DIR" rev-parse --short HEAD)"
echo "at $REVISION"

say "Python environment"
(cd "$REPO_DIR" && uv sync --frozen)

say "Console bundle"
if command -v npm >/dev/null; then
	(cd "$FRONTEND" && npm ci --no-audit --no-fund && npm run build)
else
	# The built bundle is committed, so Node is optional on the server.
	echo "npm not found; using the committed bundle in metis/interface/web/static"
fi

say "Restart"
sudo systemctl restart "$SERVICE"
sleep 2
sudo systemctl is-active --quiet "$SERVICE" || die "$SERVICE failed to start; see journalctl -u $SERVICE"

say "Health"
BUILD_ID="$REVISION" curl -fsS http://127.0.0.1:8787/api/health \
	| python3 -c 'import json,sys; d=json.load(sys.stdin); print("schema", d["schema"], "commit", d["build"]["commit"], "uptime", d["build"]["uptime_seconds"], "s")'

say "Backup before you walk away"
echo "  metis web backup --data-dir /var/lib/metis/console --out /var/backups/metis-\$(date +%F).tar.gz"
echo
echo "Deployed $REVISION."
