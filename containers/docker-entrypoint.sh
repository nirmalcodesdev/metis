#!/bin/bash
set -e

if [ -n "${METIS_HOST_UID:-}" ] && [ "${METIS_HOST_UID}" != "0" ] && [ "${METIS_HOST_UID}" != "$(id -u)" ]; then
  exec sudo -E -- bash -c '
    set -e
    gid="${METIS_HOST_GID:-$METIS_HOST_UID}"
    old_uid="$1"
    old_gid="$2"
    export PATH="$3"
    shift 3
    sed -i "s|^pentester:x:${old_uid}:${old_gid}:|pentester:x:${METIS_HOST_UID}:${gid}:|" /etc/passwd
    sed -i "s|^pentester:x:${old_gid}:|pentester:x:${gid}:|" /etc/group
    chown -R "${METIS_HOST_UID}:${gid}" /home/pentester /app/certs
    chown "${METIS_HOST_UID}:${gid}" /workspace
    exec setpriv --reuid "${METIS_HOST_UID}" --regid "${gid}" --init-groups "$0" "$@"
  ' "$0" "$(id -u)" "$(id -g)" "$PATH" "$@"
fi

CAIDO_PORT=48080
CAIDO_LOG="/tmp/caido_startup.log"
CAIDO_SUPERVISOR_LOG="/tmp/caido_supervisor.log"
# The supervisor reads these defaults; export so overrides stay in sync.
export CAIDO_PORT CAIDO_LOG CAIDO_SUPERVISOR_LOG

if [ ! -f /app/certs/ca.p12 ]; then
  echo "ERROR: CA certificate file /app/certs/ca.p12 not found."
  exit 1
fi

# Caido enforces a Host allowlist (DNS-rebinding protection) and rejects requests
# whose Host header is a hostname it doesn't recognize. To reach Caido over a
# hostname (rather than an IP literal), set METIS_CAIDO_ALLOWED_DOMAINS to a
# comma-separated list of hostnames to allow. Unset by default.
# See https://docs.caido.io/app/guides/domain_allowlist
CAIDO_UI_DOMAIN_ARGS=()
if [ -n "${METIS_CAIDO_ALLOWED_DOMAINS:-}" ]; then
  IFS=',' read -ra _caido_domains <<< "${METIS_CAIDO_ALLOWED_DOMAINS}"
  for _d in "${_caido_domains[@]}"; do
    [ -n "$_d" ] && CAIDO_UI_DOMAIN_ARGS+=(--ui-domain "$_d")
  done
fi

# Launch the SUPERVISED Caido sidecar. caido-cli is the single interception
# point for all sandbox HTTP(S) traffic, and heavy multi-agent scans can crash
# or stall it. The supervisor restarts the process on exit or listener stall
# (capped backoff) and logs to $CAIDO_SUPERVISOR_LOG; the host-side Caido
# client detects the restart and re-selects the same project, so a mid-scan
# restart is transparent to the agents.
caido-supervisor.sh \
          --listen 0.0.0.0:${CAIDO_PORT} \
          --allow-guests \
          --no-logging \
          --no-open \
          "${CAIDO_UI_DOMAIN_ARGS[@]}" \
          --import-ca-cert /app/certs/ca.p12 \
          --import-ca-cert-pass "" &

echo "Started supervised Caido on port $CAIDO_PORT (supervisor log: $CAIDO_SUPERVISOR_LOG)"

echo "Waiting for Caido API to be ready..."
CAIDO_READY=false
for i in {1..45}; do
  if curl -s -o /dev/null -w "%{http_code}" http://localhost:${CAIDO_PORT}/graphql/ | grep -qE "^(200|400)$"; then
    echo "Caido API is ready (attempt $i)."
    CAIDO_READY=true
    break
  fi
  sleep 1
done

if [ "$CAIDO_READY" = false ]; then
  echo "ERROR: Caido API did not become ready within 45 seconds."
  echo "=== Supervisor log ==="
  cat "$CAIDO_SUPERVISOR_LOG" 2>/dev/null || echo "(no log available)"
  echo "=== Caido log ==="
  cat "$CAIDO_LOG" 2>/dev/null || echo "(no log available)"
  exit 1
fi

sleep 2

echo "Caido is up — host bootstraps the guest token + project via the Python SDK."

echo "Configuring system-wide proxy settings..."

# Alias target.local to 127.0.0.1 so local targets started inside the sandbox
# can be proxied through Caido when desired, while exempting Caido's own port
# from NO_PROXY recursion.
if ! grep -q "target.local" /etc/hosts 2>/dev/null; then
  echo "127.0.0.1 target.local" | sudo tee -a /etc/hosts >/dev/null 2>&1 || true
fi

cat << EOF | sudo tee /etc/profile.d/proxy.sh
export http_proxy=http://127.0.0.1:${CAIDO_PORT}
export https_proxy=http://127.0.0.1:${CAIDO_PORT}
export HTTP_PROXY=http://127.0.0.1:${CAIDO_PORT}
export HTTPS_PROXY=http://127.0.0.1:${CAIDO_PORT}
export ALL_PROXY=http://127.0.0.1:${CAIDO_PORT}
export NO_PROXY=127.0.0.1:${CAIDO_PORT},localhost:${CAIDO_PORT},challenges.cloudflare.com,*.kasada.io,client.datadome.co,*.perimeterx.net,*.humansecurity.com,*.akamaized.net,geo.captcha-delivery.com,*.arkoselabs.com,*.recaptcha.net,*.hcaptcha.com
export no_proxy=127.0.0.1:${CAIDO_PORT},localhost:${CAIDO_PORT},challenges.cloudflare.com,*.kasada.io,client.datadome.co,*.perimeterx.net,*.humansecurity.com,*.akamaized.net,geo.captcha-delivery.com,*.arkoselabs.com,*.recaptcha.net,*.hcaptcha.com
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EOF

cat << EOF | sudo tee /etc/environment
http_proxy=http://127.0.0.1:${CAIDO_PORT}
https_proxy=http://127.0.0.1:${CAIDO_PORT}
HTTP_PROXY=http://127.0.0.1:${CAIDO_PORT}
HTTPS_PROXY=http://127.0.0.1:${CAIDO_PORT}
ALL_PROXY=http://127.0.0.1:${CAIDO_PORT}
NO_PROXY=127.0.0.1:${CAIDO_PORT},localhost:${CAIDO_PORT},challenges.cloudflare.com,*.kasada.io,client.datadome.co,*.perimeterx.net,*.humansecurity.com,*.akamaized.net,geo.captcha-delivery.com,*.arkoselabs.com,*.recaptcha.net,*.hcaptcha.com
no_proxy=127.0.0.1:${CAIDO_PORT},localhost:${CAIDO_PORT},challenges.cloudflare.com,*.kasada.io,client.datadome.co,*.perimeterx.net,*.humansecurity.com,*.akamaized.net,geo.captcha-delivery.com,*.arkoselabs.com,*.recaptcha.net,*.hcaptcha.com
EOF

cat << EOF | sudo tee /etc/wgetrc
use_proxy=yes
http_proxy=http://127.0.0.1:${CAIDO_PORT}
https_proxy=http://127.0.0.1:${CAIDO_PORT}
EOF

# Use POSIX `.` (not the bashism `source`) so these lines are safe when the rc
# files are read by a POSIX shell (e.g. `sh -lc`), which otherwise fails with
# "source: not found". `.` is understood by bash, zsh, and dash alike.
echo ". /etc/profile.d/proxy.sh" >> ~/.bashrc
echo ". /etc/profile.d/proxy.sh" >> ~/.zshrc

. /etc/profile.d/proxy.sh

echo "✅ System-wide proxy configuration complete"

echo "Adding CA to browser trust store..."
sudo -u pentester mkdir -p /home/pentester/.pki/nssdb
touch /tmp/nss_empty_pwd
sudo -u pentester certutil -N -d sql:/home/pentester/.pki/nssdb -f /tmp/nss_empty_pwd 2>/dev/null || true
sudo -u pentester certutil -A -n "Testing Root CA" -t "C,," -i /app/certs/ca.crt -d sql:/home/pentester/.pki/nssdb 2>/dev/null || true
rm -f /tmp/nss_empty_pwd 2>/dev/null || true
echo "✅ CA added to browser trust store"

# Normalize agent-browser proxy bypass flags to avoid multi-target headless Chromium abort (exit code 13)
if [ -f /etc/profile.d/agent-browser.sh ]; then
  sed -i 's/,challenges.cloudflare.com/;challenges.cloudflare.com/g; s/,\*\.kasada\.io/;*.kasada.io/g; s/,client\.datadome\.co/;client.datadome.co/g; s/,\*\.perimeterx\.net/;*.perimeterx.net/g; s/,\*\.humansecurity\.com/;*.humansecurity.com/g; s/,\*\.akamaized\.net/;*.akamaized.net/g; s/,geo\.captcha-delivery\.com/;geo.captcha-delivery.com/g; s/,\*\.arkoselabs\.com/;*.arkoselabs.com/g; s/,\*\.recaptcha\.net/;*.recaptcha.net/g; s/,\*\.hcaptcha\.com/;*.hcaptcha.com/g' /etc/profile.d/agent-browser.sh 2>/dev/null || true
fi

mkdir -p /workspace/.agent-browser-screenshots
mkdir -p /workspace/.metis/profiles/user_a /workspace/.metis/profiles/user_b /workspace/.metis/profiles/unauth

echo "✅ Container ready"

cd /workspace
exec "$@"
