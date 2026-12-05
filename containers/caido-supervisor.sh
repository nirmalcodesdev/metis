#!/bin/bash
# Supervise the Caido proxy sidecar inside the Metis sandbox container.
#
# caido-cli is the single interception point for ALL sandbox HTTP(S) traffic,
# and heavy multi-agent scans can drive it into a crash or a stalled listener.
# This supervisor keeps it alive so a scan never loses its proxy for good:
#
#   - restarts caido-cli whenever the process exits (capped exponential
#     backoff, reset after a sustained healthy window),
#   - restarts it when the GraphQL listener stalls (N consecutive failed
#     health probes) instead of hanging forever,
#   - raises the fd ceiling before launch: heavy fuzzing through one process
#     opens many concurrent sockets, and a low soft limit surfaces as mass
#     connection failures long before anything else misbehaves.
#
# The host-side Caido client (metis.runtime.caido_handle.SharedCaidoClient)
# detects the restart, re-authenticates, and re-selects the same project, so
# a restart is transparent to the agents and captured traffic survives.
#
# Started in the background by docker-entrypoint.sh with the exact caido-cli
# arguments as its own argv. Logs to /tmp/caido_supervisor.log.

set -u

CAIDO_PORT="${CAIDO_PORT:-48080}"
CAIDO_LOG="${CAIDO_LOG:-/tmp/caido_startup.log}"
SUPERVISOR_LOG="${CAIDO_SUPERVISOR_LOG:-/tmp/caido_supervisor.log}"

# Health-probe tuning (env-overridable). A probe is one curl against the
# GraphQL listener; the sidecar is restarted only after N CONSECUTIVE failed
# probes so a momentary stall under load never triggers a restart.
HEALTH_INTERVAL="${CAIDO_HEALTH_INTERVAL:-20}"
HEALTH_TIMEOUT="${CAIDO_HEALTH_TIMEOUT:-15}"
HEALTH_FAILURES="${CAIDO_HEALTH_FAILURES:-5}"

# Backoff between restarts: 1s, 2s, 4s ... capped; reset after a sustained
# healthy window so a one-off crash does not leave a long delay in place.
RESTART_BACKOFF_MAX="${CAIDO_RESTART_BACKOFF_MAX:-5}"
HEALTHY_RESET_SECONDS="${CAIDO_HEALTHY_RESET_SECONDS:-120}"

# Max seconds to wait for each fresh start to become ready before recycling.
STARTUP_TIMEOUT="${CAIDO_STARTUP_TIMEOUT:-30}"

log() {
  printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >> "$SUPERVISOR_LOG"
}

# Raise the fd ceiling for the proxy (best-effort: the hard limit may be lower).
ulimit -n 65535 >/dev/null 2>&1 || true

CAIDO_PID=""

shutdown() {
  log "supervisor shutting down (signal)"
  if [ -n "$CAIDO_PID" ]; then
    kill "$CAIDO_PID" >/dev/null 2>&1 || true
  fi
  exit 0
}
trap shutdown TERM INT

graphql_probe() {
  # The readiness signal is "the GraphQL listener answered", NOT "it answered
  # 200". Caido serves /graphql/ (trailing slash) as 200 but redirects the bare
  # /graphql to it with 307, so probing without the slash and accepting only
  # 200/400 marked a perfectly healthy sidecar as stalled: five failed probes
  # then recycled it, and the scan lost its proxy on a loop. Any HTTP status
  # below 500 proves the listener is up and routing; 5xx is a genuine stall.
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' -m "$HEALTH_TIMEOUT" \
    "http://127.0.0.1:${CAIDO_PORT}/graphql/" 2>/dev/null || true)"
  case "$code" in
    000|5??|"") return 1 ;;
    [1-4]??) return 0 ;;
    *) return 1 ;;
  esac
}

proxy_port_alive() {
  # Check if the proxy port is actively accepting TCP connections. Under heavy
  # multi-agent concurrency, GraphQL query processing can be delayed while the
  # proxy data plane is actively serving traffic.
  (timeout 2 bash -c "</dev/tcp/127.0.0.1/${CAIDO_PORT}") 2>/dev/null
}

start_caido() {
  find /home/pentester/.local/share/caido -type f \( -name "*.db-shm" \) -delete 2>/dev/null || true
  caido-cli "$@" > "$CAIDO_LOG" 2>&1 &
  CAIDO_PID=$!
  log "started caido-cli (pid $CAIDO_PID)"
}

wait_ready() {
  local waited=0
  while [ "$waited" -lt "$STARTUP_TIMEOUT" ]; do
    if ! kill -0 "$CAIDO_PID" 2>/dev/null; then
      log "caido-cli exited during startup wait (after ${waited}s)"
      return 1
    fi
    if graphql_probe; then
      log "caido-cli ready (after ${waited}s)"
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  log "caido-cli not ready within ${STARTUP_TIMEOUT}s"
  return 1
}

backoff=1

log "supervisor starting (args: $*)"

while true; do
  start_caido "$@"

  if ! wait_ready; then
    log "=== tail of caido log (startup failure) ==="
    tail -n 20 "$CAIDO_LOG" >> "$SUPERVISOR_LOG" 2>/dev/null || true
    if kill -0 "$CAIDO_PID" 2>/dev/null; then
      # Never ready but alive: recycle it (persistent listener stall).
      kill "$CAIDO_PID" >/dev/null 2>&1 || true
    fi
  else
    # Monitor: react to process exit within ~1s, health-probe every
    # HEALTH_INTERVAL seconds, restart after HEALTH_FAILURES consecutive
    # stalled probes.
    probe_timer=0
    consecutive_failures=0
    healthy_seconds=0
    while kill -0 "$CAIDO_PID" 2>/dev/null; do
      sleep 1
      if ! kill -0 "$CAIDO_PID" 2>/dev/null; then
        break
      fi
      probe_timer=$((probe_timer + 1))
      if [ "$probe_timer" -lt "$HEALTH_INTERVAL" ]; then
        continue
      fi
      probe_timer=0
      if graphql_probe; then
        consecutive_failures=0
        healthy_seconds=$((healthy_seconds + HEALTH_INTERVAL))
        if [ "$healthy_seconds" -ge "$HEALTHY_RESET_SECONDS" ]; then
          backoff=1
          healthy_seconds=0
        fi
      else
        consecutive_failures=$((consecutive_failures + 1))
        log "health probe failed ($consecutive_failures/${HEALTH_FAILURES})"
        if [ "$consecutive_failures" -ge "$HEALTH_FAILURES" ]; then
          if proxy_port_alive; then
            log "GraphQL probe delayed but port ${CAIDO_PORT} accepting TCP connections (heavy load); deferring restart"
            consecutive_failures=$((HEALTH_FAILURES - 1))
          else
            log "caido-cli listener stalled; restarting it"
            kill "$CAIDO_PID" >/dev/null 2>&1 || true
            sleep 2
            kill -0 "$CAIDO_PID" 2>/dev/null && kill -9 "$CAIDO_PID" >/dev/null 2>&1 || true
          fi
        fi
      fi
    done
  fi

  wait "$CAIDO_PID" 2>/dev/null
  rc=$?
  log "caido-cli exited (code $rc); restarting in ${backoff}s"
  sleep "$backoff"
  backoff=$((backoff * 2))
  if [ "$backoff" -gt "$RESTART_BACKOFF_MAX" ]; then
    backoff=$RESTART_BACKOFF_MAX
  fi
done
