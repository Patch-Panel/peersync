#!/usr/bin/env bash
# PeerSync setup driver.
#
# Reads peersync.conf (or $PEERSYNC_CONF), turns the manual CLI sequence into
# a small set of commands, and writes back the values it generates
# (PEER_ID, GROUP_ID). Pure shell: only needs the woven-in C++ binary.
#
#   scripts/setup.sh setup    initialise folder, group (create or join), trust
#   scripts/setup.sh start    start the sync daemon (background, like `peersync start`)
#   scripts/setup.sh stop     stop the sync daemon
#   scripts/setup.sh status   print folder / group / files / daemon state
#   scripts/setup.sh reset    clear the generated block (GROUP_ID, PEER_ID) and
#                            remove the folder's .peersync metadata so you can
#                            set up again from scratch
#   scripts/setup.sh help     print this message

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The subcommand is argv[1]; an optional argv[2] overrides the config path.
CONF="${2:-${PEERSYNC_CONF:-$ROOT/peersync.conf}}"
BIN="$ROOT/build/client/peersync"

# Load KEY=VALUE pairs from the config file into shell variables.
conf_get() {
    local key="$1" fallback="${2:-}"
    local val
    val="$(grep -E "^${key}=" "$CONF" 2>/dev/null | tail -n1 | cut -d= -f2-)"
    val="${val:-$fallback}"
    val="${val%$'\r'}"
    printf '%s' "$val"
}

# Write a set of KEY=VALUE into the config file, preserving comments and
# non-assignment lines. Re-inserts edits in place when the key exists.
conf_set() {
    local key="$1" value="$2"
    if grep -qE "^${key}=" "$CONF" 2>/dev/null; then
        # Replace the existing value, keeping everything else unchanged.
        awk -v k="$key" -v v="$value" '
            BEGIN { FS="="; OFS="=" }
            {
                if ($1 == k) { print k, v; next }
                print
            }' "$CONF" > "$CONF.tmp"
    else
        # Append at the end.
        printf '%s=%s\n' "$key" "$value" >> "$CONF"
    fi
    mv "$CONF.tmp" "$CONF"
}

conf_get_or_die() {
    local key="$1" what="$2"
    local val
    val="$(conf_get "$key")"
    if [ -z "$val" ]; then
        echo "error: '$key' is empty in $CONF; set $what before running" >&2
        exit 1
    fi
    printf '%s' "$val"
}

emit_env() {
    export PEERSYNC_RENDEZVOUS_HOST
    export PEERSYNC_RENDEZVOUS_PORT
    export PEERSYNC_LISTEN_PORT
    export PEERSYNC_RELAY_HOST
    export PEERSYNC_RELAY_PORT
}

usage() {
    cat <<'EOF'
Usage:
  scripts/setup.sh setup|start|stop|status|reset|help
EOF
    exit 1
}

case "${1:-}" in
setup)
    export PEERSYNC_RENDEZVOUS_HOST="$(conf_get RDV_HOST)"
    export PEERSYNC_RENDEZVOUS_PORT="$(conf_get RDV_PORT 8000)"
    export PEERSYNC_LISTEN_PORT="$(conf_get LISTEN_PORT 5000)"
    export PEERSYNC_RELAY_HOST="$(conf_get RELAY_HOST)"
    export PEERSYNC_RELAY_PORT="$(conf_get RELAY_PORT 9000)"

    FOLDER="$(conf_get_or_die FOLDER 'the local sync folder (e.g. FOLDER=/home/me/sync-a)')"
    PEER_FP="$(conf_get PEER_FINGERPRINT)"
    GROUP_ID="$(conf_get GROUP_ID)"
    PEER_ID="$(conf_get PEER_ID)"
    if [ -n "$(conf_get CONFIG_DIR)" ]; then
        export PEERSYNC_CONFIG_DIR="$(conf_get CONFIG_DIR)"
    fi

    # 1) Identity + folder (idempotent-ish: skip init for an existing, seeded
    # folder; drop a leftover empty dir left over from a previous reset).
    if [ ! -f "$FOLDER/.peersync/config.json" ]; then
        if [ -d "$FOLDER" ] && [ -z "$(ls -A "$FOLDER" 2>/dev/null)" ]; then
            echo "[setup] removing empty leftover folder $FOLDER"
            rm -rf "$FOLDER"
        fi
        echo "[setup] init $FOLDER"
        "$BIN" init "$FOLDER"
    else
        echo "[setup] folder already initialised, skipping init"
    fi

    # Re-read the freshly generated (or pre-existing) identity fingerprint.
    PEER_ID="$("$BIN" peers show)"
    conf_set PEER_ID "$PEER_ID"

    # 2) Group membership: create if we have no group, otherwise join.
    if [ -z "$GROUP_ID" ]; then
        echo "[setup] group create"
        OUT="$("$BIN" group create --folder "$FOLDER")"
        echo "$OUT"
        GROUP_ID="$(printf '%s\n' "$OUT" | sed -n 's/.*Group ID[[:space:]]*:[[:space:]]*\([^[:space:]]*\).*/\1/p' | head -n1)"
        if [ -z "$GROUP_ID" ]; then
            echo "error: could not parse Group ID from create output" >&2
            exit 1
        fi
        conf_set GROUP_ID "$GROUP_ID"
        echo "[setup] wrote GROUP_ID=$GROUP_ID into $CONF"
        echo "        paste this value into the other peer's $CONF to let it join."
    else
        echo "[setup] group join $GROUP_ID"
        "$BIN" group join "$GROUP_ID" --folder "$FOLDER"
    fi

    # 3) Trust the other peer (out-of-band verification). Tolerate an
    # already-trusted key (rerunning setup after reset does not clear peers.trusted).
    if [ -n "$PEER_FP" ]; then
        echo "[setup] peers add --hex $PEER_FP"
        "$BIN" peers add --hex "$PEER_FP" || {
            echo "[setup] note: peer already trusted (or another error); continuing"
        }
    else
        echo "[setup] PEER_FINGERPRINT empty; add the other peer later with:"
        echo "          $BIN peers add --hex <their-fingerprint>"
    fi

    echo "[setup] done. FOLDER=$FOLDER GROUP_ID=$GROUP_ID PEER_ID=$PEER_ID"
    ;;
start)
    FOLDER="$(conf_get_or_die FOLDER 'the local sync folder')"
    GROUP_ID="$(conf_get GROUP_ID)"
    if [ -z "$GROUP_ID" ]; then
        echo "error: this peer is not in a group yet; run 'scripts/setup.sh setup' first" >&2
        exit 1
    fi
    # Per-peer identity/trusted list. Default is the global config dir; setting it
    # in the conf keeps two peers (two folders, two machine users) distinct.
    if [ -n "$(conf_get CONFIG_DIR)" ]; then
        export PEERSYNC_CONFIG_DIR="$(conf_get CONFIG_DIR)"
    fi
    export PEERSYNC_RENDEZVOUS_HOST="$(conf_get RDV_HOST ::1)"
    export PEERSYNC_RENDEZVOUS_PORT="$(conf_get RDV_PORT 8000)"
    export PEERSYNC_LISTEN_PORT="$(conf_get LISTEN_PORT 5000)"
    export PEERSYNC_RELAY_HOST="$(conf_get RELAY_HOST ::1)"
    export PEERSYNC_RELAY_PORT="$(conf_get RELAY_PORT 9000)"
    echo "[start] starting sync daemon for $FOLDER (group $GROUP_ID)"
    "$BIN" start --folder "$FOLDER"
    ;;
stop)
    FOLDER="$(conf_get_or_die FOLDER 'the local sync folder')"
    "$BIN" stop --folder "$FOLDER"
    ;;
status)
    FOLDER="$(conf_get_or_die FOLDER 'the local sync folder')"
    "$BIN" status --folder "$FOLDER"
    ;;
reset)
    GROUP_ID="$(conf_get GROUP_ID)"
    PEER_ID="$(conf_get PEER_ID)"
    conf_set GROUP_ID ""
    conf_set PEER_ID ""
    FOLDER="$(conf_get FOLDER "$HOME/sync-a")"
    if [ -d "$FOLDER/.peersync" ]; then
        rm -rf "$FOLDER/.peersync"
        echo "[reset] removed $FOLDER/.peersync"
    fi
    echo "[reset] done. Run 'scripts/setup.sh setup' again to initialise."
    ;;
help)
    usage
    ;;
*)
    usage
    ;;
esac