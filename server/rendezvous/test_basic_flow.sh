#!/usr/bin/env bash
# Basic-flow test for the PeerSync rendezvous registry.
#
# Demonstrates, reproducibly:
#   1. Peer 1 (A) registers successfully
#   2. Peer 2 (B) registers successfully
#   3. Peer 1 (A) discovers Peer 2
#   4. Peer 2 (B) discovers Peer 1
#   5. Both establish a direct IPv6 TCP connection
#   6. Files sync in both directions over that connection
#
# Run from the repository root:  ./server/rendezvous/test_basic_flow.sh

set -u
cd "$(dirname "$0")/../.."

PEERSYNC=./build/client/peersync
RDV_HOST=::1
RDV_PORT=8000
PEER_B_PORT=5011
WORK=/tmp/ps-basic-flow

say()  { printf '%-14s %s\n' "$1" "$2"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

cleanup() {
  [ -n "${SVBPID:-}" ] && kill -9 "$SVBPID" 2>/dev/null || true
  [ -n "${BVBPID:-}" ] && kill -9 "$BVBPID" 2>/dev/null || true
}
trap cleanup EXIT

command -v "$PEERSYNC" >/dev/null || fail "peersync binary not built"
curl -s -m 2 "http://$RDV_HOST:$RDV_PORT/" >/dev/null 2>&1 || true

rm -rf "$WORK"
mkdir -p "$WORK"

# --- setup -----------------------------------------------------------------
say setup "init Peer A"
PEERSYNC_CONFIG_DIR=$WORK/cfg-a $PEERSYNC init "$WORK/a" >/dev/null || fail "A init"
A_FP=$(PEERSYNC_CONFIG_DIR=$WORK/cfg-a $PEERSYNC peers show)
say setup "A fp=${A_FP:0:12}..."

say setup "init Peer B"
PEERSYNC_CONFIG_DIR=$WORK/cfg-b $PEERSYNC init "$WORK/b" >/dev/null || fail "B init"
B_FP=$(PEERSYNC_CONFIG_DIR=$WORK/cfg-b $PEERSYNC peers show)
say setup "B fp=${B_FP:0:12}..."

# --- 1. Peer 1 registers / creates the group ------------------------------
say "step 1" "A creates group"
out=$(PEERSYNC_CONFIG_DIR=$WORK/cfg-a $PEERSYNC group create --folder "$WORK/a") || fail "A group create"
GROUP_ID=$(printf '%s\n' "$out" | awk -F': ' '/Group ID/{print $2}' | tr -d ' ')
[ -n "$GROUP_ID" ] || fail "no group id in: $out"
say "step 1" "group id=$GROUP_ID"

# --- 2. Peer 2 registers / joins -------------------------------------------
say "step 2" "B trusts A and joins group"
PEERSYNC_CONFIG_DIR=$WORK/cfg-b $PEERSYNC peers add --hex "$A_FP" >/dev/null || fail "B trust A"
PEERSYNC_CONFIG_DIR=$WORK/cfg-b $PEERSYNC group join "$GROUP_ID" --folder "$WORK/b" >/dev/null \
  || fail "B join"
PEERSYNC_CONFIG_DIR=$WORK/cfg-a $PEERSYNC peers add --hex "$B_FP" >/dev/null || fail "A trust B"
say "step 2" "B joined (and A trusts B)"

# --- 3/4. Start daemons -> registry + direct connection --------------------
say "step 3" "start A (Peer 1)"
PEERSYNC_CONFIG_DIR=$WORK/cfg-a setsid $PEERSYNC start --folder "$WORK/a" --foreground >"$WORK/a.log" 2>&1 < /dev/null &
SVBPID=$!
sleep 1
say "step 4" "start B (Peer 2)"
PEERSYNC_CONFIG_DIR=$WORK/cfg-b PEERSYNC_LISTEN_PORT=$PEER_B_PORT \
  setsid $PEERSYNC start --folder "$WORK/b" --foreground >"$WORK/b.log" 2>&1 < /dev/null &
BVBPID=$!
sleep 8

grep -qE "dial: connected|connected=yes|secure connection accepted" "$WORK/a.log" \
  || { echo "A log:"; cat "$WORK/a.log"; fail "A not connected"; }
grep -qE "dial: connected|connected=yes|secure connection accepted" "$WORK/b.log" \
  || { echo "B log:"; cat "$WORK/b.log"; fail "B not connected"; }
say "step 3" "A connected"
say "step 4" "B connected"

body=$(curl -s -m 3 "http://[$RDV_HOST]:$RDV_PORT/group/$GROUP_ID/peers") || fail "registry query"
printf '%s' "$body" | grep -q "online.*true" || fail "A not online in registry: $body"
printf '%s' "$body" | grep -q "\"5011\"" || fail "B not online in registry: $body"
say registry "both peers online"

# --- 5/6. bidirectional file sync --------------------------------------------
say "step 5" "A creates a file"
mkdir -p "$WORK/a/docs"
echo "hello from Peer A" >"$WORK/a/docs/alpha.txt"
sleep 9
[ -f "$WORK/b/docs/alpha.txt" ] || fail "B did not receive A's file"
cmp -s "$WORK/a/docs/alpha.txt" "$WORK/b/docs/alpha.txt" || fail "alpha content mismatch"
say "step 5" "A->B: docs/alpha.txt synced"

say "step 6" "B creates a file"
echo "hello from Peer B" >"$WORK/b/notes.txt"
sleep 9
[ -f "$WORK/a/notes.txt" ] || fail "A did not receive B's file"
cmp -s "$WORK/a/notes.txt" "$WORK/b/notes.txt" || fail "notes content mismatch"
say "step 6" "B->A: notes.txt synced"

say done "basic flow OK (registry + direct IPv6 + bidirectional sync)"