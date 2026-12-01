# PeerSync

A decentralised peer-to-peer file synchronisation tool. In the current MVP, two
trusted computers keep a folder identical by exchanging files directly over an
end-to-end encrypted IPv6 connection, coordinated by a tiny self-hosted
"phone book" (rendezvous) server. No cloud storage.

> The relay server exists and runs over IPv6, but this MVP does **not** wire it
> up yet: the rendezvous registry does not issue the relay session tokens the
> relay requires (that was out of scope for this iteration). The default and
> tested path is **direct IPv6**. Run the relay server only if you want the
> transport running; set `PEERSYNC_RELAY_*` so peers can find it when the
> token endpoint exists. It cannot read your file contents.

## What is in this repository

- **Client** (`client/src`, C++23, POSIX sockets, `libsodium`, SQLite, inotify)
  - fresh-folder initialisation, Ed25519 identity, trusted-peer list
  - group create/join with signed requests
  - registration + discovery through the rendezvous registry
  - direct IPv6 TCP connection with a signed X25519/Ed25519 handshake
  - encrypted message stream (`crypto_secretstream`, XChaCha20-Poly1305)
  - recursive inotify watcher with debounce and periodic reconcile scans
  - manifest exchange + file transfer with SHA-256 hash verification and
    atomic commit, including deletes and renames
  - client commands: `init`, `peers`, `group`, `status`, `start`, `stop`
- **Rendezvous server** (`server/rendezvous/rendezvous.py`, Python/Flask,
  IPv6 only): a simple peer registry (see below).
- **Relay server** (`server/relay/relay.py`, Python/asyncio, IPv6 only):
  transport fallback. Fed by tokens that the rendezvous does **not issue** in
  this iteration (optional, see setup notes).
- **End-to-end test** (`server/rendezvous/test_basic_flow.sh`): a built-in
  demonstration of the full register/discover/connect/sync flow on localhost.

## Building

Requirements: a C++23 compiler, CMake, `libsodium`, `sqlite3`, `libm`, Threads.
Python 3 with `flask` and `pynacl` only for the servers.

```sh
cmake -S . -B build -DPEERSYNC_TESTS=ON
cmake --build build
./server/rendezvous/test_basic_flow.sh   # register->connect->sync demo
```

`build/client/peersync` is the CLI binary.

---

## Part 1 — run the rendezvous (and relay) on your AWS server

The rendezvous is a small HTTP service on **IPv6 only**. The relay is a
separate IPv6 TCP service. Both are single files with no storage.

### 1.1 Rendezvous server

```sh
# on the AWS server (needs IPv6; bind to the machine's IPv6 address)
python3 -m venv .peerenv
source .peerenv/bin/activate
pip install flask pynacl

# start, binding to a chosen IPv6 address, e.g. 2600:1f18:xx::1
nohup python3 server/rendezvous/rendezvous.py \
    --host 2600:1f18:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx --port 8000 \
    > rendezvous.log 2>&1 &

# verify it answers
curl -g http://[2600:1f18:xxxx:...:8000/]
```

Notes:

- Bind `--host` must be an **IPv6** address the peers can reach (global
  unicast). If you only have a link-local address, the direct path will not
  work — use the relay.
- HTTP only, no TLS. It never sees file contents, hashes, or private keys, so
  it does not need to be trusted for confidentiality — only for availability.
  If you expose it to the internet on a public IPv6 address, the Ed25519
  signatures on every request still protect you against impersonation.

### 1.2 Relay server (optional for now)

```sh
source .peerenv/bin/activate   # reuse the venv, or pip install nothing extra
# relay needs no external packages
nohup python3 server/relay/relay.py \
    --host 2600:1f18:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx --port 9000 \
    > relay.log 2>&1 &
```

- The relay pairs two connections that present the same signed session token.
- Its token is `HMAC(PEERSYNC_SERVER_SECRET, <payload>)`. The rendezvous does
  **not** issue these tokens in this iteration, so the relay will not be used
  today. Keep `PEERSYNC_SERVER_SECRET` consistent on both machines when you do
  wire it up.

### 1.3 Security group / security groups (AWS)

If you run the servers on AWS and want peers on the public internet to reach
them, allow inbound IPv6 to only the two service ports:

- TCP 8000 — rendezvous (Flask)
- TCP 9000 — relay (if used)

## Part 2 — set up two peers

Do this once per machine. Replace `<RDV_IPV6>` with the IPv6 address of your
rendezvous server and `<PEER_B_FINGERPRINT>` with the other peer's public key.

```sh
# --- Machine A ----------------------------------------------------
export PEERSYNC_RENDEZVOUS_HOST='<RDV_IPV6>'
export PEERSYNC_RENDEZVOUS_PORT=8000

./build/client/peersync init ~/sync-a
./build/client/peersync peers show          # print A's fingerprint
./build/client/peersync group create --folder ~/sync-a   # prints Group ID
# copy the Group ID to machine B

# --- Machine B ----------------------------------------------------
export PEERSYNC_RENDEZVOUS_HOST='<RDV_IPV6>'
export PEERSYNC_RENDEZVOUS_PORT=8000

./build/client/peersync init ~/sync-b
./build/client/peersync group join <GROUP_ID_FROM_A> --folder ~/sync-b

# --- trust each other (out of band) -------------------------------
# On A (add B's fingerprint):
./build/client/peersync peers add --hex <PEER_B_FINGERPRINT>
# On B (add A's fingerprint):
./build/client/peersync peers add --hex <PEER_A_FINGERPRINT>

# Optional: `peers export file` on one side, `peers add --file file` on the other.
```

### 2.1 Corresponding environment that matters

| Variable | Default | Meaning |
|----------|---------|---------|
| `PEERSYNC_FOLDER` | – | default `--folder` path |
| `PEERSYNC_CONFIG_DIR` | `~/.config/peersync` | where `identity.key` + `peers.trusted` live |
| `PEERSYNC_RENDEZVOUS_HOST` | `::1` | **set this to the AWS IPv6** |
| `PEERSYNC_RENDEZVOUS_PORT` | `8000` | rendezvous HTTP port |
| `PEERSYNC_LISTEN_PORT` | `5000` | TCP port this peer listens on for sync |
| `PEERSYNC_RELAY_HOST` | `::1` | IPv6 relay host |
| `PEERSYNC_RELAY_PORT` | `9000` | relay port |

Important:

- **`identity.key` is your private Ed25519 key; it is never sent to the
  rendezvous or relay.** It lives under `$PEERSYNC_CONFIG_DIR` with `0600`.
- The trusted list is likewise under `PEERSYNC_CONFIG_DIR` (`peers.trusted`).
  You must `peers add` the other peer's public key before starting.
- The daemon registers `--listen-port` with the rendezvous so the other peer
  can find you. Pick a distinct `PEERSYNC_LISTEN_PORT` per machine if they run
  with the same OS user.

---

## Part 3 — start and use

```sh
# daemon (background) — resolves the group, connects, syncs
./build/client/peersync start --folder ~/sync-a
./build/client/peersync start --folder ~/sync-b

# watch logs
tail -f ~/sync-a/.peersync/peersync.log

# check state
./build/client/peersync status --folder ~/sync-a

# create files in one folder; they appear in the other
echo hello > ~/sync-a/one.txt
sleep 1
cat ~/sync-b/one.txt

# stop
./build/client/peersync stop --folder ~/sync-a
./build/client/peersync stop --folder ~/sync-b
```

Rules (MVP):

- A file you read/write is synced to the other peer whenever both are connected.
- Deletions and renames propagate.
- If the folder is deleted or modified by an unsynced third party, or the two
  peers edit the same file while offline, a reconciliation happens on reconnect.
  Deleted/renamed items are preserved so they don't reappear.
- The `.peersync` directory inside the sync folder is local metadata. It is
  never transferred and is hidden from the synced file set.

---

## Command reference

```
peersync init <path>                 Create a fresh synchronisation folder
peersync peers show                  Print this machine's public key fingerprint
peersync peers export <file>         Write this machine's public key to a file
peersync peers add --hex <hex>       Trust a peer's fingerprint
peersync peers add --file <path>     Trust a peer's public key from a file
peersync peers list                  List trusted peer public keys
peersync group create [--folder P]   Create a two-peer group (prints Group ID)
peersync group join <id> [--folder P] Join an existing two-peer group
peersync status [--folder P]         Show folder/group/files/daemon state
peersync start [--folder P] [--foreground]
                                     Start the synchronisation daemon
peersync stop [--folder P]           Stop the daemon
peersync --help                      Full help
```

Use `--foreground` when debugging to keep output on the terminal instead of the
log file.

---

## Network expectations

Both peers must have **global IPv6 reachability** to each other (or both
reachable via a relay once token issuance is added). The MVP does not do NAT
traversal or hole punching. If you run both peers on one machine with public
global IPv6 on the server, the direct path works. If a peer is behind a home
router that blocks inbound, wait for the relay token endpoint.

A quick local sanity check that the registry is alive (from either peer):

```sh
curl -g http://[$PEERSYNC_RENDEZVOUS_HOST]:8000/group/<GROUP_ID>/peers
```