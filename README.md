# PeerSync

A decentralised peer-to-peer file synchronisation tool. In the current MVP, two
trusted computers keep a folder identical by exchanging files directly over an
end-to-end encrypted IPv6 connection, coordinated by a tiny self-hosted
"phone book" (rendezvous) server. No cloud storage.

> The relay server exists and runs over IPv6, but this MVP does **not** wire it
> up yet: the rendezvous registry does not issue the relay session tokens the
> relay requires (that was out of scope for this iteration). The default and
> tested path is **direct IPv6**. Run the relay server only if you want the
> transport running; set `RELAY_HOST`/`RELAY_PORT` so peers can find it when the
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
- **Setup driver** (`scripts/setup.sh` + `peersync.conf`): fills the manual
  CLI sequence with a config file and `make` targets. This is the normal way to
  set up and run a peer.

## Building

Requirements: a C++23 compiler, CMake, `libsodium`, `sqlite3`, `libm`, Threads,
and `clang-format` (for `make format`). Python 3 with `flask` and `pynacl` only
for the servers.

```sh
cmake -S . -B build -DPEERSYNC_TESTS=OFF
cmake --build build
# OR simply:  make build
```

`build/client/peersync` is the CLI binary. The `make` targets `setup`, `start`,
`stop`, `status`, `reset` wrap `scripts/setup.sh`.

---

## Part 1 — run the rendezvous on your AWS VM

The rendezvous is a small HTTP service on **IPv6 only**. It has no storage and
never sees file contents, hashes, or private keys.

### 1.1 Prepare the server

```sh
# on the AWS VM
sudo apt-get update && sudo apt-get install -y python3-venv   # if needed
python3 -m venv .peerenv
source .peerenv/bin/activate
pip install flask pynacl
```

### 1.2 Start the rendezvous, bound to a global IPv6 address

The VM must have a **public, global IPv6 address** (usually the default on AWS
and home gateways). Use it in the `--host` argument:

```sh
RDV_IP64=2600:1f18:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx   # <- yours, no brackets

nohup python3 server/rendezvous/rendezvous.py \
    --host "$RDV_IP64" --port 8000 \
    > rendezvous.log 2>&1 &
```

> `--host` is the *bind* address on the server side. It is **not** hardcoded to
> `localhost`. Peers connect to this address (the value you will put into
> `RDV_HOST` below), so it must be a global unicast IPv6 the peers can reach.

Verify it answers:

```sh
curl -g "http://[$RDV_IP64]:8000/"
```

### 1.3 Security group

Allow inbound TCP to only the service port from wherever your peers run:

- TCP 8000 — rendezvous (Flask)

The registry sees no file data; the Ed25519 signatures on every write protect
against impersonation, so exposure is for availability only.

---

## Part 2 — set up the two peers (config-driven)

Each machine keeps its **own copy** of `peersync.conf` (one peer per file). The
setup writes generated values (`PEER_ID`, `GROUP_ID`) back into it.

Start from a copy of the template in the repo root. Adjust the path with
`make setup CONF=/path/to/peer-a.conf`.

### 2.1 Machine A (your laptop)

```sh
cp peersync.conf peer-a.conf

# Edit peer-a.conf:
#   RDV_HOST  = <RDV_IP64 from Part 1>        # REQUIRED — public IPv6 of the VM
#   RDV_PORT  = 8000
#   FOLDER    = <local folder, e.g. $HOME/Documents/sync-a>
#   LISTEN_PORT = 5000                        # a port this laptop listens on
#   CONFIG_DIR  = <optional>                  # leave empty on a single-user laptop

make setup                            # or: ./scripts/setup.sh setup peer-a.conf
```

After the first run you will see output like:

```
[setup] wrote GROUP_ID=deadbeefcafe... into peer-a.conf
        paste this value into the other peer's peer-a.conf to let it join.
[setup] done. FOLDER=... GROUP_ID=deadbeefcafe... PEER_ID=aa11...
```

`PEER_ID` is **this machine's** Ed25519 fingerprint — you will hand it to the
other side so it can trust you.

### 2.2 Machine B (the other laptop)

Copy the **A config** over, then edit:

```sh
cp peersync.conf peer-b.conf
# A gives you two values out of band (chat, QR, whatever):
GROUP_ID=<the Group ID that make setup wrote on A>
A_FP=<A's PEER_ID / fingerprint>

# Edit peer-b.conf:
#   RDV_HOST        = <RDV_IP64 from Part 1>
#   RDV_PORT        = 8000
#   FOLDER          = <local folder on B, e.g. $HOME/Documents/sync-b>
#   LISTEN_PORT     = 5000                    # fine to reuse 5000 on a separate machine
#   CONFIG_DIR      = <optional>
#   PEER_FINGERPRINT = <A_FP>                  # trust A
#   GROUP_ID        = <GROUP_ID>               # so setup JOINS A's group

make setup
```

Because `GROUP_ID` is already set, `setup` joins A's group; because
`PEER_FINGERPRINT` is set, it also trusts A.

### 2.3 Trust B back (A must trust B too)

B now knows A's fingerprint (it was pasted into B's config), but A does not yet
know B's. Get B's fingerprint:

```sh
make setup                              # re-run on A with the field filled in
# Edit peer-a.conf:  PEER_FINGERPRINT = <B's PEER_ID / fingerprint>
make setup
```

`setup` is idempotent: the folder is not re-initialised, no new group is
created, and the existing `peers add` is repeated (harmlessly). After this the
two machines trust each other.

Alternative to pasting fingerprints: on one side save yours with
`peersync peers export bounce.txt` and import on the other with
`peersync peers add --file bounce.txt`. This works offline and is a good way to
verify the copy.

### 2.4 Configuration reference (peersync.conf)

| Key | Default | Meaning |
|-----|---------|---------|
| `RDV_HOST` | – (required) | Global IPv6 of the rendezvous VM. **Not hardcoded.** |
| `RDV_PORT` | `8000` | TCP port the rendezvous listens on |
| `FOLDER` | – (required) | Local folder this machine keeps in sync |
| `CONFIG_DIR` | `~/.config/peersync` | Where `identity.key` + `peers.trusted` live. Set a per-peer path if you ever run two peers as the same OS user. |
| `LISTEN_PORT` | `5000` | TCP port this peer listens on for sync. Must differ per machine **only if the machines share an OS user or hostname**. |
| `PEER_FINGERPRINT` | – | 64-hex public key of the peer you trust |
| `RELAY_HOST` / `RELAY_PORT` | – / `9000` | Relay fallback (unused until token issuance exists) |
| `PEER_ID` | written by setup | This machine's own fingerprint (do not edit) |
| `GROUP_ID` | written by setup | Group id; if pre-filled, setup joins instead of creating |

## Part 3 — start, watch, stop

```sh
make start      # or: ./scripts/setup.sh start peer-a.conf
make status
make stop
```

The daemon:

1. registers this machine (its global IPv6 address, `LISTEN_PORT`, and
   `PEER_ID`) with the rendezvous,
2. asks the registry for the other peer in your group,
3. opens a direct IPv6 TCP connection to the other peer,
4. performs the signed X25519/Ed25519 handshake and starts the encrypted
   message stream, then syncs.

```sh
# create a file on A; it appears on B within seconds
echo hello > sync-a/one.txt
sleep 1
cat sync-b/one.txt

tail -f sync-a/.peersync/peersync.log   # see what the daemon is doing
make reset                              # clear generated ids to set up again
```

Deletions and renames propagate. If you edit the same file on both sides while
offline, the reconciliation on reconnect keeps both sides' versions (nothing is
silently lost).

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

`peersync start --foreground` keeps output on the terminal instead of the log
file — useful for debugging.

Make targets (per `CONF`, default `peersync.conf`):

```
make setup   # fill peersync.conf, then run: make setup
make start
make stop
make status
make reset   # clear generated ids for a clean re-setup
make clean   # remove the build directory
```

---

## Network expectations (read before you run this)

- **Rendezvous reachability:** both laptops must be able to reach the AWS VM's
  global IPv6 (TCP 8000). That is the only reachability the rendezvous itself
  needs.
- **Peer-to-peer reachability:** the two laptops connect **directly** to each
  other over IPv6. Each laptop must have a globally-routable IPv6 address
  (2000::/3, not link-local) and neither NAT/firewall in between may block
  inbound TCP to the peer's `LISTEN_PORT`. This is the normal situation when
  both machines are on networks that hand out global IPv6. If either laptop is
  behind a NAT that does not forward inbound, the direct path cannot work and
  the MVP has no fallback: you need the relay token endpoint (not yet
  implemented) before that will work.
- There is no IPv4, no NAT traversal, no automatic port forwarding.

A quick check on each peer that the registry is alive (from the machine, not
the settle has nothing to do with PeerSync — you need the registry to be
reachable):

```sh
curl -g "http://[$RDV_IPV6]:8000/"    # should respond 200
```

---

## Security notes

- **`identity.key` is your private Ed25519 key.** It is never sent to the
  rendezvous or relay; it stays under `$CONFIG_DIR` with mode `0600`. Make a
  backup copy on each machine — losing it means the peer registers as a new
  identity.
- The trusted-peer list (`peers.trusted`) lives in the same config dir. You
  must `peers add` the other peer's public key before both 	will start syncing.
- The rendezvous is plain HTTP without TLS. It never sees file contents, hashes
  (only filenames appear in the protocol), or private keys; its only job is to
  store `peer_id -> (ipv6, port)` for group lookup. Signatures on every request
  authenticate both the writer and the peer you connect to.
