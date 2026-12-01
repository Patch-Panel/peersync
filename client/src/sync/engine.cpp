#include "sync/engine.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <thread>

#include <poll.h>
#include <sys/socket.h>

#include "net/socket.h"
#include "crypto/handshake.h"
#include "protocol/message.h"
#include "transfer/transfer.h"
#include "util/buffer.h"
#include "util/sha256.h"

namespace p2p {

namespace {

constexpr uint64_t kDialIntervalMs = 3000;
constexpr uint64_t kRegisterIntervalMs = 30000;
constexpr uint64_t kKeepaliveIntervalMs = 30000;
constexpr uint64_t kReconcileIntervalMs = 60000;
constexpr size_t kFramesPerSend = 100;
constexpr uint32_t kMaxManifestEntries = 1000000;
constexpr int kFrameTimeoutMs = 5000;

uint64_t nowMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

bool readN(int fd, uint8_t* buf, size_t len, uint64_t budget_ms) {
    size_t off = 0;
    const uint64_t deadline = nowMs() + budget_ms;
    while (off < len) {
        pollfd p{};
        p.fd = fd;
        p.events = POLLIN;
        p.revents = 0;
        int64_t remain = static_cast<int64_t>(deadline - nowMs());
        if (remain <= 0) return false;
        int pr = poll(&p, 1, static_cast<int>(remain));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        ssize_t n = ::recv(fd, buf + off, len - off, MSG_DONTWAIT);
        if (n <= 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

bool writeN(int fd, const uint8_t* buf, size_t len, uint64_t budget_ms) {
    size_t off = 0;
    const uint64_t deadline = nowMs() + budget_ms;
    while (off < len) {
        pollfd p{};
        p.fd = fd;
        p.events = POLLOUT;
        p.revents = 0;
        int64_t remain = static_cast<int64_t>(deadline - nowMs());
        if (remain <= 0) return false;
        int pr = poll(&p, 1, static_cast<int>(remain));
        if (pr < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pr == 0) return false;
        ssize_t n = ::send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

bool readPlainFrame(net::Socket& s, protocol::MsgType& type,
    std::vector<uint8_t>& payload, uint64_t budget_ms) {
    uint8_t hdr[8];
    if (!readN(s.fd(), hdr, 8, budget_ms)) return false;
    util::Reader r(hdr, 8);
    uint32_t t = 0, len = 0;
    if (!r.getU32(t) || !r.getU32(len)) return false;
    if (len > protocol::MAX_FRAME_SIZE) return false;
    payload.resize(len);
    if (len > 0 && !readN(s.fd(), payload.data(), len, budget_ms)) return false;
    type = static_cast<protocol::MsgType>(t);
    return true;
}

}  // namespace

// Raw byte transport adapter with bounded reads/writes, used by the encrypted
// stream so a stalled peer cannot wedge the engine.
class SocketRawIO : public crypto::RawIO {
public:
    SocketRawIO(net::Socket* s, uint64_t budget_ms) : s_(s), budget_ms_(budget_ms) {}
    bool writeAll(const uint8_t* data, size_t len) override {
        return writeN(s_->fd(), data, len, budget_ms_);
    }
    bool readAll(uint8_t* data, size_t len) override {
        return readN(s_->fd(), data, len, budget_ms_);
    }

private:
    net::Socket* s_;
    uint64_t budget_ms_;
};

Engine::Engine(Config cfg, store::Store* store)
    : cfg_(std::move(cfg)), store_(store) {}

Engine::~Engine() { stop(); }

void Engine::stop() {
    stopping_ = true;
    if (conn_) closeConnection();
    if (listener_.valid()) listener_.close();
    if (watcher_) watcher_->stop();
}

void Engine::setLogSink(void (*fn)(const std::string&)) { log_fn_ = fn; }

void Engine::log(const std::string& msg) {
    if (log_fn_) log_fn_(msg);
}

bool Engine::sendPlainFrame(net::Socket& s, protocol::MsgType t,
    const std::vector<uint8_t>& payload) {
    uint8_t hdr[8];
    hdr[0] = static_cast<uint8_t>((static_cast<uint32_t>(t) >> 24) & 0xFF);
    hdr[1] = static_cast<uint8_t>((static_cast<uint32_t>(t) >> 16) & 0xFF);
    hdr[2] = static_cast<uint8_t>((static_cast<uint32_t>(t) >> 8) & 0xFF);
    hdr[3] = static_cast<uint8_t>(static_cast<uint32_t>(t) & 0xFF);
    hdr[4] = static_cast<uint8_t>((payload.size() >> 24) & 0xFF);
    hdr[5] = static_cast<uint8_t>((payload.size() >> 16) & 0xFF);
    hdr[6] = static_cast<uint8_t>((payload.size() >> 8) & 0xFF);
    hdr[7] = static_cast<uint8_t>(payload.size() & 0xFF);
    return s.sendAll(hdr, 8) &&
           (payload.empty() || s.sendAll(payload.data(), payload.size()));
}

bool Engine::handshake(net::Socket& s, bool initiated) {
    protocol::HelloMsg our_hello;
    std::array<uint8_t, 32> our_eph_priv{}, our_eph_pub{};
    if (!crypto::Handshake::makeHello(cfg_.identity, our_eph_priv, our_eph_pub, our_hello)) {
        log("handshake: could not build HELLO");
        return false;
    }

    protocol::MsgType type;
    std::vector<uint8_t> payload;
    protocol::HelloMsg their_hello;
    bool ok;

    if (initiated) {
        ok = sendPlainFrame(s, protocol::MsgType::HELLO,
                    protocol::encodeHello(our_hello));
        if (ok) {
            ok = readPlainFrame(s, type, payload, 10000);
            if (ok && type == protocol::MsgType::HELLO) {
                if (auto dec = protocol::decodeHello(payload.data(), payload.size()))
                    their_hello = *dec;
                else
                    ok = false;
            } else {
                ok = false;
            }
        }
    } else {
        ok = readPlainFrame(s, type, payload, 10000);
        if (ok && type == protocol::MsgType::HELLO) {
            if (auto dec = protocol::decodeHello(payload.data(), payload.size()))
                their_hello = *dec;
            else
                ok = false;
        } else {
            ok = false;
        }
        if (ok) ok = sendPlainFrame(s, protocol::MsgType::HELLO,
                    protocol::encodeHello(our_hello));
    }
    if (!ok) {
        log("handshake: HELLO exchange failed");
        return false;
    }

    if (cfg_.trusted_peers && !cfg_.trusted_peers->isTrusted(their_hello.identity_pub)) {
        log("handshake: peer identity not in trusted list; rejecting");
        return false;
    }
    std::array<uint8_t, 32> their_eph{};
    if (!crypto::Handshake::verifyHello(their_hello, their_hello.identity_pub, 120, their_eph)) {
        log("handshake: invalid peer signature or stale timestamp");
        return false;
    }
    if (!cfg_.peer_id_peer.empty() &&
        util::toHex(their_hello.identity_pub) != cfg_.peer_id_peer) {
        log("handshake: unexpected peer identity");
        return false;
    }

    std::array<uint8_t, 32> session_key{};
    if (!crypto::Handshake::deriveSessionKey(our_eph_priv, their_eph, session_key)) {
        log("handshake: key agreement failed");
        return false;
    }

    // Two independent secretstream channels: one we push, one the peer pushes.
    crypto::EncryptedStream enc_send, enc_recv;
    if (!enc_send.initEncryptor(session_key.data())) return false;
    if (!writeN(s.fd(), enc_send.header(),
            crypto_secretstream_xchacha20poly1305_HEADERBYTES, 10000)) {
        return false;
    }
    uint8_t peer_header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    if (!readN(s.fd(), peer_header,
            crypto_secretstream_xchacha20poly1305_HEADERBYTES, 10000)) {
        return false;
    }
    if (!enc_recv.initDecryptor(peer_header, session_key.data())) return false;

    conn_ = std::make_unique<Connection>();
    conn_->socket = std::move(s);
    conn_->send_stream = std::move(enc_send);
    conn_->recv_stream = std::move(enc_recv);
    conn_->active = true;
    manifest_dirty_ = true;
    return true;
}

std::optional<rendezvous::PeerRecord> Engine::lookupPeer() {
    // Discover the other members of our group (rendezvous registry).
    auto resp = rendezvous::httpGet(cfg_.rdv, "/group/" + cfg_.group_id + "/peers");
    if (!resp) {
        // 429 means the registry is throttling us; caller will retry later.
        return std::nullopt;
    }
    rendezvous::PeerRecord out;
    // Parse the "peers" array: {"peers":[{"username":..,"ip":..,"port":..},..]}
    auto parseOne = [&](const std::string& json, size_t start) -> std::pair<bool, size_t> {
        auto ub = json.find("{", start);
        if (ub == std::string::npos) return {false, start};
        auto ue = json.find("}", ub);
        if (ue == std::string::npos) return {false, start};
        std::string obj = json.substr(ub, ue - ub + 1);
        rendezvous::PeerRecord r;
        if (!rendezvous::jsonGetString(obj, "ip", r.ip)) return {false, start};
        if (!rendezvous::jsonGetString(obj, "port", r.port)) return {false, start};
        std::string uname;
        if (!rendezvous::jsonGetString(obj, "username", uname)) return {false, start};
        r.peer_id = uname;
        if (r.peer_id == cfg_.peer_id_peer) out = r;
        return {true, ue + 1};
    };
    size_t pos = 0;
    while (pos < resp->size()) {
        auto [ok, next] = parseOne(*resp, pos);
        if (!ok) break;
        pos = next;
    }
    if (out.peer_id.empty()) return std::nullopt;
    return out;
}

static std::string signedPayload(const std::string& text, const crypto::KeyPair& id,
    std::array<uint8_t, 64>& sig) {
    if (!crypto::sign(id.secret, reinterpret_cast<const uint8_t*>(text.data()),
            text.size(), sig)) {
        return {};
    }
    return util::toHex(sig);
}

bool Engine::registerEndpoint() {
    if (cfg_.group_id.empty()) return false;
    std::string text = "register:" + cfg_.group_id + ":" + cfg_.peer_id_self + ":" +
                       cfg_.register_host + ":" + cfg_.listen_port;
    std::array<uint8_t, 64> sig{};
    std::string sig_hex = signedPayload(text, cfg_.identity, sig);
    if (sig_hex.empty()) return false;
    std::string body = "{\"group_id\":\"" + cfg_.group_id + "\",";
    body += "\"peer_id\":\"" + cfg_.peer_id_self + "\",";
    body += "\"ip\":\"" + cfg_.register_host + "\",";
    body += "\"port\":\"" + cfg_.listen_port + "\",";
    body += "\"signature\":\"" + sig_hex + "\",";
    body += "\"timestamp\":" + std::to_string(std::time(nullptr)) + "}";
    auto resp = rendezvous::httpPost(cfg_.rdv, "/register", body);
    endpoint_registered_ = static_cast<bool>(resp);
    if (!resp) {
        if (rendezvous::lastHttpStatus() == 429) {
            log("rendezvous: registry rate-limited us; retrying next cycle");
        } else {
            log("rendezvous: registration failed");
        }
    }
    return static_cast<bool>(resp);
}

std::optional<std::string> Engine::requestRelayToken() {
    if (cfg_.group_id.empty()) return std::nullopt;
    std::string text = "token:" + cfg_.group_id + ":" + cfg_.peer_id_self;
    std::array<uint8_t, 64> sig{};
    std::string sig_hex = signedPayload(text, cfg_.identity, sig);
    if (sig_hex.empty()) return std::nullopt;
    std::string body = "{\"group_id\":\"" + cfg_.group_id + "\",";
    body += "\"peer_id\":\"" + cfg_.peer_id_self + "\",";
    body += "\"signature\":\"" + sig_hex + "\"}";
    auto resp = rendezvous::httpPost(cfg_.rdv, "/token", body);
    if (!resp) return std::nullopt;
    std::string token;
    if (!rendezvous::jsonGetString(*resp, "token", token)) return std::nullopt;
    return token;
}

bool Engine::dialRemote() {
    auto peer = lookupPeer();
    if (!peer) return false;

    std::string transport = "direct";
    int fd = net::connectTcp6(peer->ip.c_str(), peer->port.c_str(), 10000);
    if (fd < 0) {
        auto token = requestRelayToken();
        if (!token) {
            log("dial: no relay token available");
            return false;
        }
        fd = net::connectTcp6(cfg_.relay_host.c_str(), cfg_.relay_port.c_str(), 10000);
        if (fd < 0) {
            log("dial: could not reach relay");
            return false;
        }
        net::Socket s(fd);
        std::string first = *token + "\n";
        if (!writeN(s.fd(), reinterpret_cast<const uint8_t*>(first.data()), first.size(),
                10000)) {
            return false;
        }
        transport = "relay";
    }

    net::Socket s(fd);
    if (!handshake(s, true)) {
        log("dial: handshake failed");
        closeConnection();
        return false;
    }
    conn_->remote_addr = net::formatHostPort(peer->ip, peer->port);
    conn_->transport = transport;
    log("dial: connected via " + transport + " to " + conn_->remote_addr);
    return true;
}

bool Engine::acceptIncoming() {
    int fd = net::acceptTcp6(listener_.fd());
    if (fd < 0) return false;
    std::string remote;
    sockaddr_storage addr{};
    socklen_t alen = sizeof(addr);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0) {
        auto* a = reinterpret_cast<sockaddr_in6*>(&addr);
        char hbuf[INET6_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET6, &a->sin6_addr, hbuf, sizeof(hbuf))) {
            remote = net::formatHostPort(hbuf, std::to_string(ntohs(a->sin6_port)));
        }
    }
    net::Socket s(fd);
    if (!handshake(s, false)) {
        log("accept: handshake failed");
        closeConnection();
        return false;
    }
    conn_->remote_addr = remote;
    conn_->transport = "direct";
    log("accept: secure connection accepted from " + conn_->remote_addr);
    return true;
}

void Engine::closeConnection() {
    if (conn_) {
        log("connection closed (" + conn_->transport + ")");
        conn_.reset();
    }
}

bool Engine::sendEncryptedFrame(protocol::MsgType t, const std::vector<uint8_t>& payload) {
    if (!conn_ || !conn_->active) return false;
    SocketRawIO io(&conn_->socket, kFrameTimeoutMs);
    bool ok = conn_->send_stream.push(io, t, payload.data(), payload.size());
    if (ok) conn_->last_activity = nowMs();
    return ok;
}

void Engine::sendManifest() {
    auto entries = buildManifest();
    protocol::FileListMsg frame;
    frame.total_count = static_cast<uint32_t>(entries.size());
    size_t idx = 0;
    do {
        frame.entries.clear();
        for (size_t i = 0; i < kFramesPerSend && idx + i < entries.size(); ++i) {
            frame.entries.push_back(entries[idx + i]);
        }
        idx += frame.entries.size();
        auto payload = protocol::encodeFileList(frame);
        if (!sendEncryptedFrame(protocol::MsgType::FILE_LIST, payload)) return;
    } while (idx < entries.size());
    manifest_dirty_ = false;
    log("sent manifest: " + std::to_string(entries.size()) + " entries");
}

std::vector<protocol::FileEntry> Engine::buildManifest() const {
    std::vector<protocol::FileEntry> entries;
    for (const auto& row : store_->allFiles()) {
        if (isIngressPath(row.path)) continue;
        protocol::FileEntry e;
        e.is_dir = row.is_dir;
        e.deleted = row.deleted;
        e.path = row.path;
        e.size = row.size;
        e.mtime = row.mtime;
        e.hash = row.hash;
        entries.push_back(e);
    }
    return entries;
}

void Engine::onFileList(const std::vector<protocol::FileEntry>& entries,
    uint32_t total_count) {
    if (total_count > kMaxManifestEntries || entries.size() > total_count) {
        log("manifest: bogus entry count from peer");
        closeConnection();
        return;
    }
    if (manifest_pending_total_ == 0) manifest_pending_total_ = total_count;
    manifest_pending_.insert(manifest_pending_.end(), entries.begin(), entries.end());
    if (manifest_pending_.size() > manifest_pending_total_) {
        closeConnection();
        return;
    }
    manifest_pending_total_ -= static_cast<uint32_t>(entries.size());
    if (manifest_pending_total_ == 0) {
        peer_manifest_.clear();
        for (const auto& e : manifest_pending_) peer_manifest_[e.path] = e;
        manifest_pending_.clear();
        applyManifest();
    }
}

void Engine::applyManifest() {
    std::unordered_map<std::string, store::FileRow> ours;
    for (const auto& row : store_->allFiles()) ours[row.path] = row;
    Plan plan = computePlan(ours, peer_manifest_, cfg_.peer_id_self, cfg_.peer_id_peer);
    std::string dbg;
    for (auto& p : plan.apply_delete) dbg += " apply_del:" + p;
    for (auto& p : plan.send_delete) dbg += " send_del:" + p;
    for (auto& p : plan.want_download) dbg += " dl:" + p;
    if (!dbg.empty()) log("plan:" + dbg);
    applyPlan(plan);
}

void Engine::applyPlan(const Plan& plan) {
    for (const auto& path : plan.apply_delete) applyDeleteLocally(path);
    for (const auto& path : plan.send_delete) sendDelete(path);
    for (const auto& path : plan.conflict_rename) renameToConflictCopy(path);
    for (const auto& path : plan.want_download) scheduleDownload(path);
}

void Engine::applyDeleteLocally(const std::string& path) {
    std::error_code ec;
    auto full = cfg_.folder + "/" + path;
    if (std::filesystem::is_directory(full, ec)) {
        std::filesystem::remove_all(full, ec);
    } else if (std::filesystem::exists(full, ec)) {
        std::filesystem::remove(full, ec);
    }
    store_->markDeleted(path);
    suppressPath(path);
    log("applied delete: " + path);
}

void Engine::renameToConflictCopy(const std::string& path) {
    auto row = store_->getFile(path);
    if (!row) return;
    std::string conflict = conflictCopyName(path, cfg_.peer_id_self, row->mtime);
    suppressPath(path);
    std::error_code ec;
    std::string from = cfg_.folder + "/" + path;
    std::string to = cfg_.folder + "/" + conflict;
    if (!transfer::atomicMove(from, to)) {
        log("conflict: failed to move " + path + " to conflict copy");
        return;
    }
    store::FileRow crow;
    crow.path = conflict;
    crow.hash = row->hash;
    crow.base_hash = row->hash;
    crow.size = row->size;
    crow.mtime = row->mtime;
    crow.sync_state = store::SyncState::SYNCED;
    store_->upsertFile(crow);
    log("conflict: preserved " + path + " as " + conflict);
}

void Engine::scheduleDownload(const std::string& path) {
    auto it = peer_manifest_.find(path);
    std::array<uint8_t, 32> expected{};
    if (it != peer_manifest_.end()) expected = it->second.hash;

    uint64_t offset = 0;
    if (auto partial = store_->getPartial(path)) {
        if (partial->second == expected) offset = partial->first;
    }
    sendRequest(path, offset, 0, expected);
}

void Engine::sendRequest(const std::string& path, uint64_t offset, uint64_t length,
    const std::array<uint8_t, 32>& expected) {
    protocol::FileRequestMsg req;
    req.seq = static_cast<uint32_t>(++file_list_seq_);
    req.path = path;
    req.offset = offset;
    req.length = length;
    if (offset > 0) store_->upsertPartial(path, offset, expected);
    request_hashes_[path] = expected;
    auto payload = protocol::encodeFileRequest(req);
    if (sendEncryptedFrame(protocol::MsgType::FILE_REQUEST, payload)) {
        log("requesting " + path + " from offset " + std::to_string(offset));
    }
}

void Engine::answerRequest(const protocol::FileRequestMsg& req) {
    if (isIngressPath(req.path)) {
        sendEncryptedFrame(protocol::MsgType::ERROR,
            protocol::encodeError({protocol::ErrorCode::PROTOCOL_ERROR, "ingress path"}));
        return;
    }
    auto row = store_->getFile(req.path);
    if (!row || row->deleted) {
        sendEncryptedFrame(protocol::MsgType::ERROR,
            protocol::encodeError({protocol::ErrorCode::MISBEHAVING_PEER, "file not found"}));
        return;
    }
    if (row->is_dir) {
        // Directories are created implicitly by child file transfers, but if
        // a peer asks for one explicitly, just ensure it exists locally.
        std::error_code ec;
        auto dir = cfg_.folder + "/" + req.path;
        if (!std::filesystem::is_directory(dir, ec)) {
            std::filesystem::create_directories(dir, ec);
        }
        store::FileRow r = *row;
        r.sync_state = store::SyncState::SYNCED;
        store_->upsertFile(r);
        // Acknowledge with an empty FILE_DATA so the requester can complete.
        protocol::FileDataMsg fd;
        fd.seq = req.seq;
        fd.path = req.path;
        fd.offset = 0;
        fd.last_chunk = true;
        auto payload = protocol::encodeFileData(fd);
        sendEncryptedFrame(protocol::MsgType::FILE_DATA, payload);
        return;
    }
    auto info = transfer::statInfo(cfg_.folder + "/" + req.path);
    if (!info.ok || info.hash != row->hash) {
        sendEncryptedFrame(protocol::MsgType::ERROR,
            protocol::encodeError({protocol::ErrorCode::BUSY, "file unstable"}));
        return;
    }

    const uint64_t total = info.size;
    uint64_t off = std::min(req.offset, total);
    const uint64_t want_len = req.length;

    std::vector<uint8_t> chunk(protocol::TRANSFER_CHUNK);
    while (off < total) {
        uint64_t so_far = off - req.offset;
        if (want_len > 0 && so_far >= want_len) break;
        uint64_t remaining = total - off;
        uint64_t chunk_bytes = std::min<uint64_t>(protocol::TRANSFER_CHUNK, remaining);
        if (want_len > 0) chunk_bytes = std::min<uint64_t>(chunk_bytes, want_len - so_far);
        size_t got = 0;
        if (!transfer::readChunk(cfg_.folder + "/" + req.path, off, chunk.data(),
                static_cast<size_t>(chunk_bytes), got) ||
            got == 0) {
            break;
        }
        protocol::FileDataMsg fd;
        fd.seq = req.seq;
        fd.path = req.path;
        fd.offset = off;
        fd.chunk_len = static_cast<uint32_t>(got);
        fd.last_chunk = false;
        fd.data.assign(chunk.begin(), chunk.begin() + got);
        auto payload = protocol::encodeFileData(fd);
        if (!sendEncryptedFrame(protocol::MsgType::FILE_DATA, payload)) return;
        off += got;
    }

    protocol::FileDataMsg last;
    last.seq = req.seq;
    last.path = req.path;
    last.offset = off;
    last.chunk_len = 0;
    last.last_chunk = true;
    auto payload = protocol::encodeFileData(last);
    sendEncryptedFrame(protocol::MsgType::FILE_DATA, payload);
    log("sent " + std::to_string(off - req.offset) + " bytes for " + req.path);
}

void Engine::onFileData(const protocol::FileDataMsg& fd) {
    auto it = request_hashes_.find(fd.path);
    if (it == request_hashes_.end()) {
        sendEncryptedFrame(protocol::MsgType::ERROR,
            protocol::encodeError({protocol::ErrorCode::MISBEHAVING_PEER, "unsolicited data"}));
        return;
    }
    if (fd.chunk_len > 0) {
        if (!transfer::prepareIncoming(cfg_.folder, fd.path, fd.offset, 0) ||
            !transfer::appendChunk(transfer::tempPath(cfg_.folder, fd.path), fd.offset,
                fd.data.data(), fd.data.size())) {
            return;
        }
    }
    store_->upsertPartial(fd.path, fd.offset + fd.chunk_len, it->second);
    if (fd.last_chunk) {
        const auto hr = util::hashFile(transfer::tempPath(cfg_.folder, fd.path));
        if (!hr.ok || hr.digest != it->second) {
            log("transfer: hash mismatch for " + fd.path);
            sendEncryptedFrame(protocol::MsgType::ERROR,
                protocol::encodeError({protocol::ErrorCode::MISBEHAVING_PEER, "hash mismatch"}));
            return;
        }
        suppressPath(fd.path);
        if (!transfer::finalizeIncoming(cfg_.folder, fd.path, it->second)) {
            log("transfer: could not finalize " + fd.path);
            sendEncryptedFrame(protocol::MsgType::ERROR,
                protocol::encodeError({protocol::ErrorCode::BUSY, "finalize failed"}));
            return;
        }
        store::FileRow r;
        r.path = fd.path;
        r.hash = it->second;
        r.base_hash = it->second;
        r.size = hr.size;
        r.mtime = static_cast<uint64_t>(std::time(nullptr));
        r.sync_state = store::SyncState::SYNCED;
        store_->upsertFile(r);
        store_->deletePartial(fd.path);
        request_hashes_.erase(fd.path);
        manifest_dirty_ = true;
        log("received " + std::to_string(hr.size) + " bytes: " + fd.path);
    }
}

void Engine::onDelete(const protocol::DeleteMsg& dm) {
    if (dm.path.empty() || isIngressPath(dm.path)) return;
    applyDeleteLocally(dm.path);
}

void Engine::onRename(const protocol::RenameMsg& rm) {
    if (rm.from_path.empty() || isIngressPath(rm.from_path) || isIngressPath(rm.to_path))
        return;
    std::error_code ec;
    auto from = cfg_.folder + "/" + rm.from_path;
    auto to = cfg_.folder + "/" + rm.to_path;
    suppressPath(rm.from_path);
    suppressPath(rm.to_path);
    if (!std::filesystem::exists(from, ec)) return;
    if (!transfer::atomicMove(from, to)) return;
    auto row = store_->getFile(rm.from_path);
    if (row) {
        store::FileRow nr = *row;
        nr.path = rm.to_path;
        nr.hash = rm.hash;
        nr.size = rm.size;
        nr.mtime = rm.mtime;
        nr.base_hash = rm.hash;
        nr.sync_state = store::SyncState::PENDING;
        store_->upsertFile(nr);
        store_->markDeleted(rm.from_path);
    } else {
        store_->markDeleted(rm.from_path);
    }
    log("applied rename " + rm.from_path + " -> " + rm.to_path);
}

void Engine::sendDelete(const std::string& path) {
    protocol::DeleteMsg dm{path};
    auto payload = protocol::encodeDelete(dm);
    if (sendEncryptedFrame(protocol::MsgType::DELETE, payload)) {
        log("sent delete for " + path);
    }
}

void Engine::sendKeepalive() {
    if (!conn_ || !conn_->active) return;
    sendEncryptedFrame(protocol::MsgType::KEEPALIVE, protocol::encodeKeepalive());
}

void Engine::dispatch(protocol::MsgType t, const std::vector<uint8_t>& payload) {
    switch (t) {
        case protocol::MsgType::FILE_LIST: {
            auto dec = protocol::decodeFileList(payload.data(), payload.size());
            if (!dec) {
                log("bad FILE_LIST frame");
                closeConnection();
                return;
            }
            onFileList(dec->entries, dec->total_count);
            break;
        }
        case protocol::MsgType::FILE_REQUEST: {
            auto dec = protocol::decodeFileRequest(payload.data(), payload.size());
            if (!dec) {
                log("bad FILE_REQUEST");
                return;
            }
            answerRequest(*dec);
            break;
        }
        case protocol::MsgType::FILE_DATA: {
            auto dec = protocol::decodeFileData(payload.data(), payload.size());
            if (!dec) {
                log("bad FILE_DATA");
                return;
            }
            onFileData(*dec);
            break;
        }
        case protocol::MsgType::DELETE: {
            auto dec = protocol::decodeDelete(payload.data(), payload.size());
            if (!dec) {
                log("bad DELETE");
                return;
            }
            onDelete(*dec);
            break;
        }
        case protocol::MsgType::RENAME: {
            auto dec = protocol::decodeRename(payload.data(), payload.size());
            if (!dec) {
                log("bad RENAME");
                return;
            }
            onRename(*dec);
            break;
        }
        case protocol::MsgType::KEEPALIVE:
            if (conn_) conn_->last_activity = nowMs();
            break;
        case protocol::MsgType::ERROR: {
            auto dec = protocol::decodeError(payload.data(), payload.size());
            log("peer reported error: " + (dec ? dec->message : "?"));
            closeConnection();
            break;
        }
        case protocol::MsgType::HELLO:
            log("unexpected HELLO on encrypted channel");
            closeConnection();
            break;
    }
}

void Engine::connectionLoop() {
    protocol::MsgType t;
    std::vector<uint8_t> payload;
    SocketRawIO io(&conn_->socket, kFrameTimeoutMs);
    if (!conn_->recv_stream.pull(io, t, payload)) {
        log("encrypted frame read failed; closing connection");
        closeConnection();
        return;
    }
    conn_->last_activity = nowMs();
    dispatch(t, payload);
}

bool Engine::isIngressPath(const std::string& relpath) const {
    // .peersync and .sync-conflict-* are local metadata and never sync.
    // Match the bare directory name too (".peersync"), not just its children.
    if (relpath == ".peersync") return true;
    if (relpath == ".sync-conflict-") return true;
    if (relpath.rfind(".peersync/", 0) == 0) return true;
    if (relpath.rfind(".sync-conflict-", 0) == 0) return true;
    return false;
}

void Engine::suppressPath(const std::string& relpath) {
    suppressed_.insert(relpath);
}

void Engine::applyWatcherUpdate(const std::set<std::string>& paths) {
    bool any = false;
    for (const auto& full : paths) {
        if (applyPathChange(full)) any = true;
    }
    if (any) manifest_dirty_ = true;
}

bool Engine::applyPathChange(const std::string& full_path) {
    if (full_path.size() <= cfg_.folder.size() ||
        full_path.compare(0, cfg_.folder.size(), cfg_.folder) != 0) {
        return false;
    }
    std::string relpath = full_path.substr(cfg_.folder.size() + 1);
    if (relpath.empty() || isIngressPath(relpath)) return false;

    std::lock_guard<std::mutex> lock(suppress_mutex_);
    if (suppressed_.count(relpath)) return false;
    suppress_mutex_.unlock();

    std::error_code ec;
    auto st = std::filesystem::symlink_status(full_path, ec);
    if (ec) return false;

    auto row = store_->getFile(relpath);
    if (std::filesystem::is_directory(st)) {
        if (!row) {
            store::FileRow r;
            r.path = relpath;
            r.is_dir = true;
            store_->upsertFile(r);
            return true;
        }
        return false;
    }
    if (std::filesystem::is_regular_file(st)) {
        auto info = transfer::statInfo(full_path);
        if (!info.ok) return false;
        if (!row || row->hash != info.hash || row->is_dir) {
            store::FileRow r;
            r.path = relpath;
            r.hash = info.hash;
            r.base_hash = info.hash;
            r.size = info.size;
            r.mtime = info.mtime;
            r.sync_state = store::SyncState::PENDING;
            r.deleted = false;
            store_->upsertFile(r);
            return true;
        }
        return false;  // echo guard: same content we already know
    }
    if (row && !row->deleted) {
        store_->markDeleted(relpath);
        return true;
    }
    return false;
}

void Engine::reconcileScan() {
    std::error_code ec;
    for (const auto& entry :
        std::filesystem::recursive_directory_iterator(cfg_.folder, ec)) {
        applyPathChange(entry.path().string());
    }
    for (const auto& row : store_->allFiles()) {
        if (isIngressPath(row.path)) continue;
        if (!row.deleted) {
            auto full = cfg_.folder + "/" + row.path;
            if (!std::filesystem::exists(full, ec)) {
                store_->markDeleted(row.path);
            }
        }
    }
    if (watcher_ && watcher_->overflowed()) {
        log("watcher overflow detected; full reconciliation");
        watcher_->clearOverflow();
    }
}

void Engine::maybeDial() {
    if (shouldDial()) {
        last_dial_ = nowMs();
        dialRemote();
    }
}

bool Engine::shouldDial() const {
    if (cfg_.peer_id_self.empty() || cfg_.peer_id_peer.empty()) return false;
    if (cfg_.peer_id_self > cfg_.peer_id_peer) return false;  // wait to be contacted
    if (nowMs() - last_dial_ < kDialIntervalMs) return false;
    return !connected();
}

void Engine::periodicTasks() {
    auto now = nowMs();
    if (connected() && now - last_keepalive_ > kKeepaliveIntervalMs) {
        sendKeepalive();
        last_keepalive_ = now;
    }
    if (now - last_register_ > kRegisterIntervalMs) registerEndpoint();
    if (now - last_reconcile_ > kReconcileIntervalMs) {
        last_reconcile_ = now;
        reconcileScan();
    }
    if (connected() && manifest_dirty_) sendManifest();
    if (now - last_status_log_ > 60000) {
        last_status_log_ = now;
        log("status: connected=" + std::string(connected() ? "yes" : "no"));
    }
}

std::string Engine::remoteEndpoint() const {
    if (!conn_) return "";
    return conn_->remote_addr;
}

Engine::State Engine::state() const {
    State st;
    st.connected = connected();
    st.peer_id = cfg_.peer_id_peer;
    st.local_addr = cfg_.register_host + ":" + cfg_.listen_port;
    if (conn_) {
        st.transport = conn_->transport;
        st.remote_addr = conn_->remote_addr;
    }
    st.files = store_->allFiles().size();
    st.registered = endpoint_registered_;
    return st;
}

int Engine::run() {
    log("starting PeerSync engine for folder " + cfg_.folder);
    if (cfg_.peer_id_peer.empty()) {
        log("no trusted peer configured; add the other peer's public key first");
        return 2;
    }
    if (cfg_.peer_id_self.empty()) cfg_.peer_id_self = util::toHex(cfg_.identity.public_);

    int lfd = net::listenTcp6(cfg_.listen_port.c_str(), 8);
    if (lfd < 0) {
        log("cannot listen on port " + cfg_.listen_port);
        return 1;
    }
    listener_ = net::Socket(lfd);

    watcher_ = std::make_unique<watcher::Watcher>(cfg_.folder,
        [this](const std::set<std::string>& paths) {
            std::lock_guard<std::mutex> g(queue_mutex_);
            watcher_queue_.push_back(paths);
        });
    if (!watcher_->start()) {
        log("watcher failed to start");
        return 1;
    }
    log("watching " + cfg_.folder);

    if (registerEndpoint()) last_register_ = nowMs();
    last_reconcile_ = nowMs();

    while (!stopping_) {
        pollfd fds[2];
        nfds_t n = 0;
        int conn_idx = -1;
        if (listener_.valid()) {
            fds[n].fd = listener_.fd();
            fds[n].events = POLLIN;
            fds[n].revents = 0;
            ++n;
        }
        if (conn_ && conn_->socket.valid()) {
            conn_idx = static_cast<int>(n);
            fds[n].fd = conn_->socket.fd();
            fds[n].events = POLLIN;
            fds[n].revents = 0;
            ++n;
        }

        int pr = poll(fds, n, 250);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (listener_.valid() && fds[0].revents & POLLIN) {
            acceptIncoming();
        }
        if (conn_idx >= 0 &&
            (fds[conn_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            if (fds[conn_idx].revents & POLLIN) {
                connectionLoop();
            } else {
                closeConnection();
            }
        }

        {
            std::lock_guard<std::mutex> g(queue_mutex_);
            while (!watcher_queue_.empty()) {
                applyWatcherUpdate(watcher_queue_.front());
                watcher_queue_.pop_front();
            }
        }

        maybeDial();
        periodicTasks();
    }

    log("PeerSync engine stopped");
    return 0;
}

}  // namespace p2p