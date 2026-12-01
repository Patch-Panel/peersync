#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include <sodium.h>

#include "crypto/identity.h"
#include "crypto/peers.h"
#include "crypto/stream.h"
#include "net/socket.h"
#include "protocol/message.h"
#include "rendezvous/client.h"
#include "store/db.h"
#include "sync/plan.h"
#include "watcher/watcher.h"

namespace p2p {

// The PeerSync synchronisation engine: owns the connection, runs the
// reconciliation loop and drives the watcher and the database. One Engine per
// sync process.
class Engine {
public:
    struct Config {
        std::string folder;
        std::string group_id;
        std::string listen_port;
        std::string register_host;  // address we tell the rendezvous to reach us
        std::string relay_host;
        std::string relay_port;

        crypto::KeyPair identity;
        crypto::TrustedPeers* trusted_peers = nullptr;
        std::string peer_id_self;  // hex fingerprint of identity
        std::string peer_id_peer;  // hex fingerprint of the other member ("" if none)
        rendezvous::ClientOptions rdv;
    };

    Engine(Config cfg, store::Store* store);
    ~Engine();

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    // Optional log sink (defaults to stdout).
    void setLogSink(void (*fn)(const std::string&));

    // Main loop. Blocks until stop() is called.
    int run();

    void stop();

    bool connected() const { return conn_ && conn_->active; }
    std::string remoteEndpoint() const;

    struct State {
        bool connected = false;
        std::string peer_id;
        std::string transport;
        std::string remote_addr;
        std::string local_addr;
        size_t files = 0;
        bool registered = false;
    };
    State state() const;

private:
    struct Connection {
        net::Socket socket;
        crypto::EncryptedStream send_stream;
        crypto::EncryptedStream recv_stream;
        std::string transport;
        std::string remote_addr;
        uint64_t last_activity = 0;
        bool active = false;
    };

    bool sendPlainFrame(net::Socket& s, protocol::MsgType t,
        const std::vector<uint8_t>& payload);
    bool sendEncryptedFrame(protocol::MsgType t, const std::vector<uint8_t>& payload);

    bool dialRemote();
    bool acceptIncoming();
    bool handshake(net::Socket& s, bool initiated);
    void closeConnection();

    void dispatch(protocol::MsgType t, const std::vector<uint8_t>& payload);
    void connectionLoop();

    void sendManifest();
    std::vector<protocol::FileEntry> buildManifest() const;
    void onFileList(const std::vector<protocol::FileEntry>& entries, uint32_t total);
    void applyManifest();
    void applyPlan(const Plan& plan);
    void applyDeleteLocally(const std::string& path);
    void renameToConflictCopy(const std::string& path);
    void scheduleDownload(const std::string& path);
    void sendRequest(const std::string& path, uint64_t offset, uint64_t length,
        const std::array<uint8_t, 32>& expected);
    void answerRequest(const protocol::FileRequestMsg& req);
    void onFileData(const protocol::FileDataMsg& fd);
    void onDelete(const protocol::DeleteMsg& dm);
    void onRename(const protocol::RenameMsg& rm);
    void sendDelete(const std::string& path);
    void sendKeepalive();

    void applyWatcherUpdate(const std::set<std::string>& paths);
    bool applyPathChange(const std::string& full_path);
    void reconcileScan();
    bool isIngressPath(const std::string& relpath) const;
    void suppressPath(const std::string& relpath);

    std::optional<rendezvous::PeerRecord> lookupPeer();
    bool registerEndpoint();
    std::optional<std::string> requestRelayToken();

    bool shouldDial() const;
    void maybeDial();
    void periodicTasks();

    void log(const std::string& msg);

    Config cfg_;
    store::Store* store_;

    net::Socket listener_;
    std::unique_ptr<Connection> conn_;

    std::unordered_map<std::string, protocol::FileEntry> peer_manifest_;
    std::unordered_map<std::string, std::array<uint8_t, 32>> request_hashes_;
    std::set<std::string> suppressed_;

    std::vector<protocol::FileEntry> manifest_pending_;
    uint32_t manifest_pending_total_ = 0;

    std::mutex queue_mutex_;
    std::deque<std::set<std::string>> watcher_queue_;
    std::mutex suppress_mutex_;

    std::unique_ptr<watcher::Watcher> watcher_;

    bool stopping_ = false;
    bool manifest_dirty_ = false;
    bool endpoint_registered_ = false;
    int file_list_seq_ = 0;
    uint64_t last_keepalive_ = 0;
    uint64_t last_register_ = 0;
    uint64_t last_reconcile_ = 0;
    uint64_t last_status_log_ = 0;
    uint64_t last_dial_ = 0;

    void (*log_fn_)(const std::string&) = nullptr;
};

}  // namespace p2p