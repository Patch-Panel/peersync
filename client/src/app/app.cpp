#include "app/app.h"

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>

#include <sys/stat.h>
#include <sys/types.h>

#include "app/config.h"
#include "crypto/identity.h"
#include "crypto/peers.h"
#include "crypto/stream.h"
#include "net/socket.h"
#include "rendezvous/client.h"
#include "store/db.h"
#include "sync/engine.h"
#include "util/buffer.h"

namespace app {

namespace fs = std::filesystem;

namespace {

void printUsage() {
    std::cout <<
        "PeerSync - two-computer folder synchronisation over IPv6\n"
        "\n"
        "Usage:\n"
        "  peersync init <path>                 Create a fresh synchronisation folder\n"
        "  peersync peers show                  Show this machine's public key fingerprint\n"
        "  peersync peers export <file>         Write this machine's public key to a file\n"
        "  peersync peers add --hex <hex>       Trust a peer's public key (fingerprint-verified)\n"
        "  peersync peers add --file <path>     Trust a peer's public key read from a file\n"
        "  peersync peers list                  List trusted peer public keys\n"
        "  peersync group create [--folder P]   Create a two-peer synchronisation group\n"
        "  peersync group join <group-id> [--folder P]\n"
        "                                       Join an existing two-peer group\n"
        "  peersync status [--folder P]         Show synchronisation state\n"
        "  peersync start [--folder P] [--foreground]\n"
        "                                       Start the synchronisation daemon\n"
        "  peersync stop [--folder P]           Stop the synchronisation daemon\n"
        "\n"
        "Environment:\n"
        "  PEERSYNC_FOLDER          default --folder path\n"
        "  PEERSYNC_CONFIG_DIR      config directory (default ~/.config/peersync)\n"
        "  PEERSYNC_RENDEZVOUS_HOST IPv6 rendezvous host (default ::1)\n"
        "  PEERSYNC_RENDEZVOUS_PORT rendezvous HTTP port (default 8000)\n"
        "  PEERSYNC_RELAY_HOST      IPv6 relay host (default ::1)\n"
        "  PEERSYNC_RELAY_PORT      relay port (default 9000)\n";
}

std::string optValue(int argc, char** argv, const char* name) {
    std::string prefix = std::string("--") + name;
    for (int i = 0; i < argc; ++i) {
        if (argv[i] == prefix && i + 1 < argc) return argv[i + 1];
    }
    return {};
}

bool hasOpt(int argc, char** argv, const char* name) {
    std::string prefix = std::string("--") + name;
    for (int i = 0; i < argc; ++i) {
        if (argv[i] == prefix) return true;
    }
    return false;
}

std::string requireFolder(int argc, char** argv) {
    std::string f = optValue(argc, argv, "folder");
    if (f.empty()) {
        const char* env = std::getenv("PEERSYNC_FOLDER");
        if (env) f = env;
    }
    if (f.empty()) {
        throw std::runtime_error("no synchronisation folder given; use --folder or PEERSYNC_FOLDER");
    }
    return f;
}

crypto::KeyPair identity() {
    auto [kp, ok] = app::loadIdentityIfExists();
    if (!ok) throw std::runtime_error("no identity; run 'peersync init' first");
    return kp;
}

crypto::TrustedPeers trustedPeers() {
    crypto::TrustedPeers p(peersPath());
    p.load();
    return p;
}

int cmdInit(const std::string& path) {
    fs::path p(path);
    if (fs::exists(p)) {
        std::cerr << "error: '" << path
                  << "' already exists; PeerSync only initialises a fresh empty folder\n";
        return 1;
    }
    if (p.has_parent_path() && !fs::exists(p.parent_path())) {
        std::cerr << "error: parent directory does not exist\n";
        return 1;
    }
    std::error_code ec;
    fs::create_directories(p / ".peersync", ec);
    if (ec) {
        std::cerr << "error: could not create " << path << ": " << ec.message() << "\n";
        return 1;
    }
    crypto::KeyPair kp = app::loadOrCreateIdentity();
    app::FolderConfig cfg;
    cfg.folder = fs::canonical(path).string();
    cfg.group_id = "";
    if (!app::saveFolderConfig(cfg)) {
        std::cerr << "error: could not write folder configuration\n";
        return 1;
    }
    std::cout << "Initialised synchronisation folder " << cfg.folder << "\n"
              << "Identity fingerprint: " << util::toHex(kp.public_) << "\n"
              << "Keep this fingerprint safe. Compare it with your peer out of band,\n"
              << "then have the peer run 'peersync peers add --hex <fingerprint>' (or export/import).\n";
    return 0;
}

std::string signHex(const std::string& text, const crypto::KeyPair& id) {
    std::array<uint8_t, 64> sig{};
    if (!crypto::sign(id.secret, reinterpret_cast<const uint8_t*>(text.data()),
            text.size(), sig)) {
        throw std::runtime_error("signing failed");
    }
    return util::toHex(sig);
}

rendezvous::ClientOptions rdvOpts() {
    rendezvous::ClientOptions o;
    o.host = app::rendezvousHost();
    o.port = app::rendezvousPort();
    return o;
}

int cmdGroupCreate(int argc, char** argv) {
    std::string folder = requireFolder(argc, argv);
    app::FolderConfig fc;
    if (!app::loadFolderConfig(folder, fc)) {
        std::cerr << "error: folder '" << folder << "' is not initialised; run init first\n";
        return 1;
    }
    crypto::KeyPair id = identity();
    std::string self = util::toHex(id.public_);

    std::string text = "group-create:" + self;
    std::string sig = signHex(text, id);
    std::string body = "{\"peer_id\":\"" + self + "\",\"signature\":\"" + sig + "\"}";

    auto resp = rendezvous::httpPost(rdvOpts(), "/groups", body);
    if (!resp) {
        std::cerr << "error: rendezvous server did not create the group\n";
        return 1;
    }
    std::string group_id, member;
    if (!rendezvous::jsonGetString(*resp, "group_id", group_id) ||
        !rendezvous::jsonGetString(*resp, "member", member)) {
        std::cerr << "error: malformed group response\n";
        return 1;
    }
    fc.group_id = group_id;
    if (!app::saveFolderConfig(fc)) {
        std::cerr << "error: could not save group to folder config\n";
        return 1;
    }
    std::cout << "Group created.\n"
              << "  Group ID : " << group_id << "\n"
              << "  Your ID  : " << self << "\n"
              << "Give the Group ID to your peer. Your peer runs:\n"
              << "  peersync group join " << group_id << " --folder <their-folder>\n"
              << "Both of you must trust each other's keys with 'peersync peers add'.\n";
    return 0;
}

int cmdGroupJoin(int argc, char** argv, const std::string& group_id) {
    std::string folder = requireFolder(argc, argv);
    app::FolderConfig fc;
    if (!app::loadFolderConfig(folder, fc)) {
        std::cerr << "error: folder '" << folder << "' is not initialised\n";
        return 1;
    }
    crypto::KeyPair id = identity();
    std::string self = util::toHex(id.public_);

    std::string text = "group-join:" + group_id + ":" + self;
    std::string sig = signHex(text, id);
    std::string body = "{\"peer_id\":\"" + self + "\",\"signature\":\"" + sig + "\"}";

    auto resp = rendezvous::httpPost(rdvOpts(), "/groups/" + group_id + "/join", body);
    if (!resp) {
        std::cerr << "error: could not join group '" << group_id
                  << "' (does not exist, already full, or bad signature)\n";
        return 1;
    }
    fc.group_id = group_id;
    if (!app::saveFolderConfig(fc)) {
        std::cerr << "error: could not save group to folder config\n";
        return 1;
    }
    std::cout << "Joined group " << group_id << ". You may now start the daemon.\n";
    return 0;
}

int cmdPeersList() {
    crypto::TrustedPeers p = trustedPeers();
    size_t n = p.size();
    std::cout << "Trusted peers (" << n << "):\n";
    for (const auto& k : p.list()) {
        std::cout << "  " << util::toHex(k) << "\n";
    }
    return 0;
}

int cmdPeersShow() {
    auto [id, ok] = app::loadIdentityIfExists();
    if (!ok) {
        std::cerr << "error: no identity; run 'peersync init' first\n";
        return 1;
    }
    std::cout << util::toHex(id.public_) << "\n";
    return 0;
}

int cmdPeersExport(const std::string& path) {
    auto [id, ok] = app::loadIdentityIfExists();
    if (!ok) {
        std::cerr << "error: no identity\n";
        return 1;
    }
    std::ofstream out(path, std::ios::trunc);
    if (!out) {
        std::cerr << "error: cannot write " << path << "\n";
        return 1;
    }
    out << util::toHex(id.public_) << "\n";
    out.close();
    return 0;
}

int cmdPeersAdd(int argc, char** argv) {
    std::string hex = optValue(argc, argv, "hex");
    std::string file = optValue(argc, argv, "file");
    if (hex.empty() && file.empty()) {
        std::cerr << "error: provide --hex <64-char> or --file <path>\n";
        return 1;
    }
    std::string source;
    if (!file.empty()) {
        std::ifstream in(file);
        if (!in) {
            std::cerr << "error: cannot read " << file << "\n";
            return 1;
        }
        in >> source;
    } else {
        source = hex;
    }
    std::array<uint8_t, 32> key{};
    if (!util::fromHex(source, key)) {
        std::cerr << "error: invalid 64-character public key\n";
        return 1;
    }
    crypto::TrustedPeers p = trustedPeers();
    if (!p.add(key)) {
        std::cerr << "error: key already trusted\n";
        return 1;
    }
    if (!p.save()) {
        std::cerr << "error: could not save trusted list\n";
        return 1;
    }
    std::cout << "trusted: " << util::toHex(key) << "\n";
    return 0;
}

int cmdStatus(int argc, char** argv) {
    std::string folder = optValue(argc, argv, "folder");
    if (folder.empty()) {
        const char* env = std::getenv("PEERSYNC_FOLDER");
        if (env) folder = env;
    }
    if (folder.empty()) {
        std::cerr << "error: no folder given\n";
        return 1;
    }
    app::FolderConfig fc;
    if (!app::loadFolderConfig(folder, fc)) {
        std::cerr << "error: folder not initialised\n";
        return 1;
    }
    std::cout << "Folder:   " << fc.folder << "\n";
    std::cout << "Group:    " << (fc.group_id.empty() ? "(none)" : fc.group_id) << "\n";

    store::Store db(fc.folder + "/.peersync/sync.db");
    size_t files = 0, pending = 0, deleted = 0;
    for (const auto& r : db.allFiles()) {
        ++files;
        if (r.sync_state == store::SyncState::PENDING) ++pending;
        if (r.deleted) ++deleted;
    }
    std::cout << "Files:    " << files << " (changed: " << pending << ", deleted: " << deleted
              << ")\n";
    auto pidpath = folder + "/.peersync/peersync.pid";
    if (fs::exists(pidpath)) {
        std::cout << "Daemon:   running (pid file present)\n";
    } else {
        std::cout << "Daemon:   not running\n";
    }
    auto statepath = folder + "/.peersync/state.json";
    if (fs::exists(statepath)) {
        std::ifstream in(statepath);
        std::string line;
        while (std::getline(in, line)) std::cout << "            " << line << "\n";
    }
    return 0;
}

int cmdStart(int argc, char** argv) {
    std::string folder = requireFolder(argc, argv);
    app::FolderConfig fc;
    if (!app::loadFolderConfig(folder, fc)) {
        std::cerr << "error: folder not initialised\n";
        return 1;
    }
    if (fc.group_id.empty()) {
        std::cerr << "error: this folder is not in a group; run 'group join' first\n";
        return 1;
    }
    crypto::KeyPair id = identity();
    crypto::TrustedPeers peers = trustedPeers();
    if (peers.size() == 0) {
        std::cerr << "error: no trusted peers; add the other peer's public key with 'peersync peers add'\n";
        return 1;
    }
    // Exactly one other peer expected.
    std::string self_hex = util::toHex(id.public_);
    std::string peer_hex;
    for (const auto& k : peers.list()) {
        std::string hex = util::toHex(k);
        if (hex != self_hex) peer_hex = hex;
    }
    if (peer_hex.empty()) {
        std::cerr << "error: the trusted list does not contain a distinct other peer\n";
        return 1;
    }
    bool foreground = hasOpt(argc, argv, "foreground");

    auto logSink = [](const std::string& msg) {
        std::fprintf(stdout, "[peersync] %s\n", msg.c_str());
        std::fflush(stdout);
    };

    if (!foreground) {
        // Daemonize: double-fork, new session, redirect output.
        pid_t pid = fork();
        if (pid > 0) return 0;
        if (pid < 0) {
            std::cerr << "error: fork failed\n";
            return 1;
        }
        setsid();
        pid = fork();
        if (pid > 0) return 0;
        if (pid < 0) {
            std::cerr << "error: fork failed\n";
            return 1;
        }
        chdir("/");
        umask(0);
        std::string logpath = folder + "/.peersync/peersync.log";
        int fd = open(logpath.c_str(), O_CREAT | O_APPEND | O_WRONLY, 0600);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            close(fd);
        }
        std::string pidpath = folder + "/.peersync/peersync.pid";
        std::ofstream ps(pidpath, std::ios::trunc);
        ps << getpid() << "\n";
    }

    std::string dbdir = folder + "/.peersync";
    std::error_code ec;
    fs::create_directories(dbdir, ec);
    store::Store db(dbdir + "/sync.db");

    p2p::Engine::Config cfg;
    cfg.folder = fc.folder;
    cfg.group_id = fc.group_id;
    cfg.listen_port = std::getenv("PEERSYNC_LISTEN_PORT")
        ? std::getenv("PEERSYNC_LISTEN_PORT")
        : "5000";
    cfg.register_host = net::thisGlobalIpv6();
std::cout << "[debug] advertised IPv6: " << cfg.register_host << '\n';

if (cfg.register_host.empty()) cfg.register_host = "::1";
    cfg.relay_host = std::getenv("PEERSYNC_RELAY_HOST")
        ? std::getenv("PEERSYNC_RELAY_HOST")
        : "::1";
    cfg.relay_port = std::getenv("PEERSYNC_RELAY_PORT")
        ? std::getenv("PEERSYNC_RELAY_PORT")
        : "9000";
    cfg.identity = id;
    cfg.trusted_peers = &peers;
    cfg.peer_id_self = self_hex;
    cfg.peer_id_peer = peer_hex;
    cfg.rdv = rdvOpts();

    p2p::Engine engine(cfg, &db);
    engine.setLogSink(logSink);
    int rc = engine.run();
    if (!foreground) {
        std::remove((folder + "/.peersync/peersync.pid").c_str());
    }
    return rc;
}

int cmdStop(int argc, char** argv) {
    std::string folder = requireFolder(argc, argv);
    std::string pidpath = folder + "/.peersync/peersync.pid";
    std::ifstream in(pidpath);
    if (!in) {
        std::cerr << "error: no pid file; is it running?\n";
        return 1;
    }
    long pid = 0;
    in >> pid;
    if (pid > 0) {
        std::cout << "stopping pid " << pid << "\n";
        kill(static_cast<pid_t>(pid), SIGTERM);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    std::remove(pidpath.c_str());
    return 0;
}

}  // namespace

int run(int argc, char** argv) {
    if (sodium_init() < 0) return 1;

    if (argc < 2) {
        printUsage();
        return 2;
    }
    std::string cmd = argv[1];

    try {
        if (cmd == "init") {
            if (argc < 3) {
                std::cerr << "usage: peersync init <path>\n";
                return 2;
            }
            return cmdInit(argv[2]);
        }
        if (cmd == "group") {
            if (argc < 3) {
                std::cerr << "usage: peersync group create|join ...\n";
                return 2;
            }
            std::string sub = argv[2];
            if (sub == "create") return cmdGroupCreate(argc, argv);
            if (sub == "join") {
                if (argc < 4) {
                    std::cerr << "usage: peersync group join <group-id> [--folder P]\n";
                    return 2;
                }
                return cmdGroupJoin(argc, argv, argv[3]);
            }
            std::cerr << "unknown group subcommand\n";
            return 2;
        }
        if (cmd == "peers") {
            if (argc < 3) {
                std::cerr << "usage: peersync peers show|export|add|list ...\n";
                return 2;
            }
            std::string sub = argv[2];
            if (sub == "show") return cmdPeersShow();
            if (sub == "list") return cmdPeersList();
            if (sub == "export" && argc >= 4) return cmdPeersExport(argv[3]);
            if (sub == "add") return cmdPeersAdd(argc, argv);
            std::cerr << "unknown peers subcommand\n";
            return 2;
        }
        if (cmd == "status") return cmdStatus(argc, argv);
        if (cmd == "start") return cmdStart(argc, argv);
        if (cmd == "stop") return cmdStop(argc, argv);
        if (cmd == "--help" || cmd == "-h" || cmd == "help") {
            printUsage();
            return 0;
        }
        std::cerr << "unknown command '" << cmd << "'\n";
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}

}  // namespace app
