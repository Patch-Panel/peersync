#include "client.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>

#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "net/socket.h"
#include "util/buffer.h"

namespace rendezvous {

namespace {

int g_last_http_status = -1;

std::string readFully(net::Socket& s) {
    std::string out;
    char buf[4096];
    while (true) {
        ssize_t n = ::recv(s.fd(), buf, sizeof(buf), 0);
        if (n < 0) break;
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    return out;
}

int statusLineCode(const std::string& status) {
    size_t a = status.find(' ');
    if (a == std::string::npos) return 0;
    size_t b = status.find(' ', a + 1);
    const std::string code =
        (b == std::string::npos) ? status.substr(a + 1) : status.substr(a + 1, b - a - 1);
    return std::atoi(code.c_str());
}

// Sends a minimal HTTP request and returns the response body on success.
// g_last_http_status holds the numeric status code of the last call so the
// caller can detect throttling (429) and retry with backoff.
std::optional<std::string> httpRequest(const ClientOptions& opts, const std::string& method,
    const std::string& path, const std::string& body) {
    int fd = net::connectTcp6(opts.host.c_str(), opts.port.c_str(), 5000);
    if (fd < 0) return std::nullopt;
    net::Socket s(fd);
    net::Socket::setRecvTimeout(fd, 5000);

    std::string req = method + " " + path + " HTTP/1.1\r\n";
    req += "Host: [" + opts.host + "]:" + opts.port + "\r\n";
    req += "Content-Type: application/json\r\n";
    req += "Connection: close\r\n";
    if (!body.empty()) {
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n";
    if (!body.empty()) req += body;

    if (!s.sendAll(reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
        return std::nullopt;
    }
    const std::string raw = readFully(s);
    if (raw.empty()) return std::nullopt;

    const size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return std::nullopt;
    const std::string header = raw.substr(0, sep);
    std::string resp_body = raw.substr(sep + 4);
    while (!resp_body.empty() && (resp_body.back() == '\r' || resp_body.back() == '\n')) {
        resp_body.pop_back();
    }

    const size_t line_end = header.find("\r\n");
    if (line_end == std::string::npos) return std::nullopt;
    g_last_http_status = statusLineCode(header.substr(0, line_end));
    if (g_last_http_status < 200 || g_last_http_status >= 300) return std::nullopt;
    return resp_body;
}

}  // namespace

std::optional<std::string> httpPost(const ClientOptions& opts, const std::string& path,
    const std::string& body) {
    return httpRequest(opts, "POST", path, body);
}

std::optional<std::string> httpGet(const ClientOptions& opts, const std::string& path) {
    return httpRequest(opts, "GET", path, "");
}

int lastHttpStatus() {
    return g_last_http_status;
}

bool jsonGetString(const std::string& json, const std::string& key, std::string& out) {
    // Non-recursive, whitespace-tolerant search for "key": "value".
    const std::string needle = "\"" + key + "\"";
    const size_t k = json.find(needle);
    if (k == std::string::npos) return false;
    const size_t colon = json.find(':', k + needle.size());
    if (colon == std::string::npos) return false;
    size_t i = colon + 1;
    while (i < json.size() &&
           (json[i] == ' ' || json[i] == '\t' || json[i] == '\n' || json[i] == '\r')) {
        ++i;
    }
    if (i >= json.size() || json[i] != '"') return false;
    ++i;
    std::string value;
    for (; i < json.size(); ++i) {
        const char c = json[i];
        if (c == '\\' && i + 1 < json.size()) {
            ++i;
            const char e = json[i];
            switch (e) {
                case 'n':
                    value += '\n';
                    break;
                case 'r':
                    value += '\r';
                    break;
                case 't':
                    value += '\t';
                    break;
                default:
                    value += e;
                    break;
            }
        } else if (c == '"') {
            break;
        } else {
            value += c;
        }
    }
    out = value;
    return true;
}

bool jsonGetPeerRecord(const std::string& json, PeerRecord& out) {
    if (!jsonGetString(json, "username", out.peer_id) && !jsonGetString(json, "peer_id", out.peer_id)) {
        return false;
    }
    if (!jsonGetString(json, "ip", out.ip)) return false;
    if (!jsonGetString(json, "port", out.port)) return false;
    return true;
}

}  // namespace rendezvous