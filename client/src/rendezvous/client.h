#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "crypto/identity.h"

namespace rendezvous {

// Minimal IPv6-only JSON/HTTP client for the rendezvous server. The client
// talks to the rendezvous over plain HTTP on IPv6; all requests are signed by
// the peer identity key so the server can reject spoofed claims.

struct ClientOptions {
    std::string host;  // IPv6 host without brackets, e.g. "::1" or "2001:db8::5"
    std::string port;  // "8000"
};

// Sends an HTTP POST and returns the response body (or nullopt on error).
std::optional<std::string> httpPost(const ClientOptions& opts, const std::string& path,
    const std::string& body);

// Sends an HTTP GET and returns the response body (or nullopt on error).
std::optional<std::string> httpGet(const ClientOptions& opts, const std::string& path);

// HTTP status of the most recent httpGet/httpPost call (-1 if none).
int lastHttpStatus();

struct PeerRecord {
    std::string peer_id;
    std::string ip;
    std::string port;
};

// Lightweight JSON parse for the specific shapes used by the rendezvous API.
// Returns true and fills `out` when a top-level string or object with string
// members is present.
bool jsonGetString(const std::string& json, const std::string& key, std::string& out);
bool jsonGetPeerRecord(const std::string& json, PeerRecord& out);

}  // namespace rendezvous