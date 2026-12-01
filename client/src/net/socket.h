#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace net {

// RAII wrapper around a POSIX socket (network byte order helpers live in the
// protocol layer). Closes the descriptor on destruction.
class Socket {
public:
    Socket() = default;
    explicit Socket(int fd) : fd_(fd) {}
    ~Socket();
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept;
    Socket& operator=(Socket&& other) noexcept;

    int fd() const { return fd_; }
    bool valid() const { return fd_ >= 0; }

    // Sends exactly `len` bytes, looping through partial writes and EINTR.
    // Returns false on error (and may set errno).
    bool sendAll(const uint8_t* data, size_t len);
    bool sendAll(const std::string& s);

    // Receives exactly `len` bytes. Returns false on error or a clean half-close
    // (recv returns 0), so callers must treat 0 as "peer hung up".
    bool recvAll(uint8_t* data, size_t len);

    void close();

    static bool setReuseAddr(int fd);
    static bool setRecvTimeout(int fd, int ms);

    // Big-endian integer framing used by the protocol layer.
    bool sendU32(uint32_t v);
    bool recvU32(uint32_t& v);

private:
    int fd_ = -1;
};

// Bind an SOCK_STREAM, AF_INET6 listening socket on the given port.
// Sets SO_REUSEADDR and IPV6_V6ONLY. Returns the fd or -1.
int listenTcp6(const char* port, int backlog = 5);

// Connect to an IPv6 host ("2001:db8::5" or "::1") and port. Returns fd or -1.
int connectTcp6(const char* host, const char* port, int timeout_ms = 10000);

// Accept one pending connection. Returns fd or -1.
int acceptTcp6(int listen_fd);

// Format "host" and "port" as "[2001:db8::5]:5000" / "[::1]:5000".
std::string formatHostPort(const std::string& host, const std::string& port);

// Find the first global IPv6 address of this machine, or empty string if none.
// Useful for registering a reachable listen address with the rendezvous server.
std::string thisGlobalIpv6();

}  // namespace net