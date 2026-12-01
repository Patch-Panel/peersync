#include "socket.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <mutex>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <ifaddrs.h>
#include <net/if.h>

namespace net {

Socket::~Socket() { close(); }

Socket::Socket(Socket&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }

Socket& Socket::operator=(Socket&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        other.fd_ = -1;
    }
    return *this;
}

bool Socket::sendAll(const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd_, data + sent, len - sent, MSG_NOSIGNAL);
        if (n == -1) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool Socket::sendAll(const std::string& s) {
    return sendAll(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

bool Socket::recvAll(uint8_t* data, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::recv(fd_, data + got, len - got, 0);
        if (n == -1) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;  // clean half-close
        got += static_cast<size_t>(n);
    }
    return true;
}

void Socket::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool Socket::setReuseAddr(int fd) {
    int opt = 1;
    return setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == 0;
}

bool Socket::setRecvTimeout(int fd, int ms) {
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
}

bool Socket::sendU32(uint32_t v) {
    uint8_t b[4];
    b[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    b[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    b[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    b[3] = static_cast<uint8_t>(v & 0xFF);
    return sendAll(b, 4);
}

bool Socket::recvU32(uint32_t& v) {
    uint8_t b[4];
    if (!recvAll(b, 4)) return false;
    v = (static_cast<uint32_t>(b[0]) << 24) | (static_cast<uint32_t>(b[1]) << 16) |
        (static_cast<uint32_t>(b[2]) << 8) | static_cast<uint32_t>(b[3]);
    return true;
}

int listenTcp6(const char* port, int backlog) {
    addrinfo hints{};
    hints.ai_family = AF_INET6;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    addrinfo* res = nullptr;
    int status = getaddrinfo(nullptr, port, &hints, &res);
    if (status != 0) {
        std::cerr << "getaddrinfo: " << gai_strerror(status) << '\n';
        return -1;
    }

    int sockfd = -1;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        sockfd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sockfd == -1) continue;

        if (!Socket::setReuseAddr(sockfd)) {
            ::close(sockfd);
            sockfd = -1;
            continue;
        }
        int v6only = 1;
        if (setsockopt(sockfd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) ==
            -1) {
            ::close(sockfd);
            sockfd = -1;
            continue;
        }

        if (::bind(sockfd, ai->ai_addr, ai->ai_addrlen) == -1 ||
            ::listen(sockfd, backlog) == -1) {
            ::close(sockfd);
            sockfd = -1;
            continue;
        }
        break;
    }
    freeaddrinfo(res);
    return sockfd;
}

int connectTcp6(const char* host, const char* port, int timeout_ms) {
    addrinfo hints{};
    hints.ai_family = AF_INET6;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* res = nullptr;
    int status = getaddrinfo(host, port, &hints, &res);
    if (status != 0) {
        std::cerr << "getaddrinfo: " << gai_strerror(status) << '\n';
        return -1;
    }

    int sockfd = -1;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        sockfd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sockfd == -1) continue;

        if (timeout_ms > 0) Socket::setRecvTimeout(sockfd, timeout_ms);

        if (::connect(sockfd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        ::close(sockfd);
        sockfd = -1;
    }
    freeaddrinfo(res);
    return sockfd;
}

int acceptTcp6(int listen_fd) {
    return ::accept(listen_fd, nullptr, nullptr);
}

std::string formatHostPort(const std::string& host, const std::string& port) {
    return "[" + host + "]:" + port;
}


std::string thisGlobalIpv6() {
    ifaddrs* interfaces = nullptr;

    if (getifaddrs(&interfaces) == -1) {
        return {};
    }

    std::string found;

    for (ifaddrs* iface = interfaces; iface; iface = iface->ifa_next) {
        if (!iface->ifa_addr) continue;
        if (iface->ifa_addr->sa_family != AF_INET6) continue;

        // Ignore interfaces that are down or loopback.
        if (!(iface->ifa_flags & IFF_UP)) continue;
        if (iface->ifa_flags & IFF_LOOPBACK) continue;

        auto* addr = reinterpret_cast<sockaddr_in6*>(iface->ifa_addr);
        const in6_addr& ip = addr->sin6_addr;

        // Ignore loopback, link-local, unspecified and multicast addresses.
        if (IN6_IS_ADDR_LOOPBACK(&ip)) continue;
        if (IN6_IS_ADDR_LINKLOCAL(&ip)) continue;
        if (IN6_IS_ADDR_UNSPECIFIED(&ip)) continue;
        if (IN6_IS_ADDR_MULTICAST(&ip)) continue;

        // Keep only IPv6 global-unicast addresses (2000::/3).
        if ((ip.s6_addr[0] & 0xE0) != 0x20) continue;

        char buf[INET6_ADDRSTRLEN];

        if (inet_ntop(AF_INET6, &ip, buf, sizeof(buf))) {
            found = buf;
            break;
        }
    }

    freeifaddrs(interfaces);
    return found;
}

}  // namespace net
