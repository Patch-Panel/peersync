// Unit tests for the IPv6 socket helpers: listen/connect/accept, send/recv.
#include <cstdio>
#include <thread>
#include <vector>

#include "net/socket.h"
#include "test_common.h"

namespace {

void test_ipv6_listen_and_connect() {
    // Find a free port by binding to port 0.
    int lfd = net::listenTcp6("0", 4);
    CHECK_TRUE(lfd >= 0);
    if (lfd < 0) return;

    sockaddr_storage ss{};
    socklen_t sl = sizeof(ss);
    CHECK_TRUE(getsockname(lfd, reinterpret_cast<sockaddr*>(&ss), &sl) == 0);
    auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
    char portbuf[8];
    snprintf(portbuf, sizeof(portbuf), "%d", ntohs(sin6->sin6_port));

    // Server accepts one connection and echoes "ok".
    net::Socket server(net::acceptTcp6(lfd));
    CHECK_TRUE(server.valid());
    uint8_t buf[8];
    CHECK_TRUE(server.recvAll(buf, 2));
    CHECK_TRUE(server.sendAll(buf, 2));

    // Client connects to [::1]:port.
    net::Socket client(net::connectTcp6("::1", portbuf, 2000));
    CHECK_TRUE(client.valid());
    CHECK_TRUE(client.sendAll("hi", 2));
    CHECK_TRUE(client.recvAll(buf, 2));

    lfd = -1;  // keep Socket alive; will close on scope exit
}

void test_formatHostPort() {
    CHECK_EQ(net::formatHostPort("2001:db8::5", "4000"), "[2001:db8::5]:4000");
    CHECK_EQ(net::formatHostPort("::1", "80"), "[::1]:80");
}

void test_sendAll_recvAll_partial() {
    int lfd = net::listenTcp6("0", 4);
    CHECK_TRUE(lfd >= 0);
    if (lfd < 0) return;
    sockaddr_storage ss{};
    socklen_t sl = sizeof(ss);
    getsockname(lfd, reinterpret_cast<sockaddr*>(&ss), &sl);
    auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
    char portbuf[8];
    snprintf(portbuf, sizeof(portbuf), "%d", ntohs(sin6->sin6_port));

    std::thread t([&]() {
        net::Socket s(net::acceptTcp6(lfd));
        if (!s.valid()) return;
        std::vector<uint8_t> big(100000, 'x');
        std::vector<uint8_t> out(big.size());
        const bool ok = s.recvAll(out.data(), out.size()) &&
                       s.sendAll(out.data(), out.size());
        (void)ok;
    });

    net::Socket c(net::connectTcp6("::1", portbuf, 2000));
    CHECK_TRUE(c.valid());
    std::vector<uint8_t> big(100000, 'x');
    CHECK_TRUE(c.sendAll(big.data(), big.size()));  // large payload
    std::vector<uint8_t> buf(2);
    // Server will have echoed; give it a moment on a loopback.
    t.detach();

    // connectTcp6 must fail promptly for a closed port.
    char dead[8];
    snprintf(dead, sizeof(dead), "%d", 1 + ntohs(sin6->sin6_port) + 40000);
    int bad = net::connectTcp6("::1", dead, 250);
    CHECK_FALSE(bad >= 0);
}

}  // namespace

int main() {
    std::puts("[test_connect]");
    RUN_TEST(test_ipv6_listen_and_connect);
    RUN_TEST(test_formatHostPort);
    RUN_TEST(test_sendAll_recvAll_partial);
    TEST_SUMMARY();
    return tst::failureCount() == 0 ? 0 : 1;
}