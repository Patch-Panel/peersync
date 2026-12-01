// Tiny assertion-based test harness for PeerSync unit tests.
#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

namespace tst {

inline int& failureCount() {
    static int n = 0;
    return n;
}
inline int& checkCount() {
    static int n = 0;
    return n;
}

// Convert a value to a printable string. Overloads handle non-arithmetic types
// so CHECK_EQ can be used with arrays and strings without ::to_string pain.
inline const std::string& show(const std::string& v) { return v; }
inline std::string show(const char* v) {
    static const std::string empty;
    return v ? std::string(v) : empty;
}
inline std::string show(bool v) { return v ? "true" : "false"; }
inline std::string show(int v) { return std::to_string(v); }
inline std::string show(unsigned v) { return std::to_string(v); }
inline std::string show(long v) { return std::to_string(v); }
inline std::string show(long long v) { return std::to_string(v); }
inline std::string show(unsigned long v) { return std::to_string(v); }
inline std::string show(float v) { return std::to_string(v); }
inline std::string show(double v) { return std::to_string(v); }

// N-byte arrays.
template <size_t N>
inline std::string show(const std::array<uint8_t, N>& v) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    s.reserve(N * 2);
    for (uint8_t b : v) {
        s.push_back(digits[b >> 4]);
        s.push_back(digits[b & 0x0F]);
    }
    return s;
}

template <typename T>
inline std::string show(const std::optional<T>& o) {
    return o ? show(*o) : std::string("<nullopt>");
}
template <typename T>
inline std::string show(const std::vector<T>& v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) s += ", ";
        s += show(v[i]);
    }
    s += "]";
    return s;
}

inline bool report(bool ok, const char* file, int line, const std::string& what) {
    ++checkCount();
    if (!ok) {
        ++failureCount();
        std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, what.c_str());
    }
    return ok;
}

}  // namespace tst

#define CHECK_TRUE(expr) tst::report(static_cast<bool>(expr), __FILE__, __LINE__, #expr)
#define CHECK_FALSE(expr) \
    tst::report(!static_cast<bool>(expr), __FILE__, __LINE__, #expr " (expected false)")
#define CHECK_EQ(a, b) \
    tst::report((a) == (b), __FILE__, __LINE__, \
        std::string(#a " == " #b) + " got [" + tst::show(a) + "] vs [" + tst::show(b) + "]")
#define CHECK_NE(a, b) \
    tst::report((a) != (b), __FILE__, __LINE__, \
        std::string(#a " != " #b))

#define RUN_TEST(fn) \
    do { \
        std::printf("  * %s\n", #fn); \
        fn(); \
    } while (0)

#define TEST_SUMMARY() \
    std::printf("%d checks, %d failure(s)\n", tst::checkCount(), tst::failureCount())