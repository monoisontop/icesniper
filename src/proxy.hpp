// C++20 proxy.hpp ICE (Windows x64) - public proxy pool, fetch and check
#pragma once

#include <cstddef>
#include <functional>
#include <string>
#include <vector>

namespace sniper {

struct ProxyCheck {
    std::string proxy;   // normalized "http://host:port"
    long status = 0;
    int latency_ms = 0;
    bool ok = false;
    std::string err;
};

// Process-wide proxy pool consulted by every HttpClient::request. When the
// pool is enabled each request takes the next live entry round-robin, so a
// 429 drops the proxy that caused it and the next attempt uses a fresh one.
void proxy_pool_set(const std::vector<std::string>& list, bool enabled);
std::vector<std::string> proxy_pool_get();
size_t proxy_pool_size();
size_t proxy_pool_usable(); // entries not marked bad
bool proxy_pool_enabled();
void proxy_pool_enable(bool on);
bool proxy_pool_pick(std::string* out);
void proxy_pool_mark_bad(const std::string& proxy);
void proxy_pool_mark_ok(const std::string& proxy);
void proxy_pool_clear_bad();

// "1.2.3.4:8080" -> "http://1.2.3.4:8080". Empty when not a valid host:port.
std::string proxy_normalize(const std::string& raw);

// Downloads the public plain-text proxy lists (direct, never through the pool)
// and returns unique normalized entries in the order found.
std::vector<std::string> proxy_fetch_public(std::string* err, size_t* sources_ok = nullptr);

// Tests each proxy against a plain HTTP endpoint. cancel() is polled between
// proxies so a long check can be dropped when the screen closes.
std::vector<ProxyCheck> proxy_check_all(
    const std::vector<std::string>& list,
    int threads,
    int timeout_ms,
    const std::function<void(size_t done, size_t total, const ProxyCheck&)>& on_each,
    const std::function<bool()>& cancel = {});

} // namespace sniper
