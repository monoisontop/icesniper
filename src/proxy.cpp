// C++20 proxy.cpp ICE (Windows x64) - public proxy pool, fetch and check
#include "proxy.hpp"

#include "brand.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_set>

namespace sniper {
namespace {

void ensure_curl() {
    static const bool once = [] {
        curl_global_init(CURL_GLOBAL_DEFAULT);
        return true;
    }();
    (void)once;
}

size_t append_cb(char* p, size_t sz, size_t n, void* ud) {
    static_cast<std::string*>(ud)->append(p, sz * n);
    return sz * n;
}

std::string trim(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    const size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::string user_agent() {
    return std::string(ice::kName) + "/" + ice::kVersion;
}

bool valid_hostport(const std::string& s) {
    const size_t colon = s.rfind(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= s.size()) return false;
    const std::string host = s.substr(0, colon);
    const std::string port = s.substr(colon + 1);
    int pv = 0;
    for (char c : port) {
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        pv = pv * 10 + (c - '0');
        if (pv > 65535) return false;
    }
    if (pv <= 0) return false;

    int dots = 0;
    bool digits_only = true;
    for (char c : host) {
        if (c == '.') { ++dots; continue; }
        if (std::isdigit(static_cast<unsigned char>(c))) continue;
        digits_only = false;
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-')) return false;
    }
    if (dots == 0) return false;
    if (digits_only) {
        int octets = 0;
        unsigned cur = 0;
        bool has = false;
        for (size_t i = 0; i <= host.size(); ++i) {
            if (i == host.size() || host[i] == '.') {
                if (!has || cur > 255) return false;
                ++octets;
                cur = 0;
                has = false;
            } else {
                cur = cur * 10 + unsigned(host[i] - '0');
                has = true;
            }
        }
        return octets == 4;
    }
    return true;
}

// Finds every "a.b.c.d:port" in a blob of text. Proxy lists arrive as plain
// lines, CSV rows or JSON blobs depending on the mirror; the scan handles all
// three without a per-format parser.
std::vector<std::string> extract_hostports(const std::string& body) {
    std::vector<std::string> out;
    const size_t n = body.size();
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) {
            const unsigned char prev = static_cast<unsigned char>(body[i - 1]);
            if (std::isdigit(prev) || prev == '.' || prev == ':') continue;
        }
        if (!std::isdigit(static_cast<unsigned char>(body[i]))) continue;

        size_t j = i;
        int octets = 0;
        bool good = true;
        while (octets < 4) {
            const size_t start = j;
            unsigned val = 0;
            while (j < n && std::isdigit(static_cast<unsigned char>(body[j])) && j - start < 3) {
                val = val * 10 + unsigned(body[j] - '0');
                ++j;
            }
            if (j == start || val > 255) { good = false; break; }
            ++octets;
            if (octets < 4) {
                if (j >= n || body[j] != '.') { good = false; break; }
                ++j;
            }
        }
        if (!good || octets != 4) continue;
        if (j >= n || body[j] != ':') continue;
        ++j;
        const size_t pstart = j;
        unsigned port = 0;
        while (j < n && std::isdigit(static_cast<unsigned char>(body[j])) && j - pstart < 5) {
            port = port * 10 + unsigned(body[j] - '0');
            ++j;
        }
        if (j == pstart || port == 0 || port > 65535) continue;
        if (j < n && std::isdigit(static_cast<unsigned char>(body[j]))) continue;
        out.push_back("http://" + body.substr(i, j - i));
        i = j;
    }
    return out;
}

const char* kSources[] = {
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all&proxy_format=ipport&format=text",
    "https://www.proxy-list.download/api/v1/get?type=http",
    "https://openproxylist.xyz/http.txt",
    "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt",
};

std::string fetch_one(const std::string& url, int timeout_ms, bool* ok) {
    if (ok) *ok = false;
    CURL* c = curl_easy_init();
    if (!c) return {};
    std::string body;
    curl_easy_setopt(c, CURLOPT_URL, url.c_str());
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(c, CURLOPT_MAXREDIRS, 3L);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, &append_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &body);
    curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout_ms));
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, 4000L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_ACCEPT_ENCODING, "gzip, deflate");
    curl_easy_setopt(c, CURLOPT_USERAGENT, user_agent().c_str());
    // Never route the list download itself through the pool.
    curl_easy_setopt(c, CURLOPT_PROXY, "");
    const CURLcode rc = curl_easy_perform(c);
    long status = 0;
    if (rc == CURLE_OK) curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(c);
    if (rc != CURLE_OK || status != 200 || body.empty()) return {};
    if (ok) *ok = true;
    return body;
}

ProxyCheck check_one(const std::string& proxy, int timeout_ms) {
    ProxyCheck out;
    out.proxy = proxy;
    CURL* c = curl_easy_init();
    if (!c) {
        out.err = "curl init failed";
        return out;
    }
    std::string body;
    curl_easy_setopt(c, CURLOPT_URL, "http://api.ipify.org/");
    curl_easy_setopt(c, CURLOPT_PROXY, proxy.c_str());
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, &append_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &body);
    curl_easy_setopt(c, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout_ms));
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(timeout_ms));
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(c, CURLOPT_USERAGENT, user_agent().c_str());
    const CURLcode rc = curl_easy_perform(c);
    long status = 0;
    double t = 0.0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_getinfo(c, CURLINFO_TOTAL_TIME, &t);
    curl_easy_cleanup(c);
    out.status = status;
    out.latency_ms = int(t * 1000.0);
    if (rc != CURLE_OK) {
        out.err = curl_easy_strerror(rc);
        return out;
    }
    // A proxy that answers with its own error page is not usable.
    out.ok = (status == 200 && !body.empty() && body.find('<') == std::string::npos);
    if (!out.ok && out.err.empty()) out.err = "http " + std::to_string(status);
    return out;
}

// ---- pool state ----

struct PoolEntry {
    std::string proxy;
    bool bad = false;
};

std::mutex g_mu;
std::vector<PoolEntry> g_entries;
size_t g_next = 0;
bool g_enabled = false;

} // namespace

void proxy_pool_set(const std::vector<std::string>& list, bool enabled) {
    std::unordered_set<std::string> seen;
    std::vector<PoolEntry> next;
    for (const auto& raw : list) {
        const std::string px = proxy_normalize(raw);
        if (px.empty()) continue;
        if (seen.insert(px).second) next.push_back({px, false});
    }
    std::lock_guard<std::mutex> lk(g_mu);
    g_entries = std::move(next);
    g_next = 0;
    g_enabled = enabled;
}

std::vector<std::string> proxy_pool_get() {
    std::lock_guard<std::mutex> lk(g_mu);
    std::vector<std::string> out;
    out.reserve(g_entries.size());
    for (const auto& e : g_entries) out.push_back(e.proxy);
    return out;
}

size_t proxy_pool_size() {
    std::lock_guard<std::mutex> lk(g_mu);
    return g_entries.size();
}

size_t proxy_pool_usable() {
    std::lock_guard<std::mutex> lk(g_mu);
    size_t n = 0;
    for (const auto& e : g_entries) {
        if (!e.bad) ++n;
    }
    return n;
}

bool proxy_pool_enabled() {
    std::lock_guard<std::mutex> lk(g_mu);
    return g_enabled;
}

void proxy_pool_enable(bool on) {
    std::lock_guard<std::mutex> lk(g_mu);
    g_enabled = on;
}

bool proxy_pool_pick(std::string* out) {
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_enabled || g_entries.empty()) return false;
    const size_t n = g_entries.size();
    for (size_t k = 0; k < n; ++k) {
        const size_t i = (g_next + k) % n;
        if (g_entries[i].bad) continue;
        if (out) *out = g_entries[i].proxy;
        g_next = (i + 1) % n;
        return true;
    }
    return false;
}

void proxy_pool_mark_bad(const std::string& proxy) {
    std::lock_guard<std::mutex> lk(g_mu);
    for (auto& e : g_entries) {
        if (e.proxy == proxy) e.bad = true;
    }
}

void proxy_pool_mark_ok(const std::string& proxy) {
    std::lock_guard<std::mutex> lk(g_mu);
    for (auto& e : g_entries) {
        if (e.proxy == proxy) e.bad = false;
    }
}

void proxy_pool_clear_bad() {
    std::lock_guard<std::mutex> lk(g_mu);
    for (auto& e : g_entries) e.bad = false;
}

std::string proxy_normalize(const std::string& raw) {
    std::string s = trim(raw);
    if (s.empty()) return {};
    const size_t sp = s.find_first_of(" \t");
    if (sp != std::string::npos) s = s.substr(0, sp);
    static const char* kPrefixes[] = {"http://", "https://", "socks4://", "socks5://", "socks5h://"};
    bool stripped = true;
    while (stripped) {
        stripped = false;
        for (const char* pre : kPrefixes) {
            const size_t n = std::strlen(pre);
            if (s.size() > n && s.compare(0, n, pre) == 0) {
                s.erase(0, n);
                stripped = true;
            }
        }
    }
    while (!s.empty() && s.back() == '/') s.pop_back();
    if (!valid_hostport(s)) return {};
    return "http://" + s;
}

std::vector<std::string> proxy_fetch_public(std::string* err, size_t* sources_ok) {
    ensure_curl();
    const size_t n = sizeof(kSources) / sizeof(kSources[0]);
    std::vector<std::string> bodies(n);
    std::vector<char> ok(n, 0);

    std::vector<std::thread> ts;
    for (size_t i = 0; i < n; ++i) {
        ts.emplace_back([i, &bodies, &ok] {
            bool good = false;
            bodies[i] = fetch_one(kSources[i], 8000, &good);
            ok[i] = good ? 1 : 0;
        });
    }
    for (auto& t : ts) t.join();

    size_t count = 0;
    for (char c : ok) count += c ? 1 : 0;
    if (sources_ok) *sources_ok = count;

    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (const auto& body : bodies) {
        if (body.empty()) continue;
        for (const auto& px : extract_hostports(body)) {
            if (seen.insert(px).second) out.push_back(px);
        }
    }
    if (out.empty() && err) {
        *err = count == 0 ? "no list source answered" : "lists answered but held no proxies";
    }
    return out;
}

std::vector<ProxyCheck> proxy_check_all(
    const std::vector<std::string>& list,
    int threads,
    int timeout_ms,
    const std::function<void(size_t, size_t, const ProxyCheck&)>& on_each,
    const std::function<bool()>& cancel) {
    ensure_curl();
    std::vector<ProxyCheck> out(list.size());
    const size_t n = list.size();
    if (n == 0) return out;

    std::atomic<size_t> next{0};
    std::atomic<size_t> done{0};
    const int nt = std::clamp(threads, 1, 64);
    auto worker = [&] {
        for (;;) {
            if (cancel && cancel()) return;
            const size_t i = next.fetch_add(1);
            if (i >= n) return;
            const ProxyCheck res = check_one(list[i], timeout_ms);
            out[i] = res;
            const size_t d = done.fetch_add(1) + 1;
            if (on_each) on_each(d, n, res);
        }
    };
    std::vector<std::thread> ts;
    for (int i = 0; i < nt && size_t(i) < n; ++i) ts.emplace_back(worker);
    for (auto& t : ts) t.join();
    return out;
}

} // namespace sniper
