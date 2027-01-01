// C++20 config.cpp ICE (Windows x64) - config loader
#include "config.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace sniper {
namespace {

template <typename T>
void pick(const nlohmann::json& j, const char* key, T& out) {
    auto it = j.find(key);
    if (it == j.end() || it->is_null()) return;
    try {
        out = it->get<T>();
    } catch (...) {
        // wrong type in config: keep the default rather than fail the whole load
    }
}

} // namespace

bool load_config(const std::string& path, Config* cfg, std::string* err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        if (err) *err = "cannot open " + path;
        return false;
    }
    std::stringstream ss;
    ss << f.rdbuf();

    nlohmann::json j;
    try {
        j = nlohmann::json::parse(ss.str());
    } catch (const std::exception& e) {
        if (err) *err = std::string("json parse: ") + e.what();
        return false;
    }
    if (!j.is_object()) {
        if (err) *err = "config root must be an object";
        return false;
    }

    // `platform` (singular) is the old shape: fold it into the list.
    std::string legacy_platform;
    pick(j, "platform", legacy_platform);

    pick(j, "token", cfg->token);
    pick(j, "webhook_url", cfg->webhook_url);
    pick(j, "probe_timeout_ms", cfg->probe_timeout_ms);
    pick(j, "claim_attempts", cfg->claim_attempts);
    pick(j, "claim_retry_ms", cfg->claim_retry_ms);
    pick(j, "claim_on_free", cfg->claim_on_free);
    pick(j, "watch_interval_ms", cfg->watch_interval_ms);
    pick(j, "ntp", cfg->ntp);
    pick(j, "ntp_host", cfg->ntp_host);
    pick(j, "scheduled_unix_ns", cfg->scheduled_unix_ns);

    auto names = j.find("names");
    if (names != j.end() && names->is_array()) {
        cfg->names.clear();
        for (const auto& n : *names) {
            if (n.is_string()) cfg->names.push_back(n.get<std::string>());
        }
    }

    if (auto combo = j.find("combo"); combo != j.end() && combo->is_object()) {
        auto& c = cfg->combo;
        pick(*combo, "enabled", c.enabled);
        pick(*combo, "len_min", c.len_min);
        pick(*combo, "len_max", c.len_max);
        pick(*combo, "charset", c.charset);
        pick(*combo, "prefix", c.prefix);
        pick(*combo, "suffix", c.suffix);
        pick(*combo, "limit", c.limit);
        pick(*combo, "offset", c.offset);
        if (c.len_min < 1) c.len_min = 1;
        if (c.len_max > 8) c.len_max = 8;
        if (c.len_max < c.len_min) c.len_max = c.len_min;
        if (c.charset.empty()) c.charset = "abcdefghijklmnopqrstuvwxyz0123456789_";
    }

    // An explicit empty list is valid state; do not replace it with the default.
    bool saw_platforms = false;
    auto plats = j.find("platforms");
    if (plats != j.end() && plats->is_array()) {
        saw_platforms = true;
        cfg->platforms.clear();
        for (const auto& p : *plats) {
            if (p.is_string()) cfg->platforms.push_back(p.get<std::string>());
        }
    }
    if (cfg->platforms.empty() && !legacy_platform.empty()) {
        saw_platforms = true;
        cfg->platforms.push_back(legacy_platform);
    }
    if (!saw_platforms) {
        // The default struct already holds discord; replace it, do not append.
        cfg->platforms.clear();
        cfg->platforms.push_back("discord");
    }

    auto extra = j.find("extra_headers");
    if (extra != j.end() && extra->is_array()) {
        cfg->extra_headers.clear();
        for (const auto& h : *extra) {
            if (h.is_string()) cfg->extra_headers.push_back(h.get<std::string>());
        }
    }

    pick(j, "use_proxies", cfg->use_proxies);
    auto pxs = j.find("proxies");
    if (pxs != j.end() && pxs->is_array()) {
        cfg->proxies.clear();
        for (const auto& p : *pxs) {
            if (p.is_string()) cfg->proxies.push_back(p.get<std::string>());
        }
    }

    // Empty names are fine here; the UI types them and the headless runner rejects them.
    // Clamp every numeric field so a hand-edited value cannot turn libcurl's
    // timeout into 0 (unlimited) or make a runner spin on bad input.
    cfg->probe_timeout_ms = std::clamp(cfg->probe_timeout_ms, 250, 60000);
    cfg->claim_attempts = std::clamp(cfg->claim_attempts, 1, 100);
    cfg->claim_retry_ms = std::clamp(cfg->claim_retry_ms, 0, 60000);
    cfg->watch_interval_ms = std::clamp(cfg->watch_interval_ms, 250, 86400000);
    if (cfg->ntp_host.empty()) cfg->ntp_host = "pool.ntp.org";
    if (cfg->scheduled_unix_ns < 0) cfg->scheduled_unix_ns = 0;
    return true;
}

bool save_config(const std::string& path, const Config& cfg, std::string* err) {
    nlohmann::json j;
    j["platforms"] = cfg.platforms;
    j["names"] = cfg.names;
    {
        nlohmann::json c;
        c["enabled"] = cfg.combo.enabled;
        c["len_min"] = cfg.combo.len_min;
        c["len_max"] = cfg.combo.len_max;
        c["charset"] = cfg.combo.charset;
        c["prefix"] = cfg.combo.prefix;
        c["suffix"] = cfg.combo.suffix;
        c["limit"] = cfg.combo.limit;
        c["offset"] = cfg.combo.offset;
        j["combo"] = c;
    }
    j["token"] = cfg.token;
    j["webhook_url"] = cfg.webhook_url;
    j["probe_timeout_ms"] = cfg.probe_timeout_ms;
    j["claim_attempts"] = cfg.claim_attempts;
    j["claim_retry_ms"] = cfg.claim_retry_ms;
    j["claim_on_free"] = cfg.claim_on_free;
    j["watch_interval_ms"] = cfg.watch_interval_ms;
    j["ntp"] = cfg.ntp;
    j["ntp_host"] = cfg.ntp_host;
    j["scheduled_unix_ns"] = cfg.scheduled_unix_ns;
    j["extra_headers"] = cfg.extra_headers;
    j["use_proxies"] = cfg.use_proxies;
    j["proxies"] = cfg.proxies;

    // Write the new text beside the old file and swap it in, so a crash or a
    // truncated write never leaves a half-written config behind.
    const std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) {
            if (err) *err = "cannot write " + tmp;
            return false;
        }
        f << j.dump(2) << "\n";
        f.flush();
        if (!f) {
            if (err) *err = "write failed " + tmp;
            return false;
        }
    }
#ifdef _WIN32
    if (!MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::remove(tmp.c_str());
        if (err) *err = "cannot replace " + path;
        return false;
    }
#else
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        if (err) *err = "cannot replace " + path;
        return false;
    }
#endif
    return true;
}

} // namespace sniper
