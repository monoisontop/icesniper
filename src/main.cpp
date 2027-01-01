// C++20 main.cpp ICE (Windows x64) - entry point, headless runner, TUI launch
#include "brand.hpp"
#include "clock.hpp"
#include "config.hpp"
#include "hardening.hpp"
#include "names_stream.hpp"
#include "notify.hpp"
#include "platform.hpp"
#include "proxy.hpp"
#include "registry.hpp"
#include "screens.hpp"
#include "tui.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <io.h>
#endif

namespace {

std::atomic<bool> g_stop{false};
std::mutex g_out;

void say(const std::string& s) {
    std::lock_guard<std::mutex> lk(g_out);
    std::cout << s << std::endl;
}
void on_signal(int) { g_stop = true; }

std::string fmt_ts(int64_t unix_ns) {
    const std::time_t t = static_cast<std::time_t>(unix_ns / 1000000000LL);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char b[64];
    std::snprintf(b, sizeof b, "%04d-%02d-%02d %02d:%02d:%02d UTC", tm.tm_year + 1900,
                  tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return b;
}

// One probe result -> log, webhook alert and claim attempts. `last` and
// `last_err` remember the previous state so a name that stays free is reported
// once and a repeated error is not printed on every interval.
void handle_probe(const sniper::Config& cfg, const std::string& platform,
                  const std::string& name, sniper::IPlatform* plat,
                  sniper::Availability a, const std::string& err,
                  sniper::Availability* last, std::string* last_err) {
    const std::string tag = "[" + platform + "] " + name;
    if (a == sniper::Availability::Free) {
        if (*last != sniper::Availability::Free) {
            say("  [+] " + tag + " free");
            sniper::notify(cfg, "free", name, platform);
        }
        if (cfg.claim_on_free && plat->can_claim()) {
            bool claimed = false;
            for (int i = 0; i < cfg.claim_attempts && !g_stop.load(std::memory_order_relaxed); ++i) {
                std::string e;
                if (plat->claim(name, &e)) { claimed = true; break; }
                say("  [!] " + tag + " claim " + std::to_string(i + 1) + ": " + e);
                if (i + 1 < cfg.claim_attempts) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(cfg.claim_retry_ms));
                }
            }
            if (claimed) {
                say("  [**] " + tag + " claimed");
                sniper::notify(cfg, "claimed", name, platform);
            } else {
                say("  [!] " + tag + " claim round exhausted");
            }
        }
        last_err->clear();
    } else if ((a == sniper::Availability::Blocked || a == sniper::Availability::Unknown) &&
               !err.empty() && err != *last_err) {
        say("  [!] " + tag + " " + err);
        *last_err = err;
    }
    *last = a;
}

// One thread per platform. The platform object is built once, so the HTTP
// connection and the rate-limit budget persist across every name it checks.
// List mode re-probes each name every watch_interval_ms; combo mode walks the
// stream and lets the platform's rate gate set the pace.
void watch_platform(const sniper::Config& cfg, const std::string& platform,
                    const std::shared_ptr<sniper::IPlatform>& plat, sniper::Clock* clk) {
    std::string err;
    if (!plat->init(&err)) {
        // A proxy handshake can time out while the probes themselves still
        // work, so a failed warm-up is a warning, never a reason to stop.
        say("  [!] [" + platform + "] init: " + err + " (continuing)");
    }
    if (cfg.scheduled_unix_ns > 0) {
        say("  [i] [" + platform + "] waiting for " + fmt_ts(cfg.scheduled_unix_ns));
        plat->warm();
        clk->sleep_until_unix(cfg.scheduled_unix_ns, 3000);
    }

    if (cfg.combo.enabled) {
        sniper::NameStream stream(cfg.combo);
        sniper::Availability last = sniper::Availability::Unknown;
        std::string last_err;
        while (!g_stop.load(std::memory_order_relaxed) && !stream.empty()) {
            std::string name;
            if (!stream.at(stream.offset(), &name)) break;
            err.clear();
            const sniper::Availability a = plat->probe(name, &err);
            handle_probe(cfg, platform, name, plat.get(), a, err, &last, &last_err);
            stream.skip(1);
        }
        return;
    }

    const int64_t interval_ns = int64_t(std::max(250, cfg.watch_interval_ms)) * 1000000LL;
    struct Slot {
        std::string name;
        int64_t due_ns = 0;
        sniper::Availability last = sniper::Availability::Unknown;
        std::string last_err;
    };
    std::vector<Slot> slots;
    for (const auto& n : cfg.names) slots.push_back({n, 0, sniper::Availability::Unknown, {}});

    while (!g_stop.load(std::memory_order_relaxed)) {
        int64_t soonest = std::numeric_limits<int64_t>::max();
        bool did = false;
        for (auto& s : slots) {
            if (g_stop.load(std::memory_order_relaxed)) break;
            const int64_t now = sniper::steady_ns();
            if (s.due_ns > now) {
                soonest = std::min(soonest, s.due_ns);
                continue;
            }
            err.clear();
            const sniper::Availability a = plat->probe(s.name, &err);
            handle_probe(cfg, platform, s.name, plat.get(), a, err, &s.last, &s.last_err);
            s.due_ns = sniper::steady_ns() + interval_ns;
            did = true;
        }
        if (!did) {
            const int64_t wait = soonest == std::numeric_limits<int64_t>::max()
                                     ? 100000000LL
                                     : std::clamp<int64_t>(soonest - sniper::steady_ns(),
                                                           1000000LL, 1000000000LL);
            sniper::sleep_ns(wait);
        }
    }
}

int run_headless(const sniper::Config& cfg) {
    const std::vector<std::string> platforms = sniper::resolve_platforms(cfg);
    if (platforms.empty()) {
        std::cerr << "no usable platform selected\n";
        return 2;
    }
    const bool combo = cfg.combo.enabled && cfg.combo.len_min <= cfg.combo.len_max &&
                       !cfg.combo.charset.empty();
    if (cfg.names.empty() && !combo) {
        std::cerr << "config has no names to watch (and combo is off)\n";
        return 2;
    }

    sniper::Clock clk;
    std::string err;
    if (cfg.ntp) {
        const int64_t off = sniper::sntp_offset_ns(cfg.ntp_host, 1500, &err);
        if (off != 0) {
            clk.set_offset_ns(off);
            say("  [i] ntp offset " + std::to_string(off / 1000000LL) + " ms");
        } else {
            say("  [!] ntp: " + err + " (local clock)");
        }
    }

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    std::string plist;
    for (size_t i = 0; i < platforms.size(); ++i) {
        if (i) plist += ", ";
        plist += platforms[i];
    }
    if (combo) {
        say(std::string(ice::kName) + " walking combo space on " + plist);
    } else {
        say(std::string(ice::kName) + " watching " + std::to_string(cfg.names.size()) +
            " name(s) on " + plist + " every " +
            std::to_string(cfg.watch_interval_ms / 1000) + "s");
    }

    std::vector<std::thread> threads;
    for (const auto& p : platforms) {
        std::shared_ptr<sniper::IPlatform> plat = sniper::make_platform(cfg, p);
        if (!plat) continue;
        threads.emplace_back([&cfg, &clk, p, plat] { watch_platform(cfg, p, plat, &clk); });
    }
    for (auto& t : threads) t.join();
    say("  stopped");
    return 0;
}

void print_help() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8); // the tagline carries one non-ascii glyph
#endif
    std::cout
        << ice::kName << " " << ice::kVersion << "  -  " << ice::kTagline << "\n"
        << ice::kLink << "\n\n"
        << "Usage:\n"
        << "  ice                     open the terminal UI with config.json\n"
        << "  ice <file.json>         open the terminal UI with a specific config\n"
        << "  ice -c <file.json>      same, explicit flag\n"
        << "  ice run [file.json]     run headless, plain log lines, no UI\n"
        << "  ice -h                  this text\n\n"
        << "Headless extras:\n"
        << "  --keys <seq>            scripted key presses for the UI (tests, screenshots)\n"
        << "  --frames <N>            render N frames then exit\n"
        << "  --frame-ms <ms>         frame delay for --frames\n\n"
        << "Terminal UI keys:\n"
        << "  W/S or Up/Down     move\n"
        << "  A/D or Left/Right  switch panel, adjust values\n"
        << "  Space or Enter     toggle a platform, confirm\n"
        << "  Enter              select, edit, commit\n"
        << "  Esc                back, cancel, quit from the menu\n"
        << "  Ctrl+C             quit immediately\n\n"
        << "Platforms: ";
    size_t n = 0;
    const sniper::PlatformSpec* specs = sniper::all_platforms(&n);
    for (size_t i = 0; i < n; ++i) {
        if (i) std::cout << ", ";
        std::cout << specs[i].id;
    }
    std::cout << "\n\nConfig: config.json next to ice.exe (see config.example.json).\n"
              << "watch_interval_ms sets how often each listed name is re-checked (60000 = 1 min).\n"
              << "Proxies screen (menu -> Proxies): F fetches and checks public lists, T toggles the pool.\n";
}

} // namespace

int main(int argc, char** argv) {
    // Diagnostics for the build check: prints what the hardening sees, then exits.
    if (std::getenv("ICE_HARDEN_REPORT")) {
        const auto r = ice::harden::probe_environment();
        std::fprintf(stderr, "harden: debugger=%d vm=%d reason=%s\n",
                     r.debugger ? 1 : 0, r.vm ? 1 : 0, r.vm_reason.c_str());
        return 0;
    }

    // Debugger and VM checks run before anything else touches the network.
    ice::harden::run_startup_checks();

    std::string mode = "tui";
    std::string cfg_path = "config.json";
    std::string keys;
    int frames = 0;
    int frame_ms = 0;
    bool have_script = false;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "-h" || a == "--help") {
            print_help();
            return 0;
        }
        if (a == "run") {
            mode = "run";
            continue;
        }
        if ((a == "-c" || a == "--config") && i + 1 < argc) {
            cfg_path = argv[++i];
            continue;
        }
        if (a == "--keys" && i + 1 < argc) {
            keys = argv[++i];
            have_script = true;
            continue;
        }
        if (a == "--frame-ms" && i + 1 < argc) {
            frame_ms = std::atoi(argv[++i]);
            continue;
        }
        if (a == "--frames" && i + 1 < argc) {
            frames = std::atoi(argv[++i]);
            continue;
        }
        if (!a.empty() && a[0] != '-') cfg_path = a;
    }

    sniper::Config cfg;
    std::string err;
    const bool loaded = sniper::load_config(cfg_path, &cfg, &err);
    if (loaded) sniper::proxy_pool_set(cfg.proxies, cfg.use_proxies);

    if (mode == "run") {
        if (!loaded) {
            std::cerr << "config: " << err << "\n";
            return 2;
        }
        return run_headless(cfg);
    }

    // Piped stdin gets the headless runner instead of escape codes.
    if (!have_script) {
#ifdef _WIN32
        const bool tty = _isatty(_fileno(stdin)) != 0 && _isatty(_fileno(stdout)) != 0;
#else
        const bool tty = isatty(STDIN_FILENO) != 0;
#endif
        std::string why;
        if (!tty) why = "stdin/stdout is not a console";
        else if (!ice::console_ready(&why)) { /* why already set */ }

        if (!why.empty()) {
            std::cerr << "ice: " << why << "\n";
            if (loaded) {
                std::cerr << "ice: continuing without the ui\n";
                return run_headless(cfg);
            }
            return 3;
        }
    }

    ice::App app(std::move(cfg), cfg_path);
    if (!have_script) {
        app.screens().push(ice::make_boot_screen(app));
    } else {
        // The harness skips the boot animation; the first-run screen is always
        // what a real launch reaches first.
        app.screens().push(ice::make_first_run_screen(app));
    }
    if (have_script) {
        // Script keys: ~ Enter, backtick Esc, uppercase WASD arrows, ^ makes the
        // next key literal (msys shells mangle backslashes in argv), arrows as bytes 1..4.
        std::string cooked;
        for (size_t i = 0; i < keys.size(); ++i) {
            const char c = keys[i];
            if (c == '^' && i + 1 < keys.size()) { cooked += keys[++i]; continue; }
            switch (c) {
                case '~': cooked += '\n'; break;
                case '`': cooked += char(27); break;
                case 'W': cooked += char(1); break;
                case 'S': cooked += char(2); break;
                case 'A': cooked += char(3); break;
                case 'D': cooked += char(4); break;
                default: cooked += c; break;
            }
        }
        ice::App::Script sc;
        sc.keys = cooked;
        sc.frames = frames;
        sc.frame_ms = frame_ms;
        app.set_script(std::move(sc));
    }
    return app.run();
}
