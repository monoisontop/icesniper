# ICE username sniper

Terminal app that checks Minecraft-style usernames on Discord and reports the
ones that are free. It can claim a free name when you give it a Discord token,
or just watch and post a webhook alert.

## Build

Needs CMake, Ninja and llvm-mingw (the paths below are this machine's):

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_C_COMPILER=D:/Development/tools/llvm-mingw/bin/clang.exe \
  -DCMAKE_CXX_COMPILER=D:/Development/tools/llvm-mingw/bin/clang++.exe \
  -DCMAKE_FIND_ROOT_PATH="D:/Development/tools/libcurl-mingw;D:/Development/tools/zlib-mingw" \
  -DCMAKE_PREFIX_PATH="D:/Development/tools/libcurl-mingw;D:/Development/tools/zlib-mingw" \
  -DCMAKE_SYSTEM_PREFIX_PATH=""
PATH="D:/Development/tools/llvm-mingw/bin:$PATH" cmake --build build --parallel
```

The binary is `build/ice.exe`. Run it from that folder so it finds `config.json`.

## First launch

The first screen asks for a Discord token, a webhook, or neither:

- **Token** — lets the app claim a free name. Stored in `config.json`.
- **Webhook** — posts a Discord message when a name is free or claimed.
- **Skip** — watch only, no alerts.

Both fields are shown as `**********` with a character count, so you can see that
a paste landed without putting the secret on screen.

## Pasting

Paste works in every text field: `Ctrl+V`, `Ctrl+Shift+V` and `Shift+Insert` read
the Windows clipboard directly. Wrapping quotes, `Bearer `, `token:` and
zero-width characters are stripped, so a copy from Discord pastes clean.

## Names & platforms

`Names & platforms` edits a fixed list of names and picks the platforms to probe.

## Combo names (2, 3, 5 letters, ...)

`Combo names` builds names instead of listing them:

| Field | Meaning |
|---|---|
| enable | turn the combo stream on |
| min length | shortest name (2 gives `aa`, `ab`, ...) |
| max length | longest name; equal to min gives one length only |
| charset | characters to combine, default `a-z 0-9 _` |
| prefix / suffix | text around every generated name |
| how many | names to check this run, `0` = the whole space (endless on big lengths) |
| start at | skip this many names to resume an interrupted run |

`A/D` adjusts, `Enter` edits, `PgUp/PgDn` scrolls the preview, `R` starts the run.
The preview shows the total and the first names of the stream.

A 2-letter run over the default charset is 1369 names, 3-letter is 50653,
4-letter is 1.8M — set `how many` to cap a run.

## Running

List mode re-checks every `(platform, name)` pair every `watch_interval_ms`
(default `60000`, one minute per name) and keeps going until you stop it.
Combo mode has no fixed interval: it walks the name stream and the platform's
rate gate decides the pace from the server's rate-limit headers, backing off
on a 429 automatically. `ice run` does the same headlessly.

While names are being checked, the left box collects hits (free names in white,
claimed names in green) and the right box shows the log.

| Key | Action |
|---|---|
| `Space` | pause / resume |
| `W` `S` | scroll the hits list one row |
| `PgUp` `PgDn` / `K` `J` | scroll the hits list five rows |
| `Home` | jump to the newest hit |
| `Esc` / `Q` | stop and exit |

The header shows progress (`combo 812/1369` or `24 targets, every 60s`) and
switches to `done` when the stream is exhausted.

## Settings

Interval, claim attempts, retry delay, token, webhook, NTP sync, a scheduled
drop time and the proxy pool switch. Token and webhook are masked with
`**********`; the right pane shows how many characters are stored. The interval
field is `watch_interval_ms`: `A/D` steps it by 5 seconds, `Enter` takes any
value from 250 ms to 24 h.

## Proxies

`Proxies` in the menu manages the public proxy pool:

| Key | Action |
|---|---|
| `F` | download the public proxy lists, test every entry, keep the live ones |
| `C` | re-check the current pool |
| `T` | toggle the pool on / off |
| `X` | clear the pool |
| `W` `S` / `PgUp` `PgDn` | scroll the checked list |
| `Esc` | back |

The pool is stored in `config.json` (`proxies`, `use_proxies`). With the pool
on, every HTTP request takes the next live proxy round-robin. A 429 or a
transport failure marks that proxy bad and (for a 429) retries the request at
once on the next proxy. If the pool is loaded but off, the first 429 turns it
on; with no pool at all ICE backs off and resumes on its own. A proxy is
checked with a plain `http://api.ipify.org/` GET, so Google-style HTTPS-only
proxies are filtered out; the lists change constantly, fetch again when the
pool thins out.

## Guide

`Guide` in the menu is the same walkthrough in-app: one scrollable page from
adding names through token, pace, proxies, start watching and `ice run`.

## Config file

`config.json` next to the binary (`ice -c other.json` picks another one).
`config.example.json` is a starting point. Numeric fields are clamped on load
(`probe_timeout_ms` 250..60000, `watch_interval_ms` 250..86400000,
`claim_attempts` 1..100, `claim_retry_ms` 0..60000) and the file is written
atomically through a temp file. The combo block looks like this:

```json
"combo": {
  "charset": "abcdefghijklmnopqrstuvwxyz0123456789_",
  "enabled": true,
  "len_max": 3,
  "len_min": 2,
  "limit": 500,
  "offset": 0,
  "prefix": "",
  "suffix": ""
}
```
