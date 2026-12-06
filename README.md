# Nucleus-Redirector

Nucleus-Redirector is an ASI plugin for [Nucleus Co-op](https://github.com/SplitScreen-Me/splitscreenme-nucleus) or standalone use that redirects a game's domains, IP addresses, and ports to a local or custom server using a simple text file.

Based on [Luxon-Helper](https://github.com/birdenly/Luxon-Helper).

If you want to give a thanks: https://ko-fi.com/birden. No perks or help will be given to this, Ko-fi is actually for different non-AI projects I do.

---

## What It Does

- **Domain & IP Redirection:** Redirects game connections from official domains or IPv4 addresses to your local machine or a custom server.
- **Port Remapping:** Lets you forward all ports for a host or redirect only a specific port.
- **Wildcard Support:** Supports wildcard rules like `*.photonengine.com|$LAN_IP` to match any subdomain.
- **Automatic Local IP:** Use `$LAN_IP` (or `$LOCAL_IP`) as the target to automatically fill in your PC's active LAN IP address.
- **Simple Rules File & Validation:** Reads rules from `NucleusRedirector.txt` next to the `.asi` and shows a pop-up if the file is missing or has a typo.
- **Clean Logs:** Creates a fresh `NucleusRedirector.log` on every launch and logs each redirected address once.

---

## How to Use

1. Download `Nucleus-Redirector.zip` from the [Releases](../../releases) page.
2. Pick the `.asi` file that matches your game:
   - 64-bit games: `x64\NucleusRedirector.asi`
   - 32-bit games: `x86\NucleusRedirector.asi`
3. Copy `NucleusRedirector.asi` and `NucleusRedirector.txt` into the game's folder (next to the `.exe`).
4. Install [Ultimate ASI Loader](https://github.com/ThirteenAG/Ultimate-ASI-Loader) in the same folder, renamed to a DLL the game loads (for example `dinput8.dll`, `dsound.dll`, or `winmm.dll`).
5. Add your redirection rules to `NucleusRedirector.txt`.

---

## Configuration (`NucleusRedirector.txt`)

Put one rule per line using `source[:port]|target[:port]` with no spaces or comments:

```txt
google.com|127.0.0.1
ns.photonengine.com|$LAN_IP
*.photonengine.io|$LAN_IP
185.12.34.56|127.0.0.1
api.mygame.com|127.0.0.1:8080
api.mygame.com:443|127.0.0.1:8443
185.12.34.56:7777|127.0.0.1:7778
```

| Rule Format | What it does |
|---|---|
| `host\|target` | Redirects all connections for `host` to `target` using the same port. |
| `host\|target:8080` | Redirects all connections for `host` to `target` on port `8080`. |
| `host:443\|target:8443` | Redirects only port `443` on `host` to `target:8443` (other ports are untouched). |
| `*.domain.com\|target` | Redirects any subdomain under `domain.com` to `target`. |
| `$LAN_IP` / `$LOCAL_IP` | Automatically uses this PC's active LAN IPv4 address. |

---

## Building from Source

Requires Windows and Visual Studio 2019/2022 with C++ Desktop Development tools.

```cmd
build.bat
```

Outputs `bin\x64\NucleusRedirector.asi` and `bin\x86\NucleusRedirector.asi`.

---

## License

Licensed under the [GNU General Public License v3.0](LICENSE). Third-party libraries under `third_party/` keep their original licenses.
