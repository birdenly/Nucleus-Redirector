# Nucleus-Redirector

**Nucleus-Redirector** is a generic ASI plugin to redirect domains, IPv4 addresses, and ports to local or remote servers via a simple text configuration file. Based on [Luxon-Helper](https://github.com/birdenly/Luxon-Helper), this project was created to provide a general-purpose, drag-and-drop network redirection solution for [Nucleus Co-op](https://github.com/SplitScreen-Me/splitscreenme-nucleus).

---

## Features

- **DNS Redirection:** Intercepts Winsock name resolution APIs (`GetAddrInfoW`, `getaddrinfo`, `GetAddrInfoExW`, `GetAddrInfoExA`, `gethostbyname`) via **MinHook**.
- **IP & Port Redirection:** Intercepts Winsock socket APIs (`connect`, `WSAConnect`, `sendto`, `WSASendTo`) to support direct IPv4 rules, IPv4-mapped IPv6 sockets, and optional port remapping.
- **Simple `.txt` Configuration:** Reads `NucleusRedirector.txt` from the same folder as the `.asi` plugin using strict `source[:port]|target[:port]` rules. Shows an error pop-up if the file is missing or has any syntax error.
- **Wildcard Subdomains:** Supports wildcard rules like `*.photonengine.com|$LAN_IP`.
- **Automatic LAN IP Token:** Use `$LAN_IP` (or `$LOCAL_IP`) as a target to automatically detect your active network adapter with a gateway.
- **Secondary Process Filtering:** Automatically ignores crash reporter executables (`UnityCrashHandler*.exe`, `CrashReport*.exe`) to avoid redundant hooks and log spam.
- **Clean Per-Run Logging:** Recreates `NucleusRedirector.log` on every launch and logs each successful redirection once (no duplicate spam).

---

## Installation

1. Download the files at [releases](https://github.com/birdenly/Nucleus-Redirector/releases/tag/latest). Select the binary matching your game's architecture:
   - 64-bit games: `x64\NucleusRedirector.asi`
   - 32-bit games: `x86\NucleusRedirector.asi`
2. Place `NucleusRedirector.asi` and `NucleusRedirector.txt` alongside the main `.exe`.
3. Install [Ultimate ASI Loader](https://github.com/ThirteenAG/Ultimate-ASI-Loader):
   - Place the ASI Loader DLL in the same folder, renamed to a DLL loaded by the game (e.g. `dinput8.dll`, `dsound.dll`, etc.).
   - Avoid `winhttp.dll` (BepInEx/Doorstop) or `version.dll` (MelonLoader) if using those mod loaders.

---

## Configuration (`NucleusRedirector.txt`)

Each non-empty line must follow `source[:port]|target[:port]` with no spaces or comments:

```txt
google.com|127.0.0.1
ns.photonengine.com|$LAN_IP
*.photonengine.io|$LAN_IP
185.12.34.56|127.0.0.1
api.mygame.com|127.0.0.1:8080
api.mygame.com:443|127.0.0.1:8443
185.12.34.56:7777|127.0.0.1:7778
```

| Pattern | Behavior |
|---|---|
| `host\|target` | Redirects all ports for `host` to `target`, preserving the original port. |
| `host\|target:8080` | Redirects all ports for `host` to `target:8080`. |
| `host:443\|target:8443` | Redirects only port `443` on `host` to `target:8443`; other ports pass through unchanged. |
| `*.domain.com\|target` | Redirects any subdomain of `domain.com` to `target`. |
| `$LAN_IP` / `$LOCAL_IP` | Resolves automatically to this PC's active LAN IPv4 address. |

---

## Building from Source

Prerequisites:
- Windows with Visual Studio 2019/2022/vNext (with C++ Desktop Development tools installed).

To build both `x64` and `x86` binaries:
```cmd
build.bat
```
Output binaries are generated in `bin\x64\NucleusRedirector.asi` and `bin\x86\NucleusRedirector.asi`.
