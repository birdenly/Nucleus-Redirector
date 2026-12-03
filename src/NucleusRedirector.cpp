// Nucleus-Redirector
// Generic ASI plugin that redirects domains, IPv4 addresses, and ports
// according to rules defined in NucleusRedirector.txt.
//
// Rule syntax (one per line in NucleusRedirector.txt):
//   source[:port]|target[:port]
//
// Examples:
//   ns.photonengine.com|$LAN_IP
//   *.photonengine.com|$LAN_IP
//   google.com|127.0.0.1
//   185.12.34.56|127.0.0.1
//   api.mygame.com|127.0.0.1:8080
//   api.mygame.com:443|127.0.0.1:8443
//   185.12.34.56:7777|127.0.0.1:7778

#define WIN32_LEAN_AND_MEAN
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <string>
#include <vector>
#include <unordered_map>
#include <cstdio>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <algorithm>
#include <cctype>

#include "MinHook.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

static const DWORD kConfigWaitMs = 15000;

// Synthetic loopback subnet 127.254.x.y used for port-aware domain rules
// so socket hooks (connect/WSAConnect/sendto/WSASendTo) can recover the
// original hostname without colliding with real 127.0.0.1 traffic.
static const uint8_t kSynthOctet0 = 127;
static const uint8_t kSynthOctet1 = 254;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

struct RedirectRule
{
    std::string    srcHost;       // lowercase, no trailing dot (or suffix ".domain.com" if wildcard)
    bool           isWildcard = false;
    bool           isIp       = false;
    uint32_t       srcAddr    = 0; // network byte order (if isIp)
    uint16_t       srcPort    = 0; // host byte order; 0 = any port

    std::string    dstRaw;        // raw target string before resolution
    std::string    dstIp;         // resolved IPv4 string
    uint32_t       dstAddr    = 0; // network byte order
    uint16_t       dstPort    = 0; // host byte order; 0 = keep original port
};

struct SynthEntry
{
    std::string hostname;         // lowercase, no trailing dot
    uint32_t    realAddr = 0;     // lazily resolved real IPv4 (network byte order)
    bool        realResolved = false;
};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

static HMODULE      g_module = nullptr;
static std::wstring g_asiDir;
static std::wstring g_configPath;
static std::wstring g_logPath;

static HANDLE                    g_configReady = nullptr;
static std::vector<RedirectRule> g_rules;

static SRWLOCK                                g_synthLock = SRWLOCK_INIT;
static std::unordered_map<std::string, uint32_t> g_hostToSynth; // hostname -> net-order IPv4
static std::unordered_map<uint32_t, SynthEntry>  g_synthToHost; // net-order IPv4 -> SynthEntry
static uint16_t                                  g_nextSynthId = 1; // 1..65534

// Originals - DNS
typedef INT (WSAAPI* GetAddrInfoW_t)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
typedef INT (WSAAPI* getaddrinfo_t)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
typedef INT (WSAAPI* GetAddrInfoExW_t)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW*,
                                       struct timeval*, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
typedef INT (WSAAPI* GetAddrInfoExA_t)(PCSTR, PCSTR, DWORD, LPGUID, const ADDRINFOEXA*, PADDRINFOEXA*,
                                       struct timeval*, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
typedef hostent* (WSAAPI* gethostbyname_t)(const char*);

// Originals - Sockets
typedef int (WSAAPI* connect_t)(SOCKET, const sockaddr*, int);
typedef int (WSAAPI* WSAConnect_t)(SOCKET, const sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef int (WSAAPI* sendto_t)(SOCKET, const char*, int, int, const sockaddr*, int);
typedef int (WSAAPI* WSASendTo_t)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int,
                                  LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);

static GetAddrInfoW_t   o_GetAddrInfoW   = nullptr;
static getaddrinfo_t    o_getaddrinfo    = nullptr;
static GetAddrInfoExW_t o_GetAddrInfoExW = nullptr;
static GetAddrInfoExA_t o_GetAddrInfoExA = nullptr;
static gethostbyname_t  o_gethostbyname  = nullptr;

static connect_t        o_connect        = nullptr;
static WSAConnect_t     o_WSAConnect     = nullptr;
static sendto_t         o_sendto         = nullptr;
static WSASendTo_t      o_WSASendTo      = nullptr;

// ---------------------------------------------------------------------------
// Utils
// ---------------------------------------------------------------------------

static std::string Narrow(const std::wstring& w)
{
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring Widen(const std::string& s)
{
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

static std::wstring DirOf(const std::wstring& path)
{
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? L"." : path.substr(0, p);
}

static std::wstring FileNameOf(const std::wstring& path)
{
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? path : path.substr(p + 1);
}

static std::string Trim(const std::string& s)
{
    size_t start = 0;
    while (start < s.size() && std::isspace((unsigned char)s[start])) ++start;
    size_t end = s.size();
    while (end > start && std::isspace((unsigned char)s[end - 1])) --end;
    return s.substr(start, end - start);
}

static std::string ToLower(std::string s)
{
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

static std::string NormalizeHost(const char* name)
{
    if (!name) return {};
    std::string s = ToLower(Trim(name));
    while (!s.empty() && s.back() == '.') s.pop_back(); // FQDN trailing dot
    return s;
}

static bool ParseIPv4(const std::string& s, uint32_t& outNetOrder)
{
    in_addr a = {};
    if (inet_pton(AF_INET, s.c_str(), &a) == 1)
    {
        outNetOrder = a.S_un.S_addr;
        return true;
    }
    return false;
}

static std::string FormatIPv4(uint32_t netOrder)
{
    in_addr a = {};
    a.S_un.S_addr = netOrder;
    char buf[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &a, buf, sizeof(buf));
    return buf;
}

static bool ParseHostPort(const std::string& input, std::string& outHost, uint16_t& outPort)
{
    outPort = 0;
    std::string s = Trim(input);
    if (s.empty()) return false;

    size_t colon = s.rfind(':');
    if (colon != std::string::npos)
    {
        std::string portStr = Trim(s.substr(colon + 1));
        if (portStr.empty()) return false;
        unsigned long val = 0;
        for (char c : portStr)
        {
            if (!std::isdigit((unsigned char)c)) return false;
            val = val * 10 + (unsigned long)(c - '0');
            if (val > 65535) return false;
        }
        if (val == 0) return false;
        outPort = (uint16_t)val;
        outHost = Trim(s.substr(0, colon));
    }
    else
    {
        outHost = s;
    }

    while (!outHost.empty() && outHost.back() == '.') outHost.pop_back();
    return !outHost.empty();
}

static void Log(const char* fmt, ...)
{
    char msg[2048];
    va_list va;
    va_start(va, fmt);
    vsnprintf(msg, sizeof(msg), fmt, va);
    va_end(va);

    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[2300];
    int len = snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d] %s\r\n",
                       st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
    if (len <= 0) return;

    HANDLE h = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, line, (DWORD)strlen(line), &written, nullptr);
    CloseHandle(h);
}

static void EnsureConfigReady()
{
    if (g_configReady)
        WaitForSingleObject(g_configReady, kConfigWaitMs);
}

// ---------------------------------------------------------------------------
// Local LAN IP Discovery
// ---------------------------------------------------------------------------

static std::string GetLocalLanIp()
{
    ULONG size = 16 * 1024;
    std::vector<BYTE> buf(size);
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG r = GetAdaptersAddresses(AF_INET, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buf.data(), &size);
    if (r == ERROR_BUFFER_OVERFLOW)
    {
        buf.resize(size);
        r = GetAdaptersAddresses(AF_INET, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buf.data(), &size);
    }
    if (r != NO_ERROR) return {};

    std::string withGateway, anyIp;
    for (auto* a = (PIP_ADAPTER_ADDRESSES)buf.data(); a; a = a->Next)
    {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next)
        {
            auto* sin = (sockaddr_in*)u->Address.lpSockaddr;
            if (sin->sin_family != AF_INET) continue;
            char ip[INET_ADDRSTRLEN] = {};
            inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
            if (strncmp(ip, "127.", 4) == 0 || strncmp(ip, "169.254.", 8) == 0) continue;

            Log("Adapter: %s -> %s%s", Narrow(a->FriendlyName).c_str(), ip, a->FirstGatewayAddress ? " (gateway)" : "");
            if (a->FirstGatewayAddress && withGateway.empty()) withGateway = ip;
            if (anyIp.empty()) anyIp = ip;
        }
    }
    return !withGateway.empty() ? withGateway : anyIp;
}

static bool ResolveHostToIPv4(const std::string& host, uint32_t& outNetOrder, std::string& outIpStr)
{
    if (ParseIPv4(host, outNetOrder))
    {
        outIpStr = host;
        return true;
    }
    if (!o_getaddrinfo) return false;

    ADDRINFOA h = {};
    h.ai_family = AF_INET;
    PADDRINFOA res = nullptr;
    if (o_getaddrinfo(host.c_str(), nullptr, &h, &res) == 0 && res)
    {
        auto* sin = (sockaddr_in*)res->ai_addr;
        outNetOrder = sin->sin_addr.S_un.S_addr;
        outIpStr = FormatIPv4(outNetOrder);
        freeaddrinfo(res);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Config Loader (NucleusRedirector.txt)
// ---------------------------------------------------------------------------

static void LoadConfig()
{
    HANDLE h = CreateFileW(g_configPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
    {
        Log("Config not found: %s (redirection disabled)", Narrow(g_configPath).c_str());
        return;
    }

    LARGE_INTEGER liSize = {};
    GetFileSizeEx(h, &liSize);
    if (liSize.QuadPart <= 0 || liSize.QuadPart > 10 * 1024 * 1024)
    {
        CloseHandle(h);
        Log("Config is empty or too large: %s", Narrow(g_configPath).c_str());
        return;
    }

    std::string content((size_t)liSize.QuadPart, '\0');
    DWORD bytesRead = 0;
    ReadFile(h, &content[0], (DWORD)content.size(), &bytesRead, nullptr);
    CloseHandle(h);
    content.resize(bytesRead);

    // Strip UTF-8 BOM if present
    if (content.size() >= 3 &&
        (unsigned char)content[0] == 0xEF &&
        (unsigned char)content[1] == 0xBB &&
        (unsigned char)content[2] == 0xBF)
    {
        content.erase(0, 3);
    }

    std::string cachedLanIp;
    bool lanIpChecked = false;

    size_t pos = 0;
    int lineNum = 0;
    while (pos <= content.size())
    {
        size_t nl = content.find('\n', pos);
        std::string line = (nl == std::string::npos) ? content.substr(pos) : content.substr(pos, nl - pos);
        pos = (nl == std::string::npos) ? content.size() + 1 : nl + 1;
        ++lineNum;

        // Strip comments starting with '#'
        size_t hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);

        line = Trim(line);
        if (line.empty()) continue;

        size_t sep = line.find('|');
        if (sep == std::string::npos)
        {
            Log("Line %d ignored (missing '|'): %s", lineNum, line.c_str());
            continue;
        }

        std::string left = Trim(line.substr(0, sep));
        // Tolerate accidental double pipe (e.g. IP2||127.0.0.1)
        size_t rightStart = sep + 1;
        while (rightStart < line.size() && line[rightStart] == '|') ++rightStart;
        std::string right = Trim(line.substr(rightStart));

        RedirectRule rule;
        std::string srcHostRaw;
        if (!ParseHostPort(left, srcHostRaw, rule.srcPort))
        {
            Log("Line %d ignored (invalid source): %s", lineNum, left.c_str());
            continue;
        }

        std::string dstHostRaw;
        if (!ParseHostPort(right, dstHostRaw, rule.dstPort))
        {
            Log("Line %d ignored (invalid target): %s", lineNum, right.c_str());
            continue;
        }

        // Source classification
        uint32_t srcAddr = 0;
        if (ParseIPv4(srcHostRaw, srcAddr))
        {
            rule.isIp = true;
            rule.srcAddr = srcAddr;
            rule.srcHost = FormatIPv4(srcAddr);
        }
        else
        {
            std::string lower = ToLower(srcHostRaw);
            if (lower.size() > 2 && lower[0] == '*' && lower[1] == '.')
            {
                rule.isWildcard = true;
                rule.srcHost = lower.substr(1); // keeps leading '.', e.g. ".photonengine.com"
            }
            else
            {
                rule.srcHost = lower;
            }
        }

        // Target resolution ($LAN_IP / $LOCAL_IP / IPv4 / hostname)
        rule.dstRaw = dstHostRaw;
        std::string dstTarget = dstHostRaw;
        if (_stricmp(dstTarget.c_str(), "$LAN_IP") == 0 ||
            _stricmp(dstTarget.c_str(), "$LOCAL_IP") == 0)
        {
            if (!lanIpChecked)
            {
                cachedLanIp = GetLocalLanIp();
                lanIpChecked = true;
                if (cachedLanIp.empty())
                    Log("Warning: $LAN_IP requested but no active LAN IPv4 adapter was found");
            }
            dstTarget = cachedLanIp;
        }

        if (dstTarget.empty() || !ResolveHostToIPv4(dstTarget, rule.dstAddr, rule.dstIp))
        {
            Log("Line %d ignored (could not resolve target '%s')", lineNum, dstHostRaw.c_str());
            continue;
        }

        g_rules.push_back(rule);
        Log("Rule #%zu: %s%s%s -> %s%s%s",
            g_rules.size(),
            rule.isWildcard ? "*" : "",
            rule.srcHost.c_str(),
            rule.srcPort ? (":" + std::to_string(rule.srcPort)).c_str() : "",
            rule.dstIp.c_str(),
            rule.dstPort ? (":" + std::to_string(rule.dstPort)).c_str() : "",
            rule.isIp ? " [IP]" : (rule.isWildcard ? " [WILDCARD]" : " [DOMAIN]"));
    }

    Log("Loaded %zu redirect rule(s) from %s", g_rules.size(), Narrow(g_configPath).c_str());
}

// ---------------------------------------------------------------------------
// Rule Matching & Synthetic Loopback Mapping
// ---------------------------------------------------------------------------

static bool DomainRuleMatchesHost(const RedirectRule& r, const std::string& hostLower)
{
    if (r.isIp) return false;
    if (!r.isWildcard) return hostLower == r.srcHost;

    // Wildcard "*.example.com" stored as ".example.com"
    // Matches "sub.example.com" and "a.b.example.com"
    if (hostLower.size() <= r.srcHost.size()) return false;
    return hostLower.compare(hostLower.size() - r.srcHost.size(), r.srcHost.size(), r.srcHost) == 0;
}

static bool IsSynthAddr(uint32_t netOrder)
{
    const uint8_t* b = reinterpret_cast<const uint8_t*>(&netOrder);
    return b[0] == kSynthOctet0 && b[1] == kSynthOctet1;
}

static uint32_t GetOrCreateSynthAddr(const std::string& hostLower)
{
    AcquireSRWLockExclusive(&g_synthLock);
    auto it = g_hostToSynth.find(hostLower);
    if (it != g_hostToSynth.end())
    {
        uint32_t addr = it->second;
        ReleaseSRWLockExclusive(&g_synthLock);
        return addr;
    }

    uint16_t id = g_nextSynthId++;
    if (g_nextSynthId == 0 || g_nextSynthId == 65535) g_nextSynthId = 1;

    uint8_t bytes[4] = {
        kSynthOctet0,
        kSynthOctet1,
        (uint8_t)((id >> 8) & 0xFF),
        (uint8_t)(id & 0xFF)
    };
    uint32_t addr = 0;
    memcpy(&addr, bytes, 4);

    g_hostToSynth[hostLower] = addr;
    g_synthToHost[addr] = SynthEntry{ hostLower, 0, false };
    ReleaseSRWLockExclusive(&g_synthLock);
    return addr;
}

// Returns true if the hostname should be redirected at DNS level.
// outIp receives either the direct target IP (for simple portless rules)
// or a synthetic 127.254.x.y IP (when port matching/rewriting is needed in socket hooks).
static bool MatchDnsHost(const std::string& hostLower, std::string& outIp, bool& outIsSynth)
{
    if (hostLower.empty()) return false;
    EnsureConfigReady();
    if (g_rules.empty()) return false;

    const RedirectRule* simpleMatch = nullptr;
    bool needsSocketRewrite = false;

    for (const auto& r : g_rules)
    {
        if (!DomainRuleMatchesHost(r, hostLower)) continue;
        if (r.srcPort != 0 || r.dstPort != 0)
        {
            needsSocketRewrite = true;
            break;
        }
        if (!simpleMatch) simpleMatch = &r;
    }

    if (needsSocketRewrite)
    {
        uint32_t synth = GetOrCreateSynthAddr(hostLower);
        outIp = FormatIPv4(synth);
        outIsSynth = true;
        return true;
    }

    if (simpleMatch)
    {
        outIp = simpleMatch->dstIp;
        outIsSynth = false;
        return true;
    }

    return false;
}

static const RedirectRule* FindBestDomainRule(const std::string& hostLower, uint16_t portHostOrder)
{
    const RedirectRule* fallback = nullptr;
    for (const auto& r : g_rules)
    {
        if (!DomainRuleMatchesHost(r, hostLower)) continue;
        if (r.srcPort != 0)
        {
            if (r.srcPort == portHostOrder) return &r;
        }
        else if (!fallback)
        {
            fallback = &r;
        }
    }
    return fallback;
}

static const RedirectRule* FindBestIpRule(uint32_t addrNetOrder, uint16_t portHostOrder)
{
    const RedirectRule* fallback = nullptr;
    for (const auto& r : g_rules)
    {
        if (!r.isIp || r.srcAddr != addrNetOrder) continue;
        if (r.srcPort != 0)
        {
            if (r.srcPort == portHostOrder) return &r;
        }
        else if (!fallback)
        {
            fallback = &r;
        }
    }
    return fallback;
}

// Rewrites IPv4 (AF_INET) or IPv4-mapped IPv6 (AF_INET6 ::ffff:a.b.c.d) sockaddr if a rule matches.
// Returns true if outStorage was populated with a rewritten address.
static bool RewriteSockAddr(const char* apiName, const sockaddr* name, int namelen,
                            sockaddr_storage& outStorage, int& outLen)
{
    if (!name || namelen < (int)sizeof(sockaddr_in)) return false;
    EnsureConfigReady();
    if (g_rules.empty()) return false;

    bool isMappedV6 = false;
    uint32_t origAddr = 0;
    uint16_t origPort = 0;

    if (name->sa_family == AF_INET)
    {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(name);
        origAddr = sin->sin_addr.S_un.S_addr;
        origPort = ntohs(sin->sin_port);
    }
    else if (name->sa_family == AF_INET6 && namelen >= (int)sizeof(sockaddr_in6))
    {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(name);
        const uint8_t* b = sin6->sin6_addr.u.Byte;
        static const uint8_t kV4MappedPrefix[12] = { 0,0,0,0,0,0,0,0,0,0,0xFF,0xFF };
        if (memcmp(b, kV4MappedPrefix, 12) != 0) return false;
        isMappedV6 = true;
        memcpy(&origAddr, b + 12, 4);
        origPort = ntohs(sin6->sin6_port);
    }
    else
    {
        return false;
    }

    uint32_t newAddr = 0;
    uint16_t newPort = origPort;
    bool shouldRewrite = false;
    std::string logFrom;

    if (IsSynthAddr(origAddr))
    {
        std::string host;
        bool hasReal = false;
        uint32_t realAddr = 0;

        AcquireSRWLockShared(&g_synthLock);
        auto it = g_synthToHost.find(origAddr);
        if (it != g_synthToHost.end())
        {
            host = it->second.hostname;
            hasReal = it->second.realResolved;
            realAddr = it->second.realAddr;
        }
        ReleaseSRWLockShared(&g_synthLock);

        if (!host.empty())
        {
            const RedirectRule* rule = FindBestDomainRule(host, origPort);
            if (rule)
            {
                newAddr = rule->dstAddr;
                newPort = rule->dstPort ? rule->dstPort : origPort;
                shouldRewrite = true;
                logFrom = host + ":" + std::to_string(origPort);
            }
            else
            {
                // Port-specific rule didn't match this port -> pass through to real IP
                if (!hasReal)
                {
                    std::string tmpIp;
                    if (ResolveHostToIPv4(host, realAddr, tmpIp))
                    {
                        AcquireSRWLockExclusive(&g_synthLock);
                        auto it2 = g_synthToHost.find(origAddr);
                        if (it2 != g_synthToHost.end())
                        {
                            it2->second.realAddr = realAddr;
                            it2->second.realResolved = true;
                        }
                        ReleaseSRWLockExclusive(&g_synthLock);
                        hasReal = true;
                    }
                }
                if (hasReal)
                {
                    newAddr = realAddr;
                    newPort = origPort;
                    shouldRewrite = true;
                    logFrom = host + ":" + std::to_string(origPort) + " (passthrough)";
                }
            }
        }
    }
    else
    {
        const RedirectRule* rule = FindBestIpRule(origAddr, origPort);
        if (rule)
        {
            newAddr = rule->dstAddr;
            newPort = rule->dstPort ? rule->dstPort : origPort;
            shouldRewrite = true;
            logFrom = FormatIPv4(origAddr) + ":" + std::to_string(origPort);
        }
    }

    if (!shouldRewrite) return false;

    memset(&outStorage, 0, sizeof(outStorage));
    if (!isMappedV6)
    {
        memcpy(&outStorage, name, sizeof(sockaddr_in));
        auto* sin = reinterpret_cast<sockaddr_in*>(&outStorage);
        sin->sin_addr.S_un.S_addr = newAddr;
        sin->sin_port = htons(newPort);
        outLen = sizeof(sockaddr_in);
    }
    else
    {
        memcpy(&outStorage, name, sizeof(sockaddr_in6));
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&outStorage);
        memcpy(sin6->sin6_addr.u.Byte + 12, &newAddr, 4);
        sin6->sin6_port = htons(newPort);
        outLen = sizeof(sockaddr_in6);
    }

    Log("[%s] %s -> %s:%u", apiName, logFrom.c_str(), FormatIPv4(newAddr).c_str(), (unsigned)newPort);
    return true;
}

// ---------------------------------------------------------------------------
// DNS Hooks
// ---------------------------------------------------------------------------

static INT WSAAPI Hk_GetAddrInfoW(PCWSTR node, PCWSTR svc, const ADDRINFOW* hints, PADDRINFOW* res)
{
    if (node)
    {
        std::string host = NormalizeHost(Narrow(node).c_str());
        std::string targetIp;
        bool isSynth = false;
        if (MatchDnsHost(host, targetIp, isSynth))
        {
            ADDRINFOW h = {};
            if (hints) { h.ai_flags = hints->ai_flags; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
            h.ai_family = AF_INET;
            Log("[GetAddrInfoW] %s -> %s%s", host.c_str(), targetIp.c_str(), isSynth ? " (port-aware)" : "");
            std::wstring wip = Widen(targetIp);
            return o_GetAddrInfoW(wip.c_str(), svc, &h, res);
        }
    }
    return o_GetAddrInfoW(node, svc, hints, res);
}

static INT WSAAPI Hk_getaddrinfo(PCSTR node, PCSTR svc, const ADDRINFOA* hints, PADDRINFOA* res)
{
    if (node)
    {
        std::string host = NormalizeHost(node);
        std::string targetIp;
        bool isSynth = false;
        if (MatchDnsHost(host, targetIp, isSynth))
        {
            ADDRINFOA h = {};
            if (hints) { h.ai_flags = hints->ai_flags; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
            h.ai_family = AF_INET;
            Log("[getaddrinfo] %s -> %s%s", host.c_str(), targetIp.c_str(), isSynth ? " (port-aware)" : "");
            return o_getaddrinfo(targetIp.c_str(), svc, &h, res);
        }
    }
    return o_getaddrinfo(node, svc, hints, res);
}

static INT WSAAPI Hk_GetAddrInfoExW(PCWSTR name, PCWSTR svc, DWORD ns, LPGUID nspId, const ADDRINFOEXW* hints,
                                    PADDRINFOEXW* res, struct timeval* timeout, LPOVERLAPPED ov,
                                    LPLOOKUPSERVICE_COMPLETION_ROUTINE cb, LPHANDLE handle)
{
    if (name)
    {
        std::string host = NormalizeHost(Narrow(name).c_str());
        std::string targetIp;
        bool isSynth = false;
        if (MatchDnsHost(host, targetIp, isSynth))
        {
            ADDRINFOEXW h = {};
            if (hints) { h.ai_flags = hints->ai_flags; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
            h.ai_family = AF_INET;
            Log("[GetAddrInfoExW] %s -> %s%s", host.c_str(), targetIp.c_str(), isSynth ? " (port-aware)" : "");
            std::wstring wip = Widen(targetIp);
            return o_GetAddrInfoExW(wip.c_str(), svc, ns, nspId, &h, res, timeout, ov, cb, handle);
        }
    }
    return o_GetAddrInfoExW(name, svc, ns, nspId, hints, res, timeout, ov, cb, handle);
}

static INT WSAAPI Hk_GetAddrInfoExA(PCSTR name, PCSTR svc, DWORD ns, LPGUID nspId, const ADDRINFOEXA* hints,
                                    PADDRINFOEXA* res, struct timeval* timeout, LPOVERLAPPED ov,
                                    LPLOOKUPSERVICE_COMPLETION_ROUTINE cb, LPHANDLE handle)
{
    if (name)
    {
        std::string host = NormalizeHost(name);
        std::string targetIp;
        bool isSynth = false;
        if (MatchDnsHost(host, targetIp, isSynth))
        {
            ADDRINFOEXA h = {};
            if (hints) { h.ai_flags = hints->ai_flags; h.ai_socktype = hints->ai_socktype; h.ai_protocol = hints->ai_protocol; }
            h.ai_family = AF_INET;
            Log("[GetAddrInfoExA] %s -> %s%s", host.c_str(), targetIp.c_str(), isSynth ? " (port-aware)" : "");
            return o_GetAddrInfoExA(targetIp.c_str(), svc, ns, nspId, &h, res, timeout, ov, cb, handle);
        }
    }
    return o_GetAddrInfoExA(name, svc, ns, nspId, hints, res, timeout, ov, cb, handle);
}

static hostent* WSAAPI Hk_gethostbyname(const char* name)
{
    if (name)
    {
        std::string host = NormalizeHost(name);
        std::string targetIp;
        bool isSynth = false;
        if (MatchDnsHost(host, targetIp, isSynth))
        {
            Log("[gethostbyname] %s -> %s%s", host.c_str(), targetIp.c_str(), isSynth ? " (port-aware)" : "");
            return o_gethostbyname(targetIp.c_str());
        }
    }
    return o_gethostbyname(name);
}

// ---------------------------------------------------------------------------
// Socket Hooks (IP & Port Redirection)
// ---------------------------------------------------------------------------

static int WSAAPI Hk_connect(SOCKET s, const sockaddr* name, int namelen)
{
    sockaddr_storage rewritten;
    int newLen = 0;
    if (RewriteSockAddr("connect", name, namelen, rewritten, newLen))
        return o_connect(s, reinterpret_cast<const sockaddr*>(&rewritten), newLen);
    return o_connect(s, name, namelen);
}

static int WSAAPI Hk_WSAConnect(SOCKET s, const sockaddr* name, int namelen,
                                LPWSABUF lpCallerData, LPWSABUF lpCalleeData,
                                LPQOS lpSQOS, LPQOS lpGQOS)
{
    sockaddr_storage rewritten;
    int newLen = 0;
    if (RewriteSockAddr("WSAConnect", name, namelen, rewritten, newLen))
        return o_WSAConnect(s, reinterpret_cast<const sockaddr*>(&rewritten), newLen,
                            lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    return o_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}

static int WSAAPI Hk_sendto(SOCKET s, const char* buf, int len, int flags,
                            const sockaddr* to, int tolen)
{
    sockaddr_storage rewritten;
    int newLen = 0;
    if (RewriteSockAddr("sendto", to, tolen, rewritten, newLen))
        return o_sendto(s, buf, len, flags, reinterpret_cast<const sockaddr*>(&rewritten), newLen);
    return o_sendto(s, buf, len, flags, to, tolen);
}

static int WSAAPI Hk_WSASendTo(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
                               LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
                               const sockaddr* lpTo, int iTolen,
                               LPWSAOVERLAPPED lpOverlapped,
                               LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    sockaddr_storage rewritten;
    int newLen = 0;
    if (RewriteSockAddr("WSASendTo", lpTo, iTolen, rewritten, newLen))
        return o_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags,
                           reinterpret_cast<const sockaddr*>(&rewritten), newLen,
                           lpOverlapped, lpCompletionRoutine);
    return o_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags,
                       lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
}

// ---------------------------------------------------------------------------
// Hook Installation
// ---------------------------------------------------------------------------

template <typename T>
static void Hook(const char* proc, LPVOID detour, T* original)
{
    MH_STATUS s = MH_CreateHookApi(L"ws2_32", proc, detour, reinterpret_cast<LPVOID*>(original));
    Log("Hook %-16s : %s", proc, MH_StatusToString(s));
}

static void InstallHooks()
{
    LoadLibraryW(L"ws2_32.dll");

    MH_STATUS s = MH_Initialize();
    if (s != MH_OK && s != MH_ERROR_ALREADY_INITIALIZED)
    {
        Log("MH_Initialize failed: %s", MH_StatusToString(s));
        return;
    }

    // DNS hooks
    Hook("GetAddrInfoW",   (LPVOID)&Hk_GetAddrInfoW,   &o_GetAddrInfoW);
    Hook("getaddrinfo",    (LPVOID)&Hk_getaddrinfo,    &o_getaddrinfo);
    Hook("GetAddrInfoExW", (LPVOID)&Hk_GetAddrInfoExW, &o_GetAddrInfoExW);
    Hook("GetAddrInfoExA", (LPVOID)&Hk_GetAddrInfoExA, &o_GetAddrInfoExA);
    Hook("gethostbyname",  (LPVOID)&Hk_gethostbyname,  &o_gethostbyname);

    // Socket hooks
    Hook("connect",        (LPVOID)&Hk_connect,        &o_connect);
    Hook("WSAConnect",     (LPVOID)&Hk_WSAConnect,     &o_WSAConnect);
    Hook("sendto",         (LPVOID)&Hk_sendto,         &o_sendto);
    Hook("WSASendTo",      (LPVOID)&Hk_WSASendTo,      &o_WSASendTo);

    s = MH_EnableHook(MH_ALL_HOOKS);
    Log("MH_EnableHook: %s", MH_StatusToString(s));
}

// ---------------------------------------------------------------------------
// Worker & Entry Point
// ---------------------------------------------------------------------------

static DWORD WINAPI Worker(LPVOID)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    LoadConfig();
    SetEvent(g_configReady);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_module = hModule;
        DisableThreadLibraryCalls(hModule);

        wchar_t path[MAX_PATH * 2];
        GetModuleFileNameW(hModule, path, (DWORD)(sizeof(path) / sizeof(path[0])));
        g_asiDir = DirOf(path);

        GetModuleFileNameW(nullptr, path, (DWORD)(sizeof(path) / sizeof(path[0])));
        std::wstring exeName = FileNameOf(path);
        if (_wcsnicmp(exeName.c_str(), L"UnityCrashHandler", 17) == 0 ||
            _wcsnicmp(exeName.c_str(), L"CrashReport", 11) == 0)
        {
            return TRUE;
        }

        g_configPath = g_asiDir + L"\\NucleusRedirector.txt";
        g_logPath    = g_asiDir + L"\\NucleusRedirector.log";

        Log("==== Nucleus-Redirector loaded (%s) in %s ====",
#ifdef _WIN64
            "x64",
#else
            "x86",
#endif
            Narrow(exeName).c_str());

        g_configReady = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        // Install hooks immediately so early lookups/connections don't escape.
        InstallHooks();

        HANDLE t = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
