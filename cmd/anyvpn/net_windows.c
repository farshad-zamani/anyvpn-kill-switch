#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include "native.h"

static HANDLE changed;

static void WINAPI on_if(PVOID c, PMIB_IPINTERFACE_ROW r, MIB_NOTIFICATION_TYPE t) { (void)c; (void)r; (void)t; SetEvent(changed); }
static void WINAPI on_route(PVOID c, PMIB_IPFORWARD_ROW2 r, MIB_NOTIFICATION_TYPE t) { (void)c; (void)r; (void)t; SetEvent(changed); }
static void WINAPI on_addr(PVOID c, PMIB_UNICASTIPADDRESS_ROW r, MIB_NOTIFICATION_TYPE t) { (void)c; (void)r; (void)t; SetEvent(changed); }

void net_watch_start(void) {
    static HANDLE h1, h2, h3;
    changed = CreateEventW(NULL, FALSE, FALSE, NULL);
    NotifyIpInterfaceChange(AF_UNSPEC, on_if, NULL, FALSE, &h1);
    NotifyRouteChange2(AF_UNSPEC, on_route, NULL, FALSE, &h2);
    NotifyUnicastIpAddressChange(AF_UNSPEC, on_addr, NULL, FALSE, &h3);
}

/* Returns 1 when Windows reported a change, 0 on timeout. */
int net_wait(int ms) {
    if (!changed) { Sleep(ms); return 0; }
    return WaitForSingleObject(changed, ms) == WAIT_OBJECT_0;
}

typedef struct { char *p; int cap, n; } Buf;
static void put(Buf *b, const char *fmt, ...) {
    if (b->n >= b->cap - 1) return;
    va_list a;
    va_start(a, fmt);
    int w = vsnprintf(b->p + b->n, b->cap - b->n, fmt, a);
    va_end(a);
    if (w > 0) b->n += w < b->cap - b->n ? w : b->cap - b->n - 1;
}

static void hexaddr(Buf *b, const SOCKADDR_INET *s) {
    const unsigned char *p;
    int n;
    if (s->si_family == AF_INET) { p = (const unsigned char *)&s->Ipv4.sin_addr; n = 4; }
    else { p = (const unsigned char *)&s->Ipv6.sin6_addr; n = 16; }
    for (int i = 0; i < n; i++) put(b, "%02x", p[i]);
}

static int addr_zero(const SOCKADDR_INET *s) {
    static const unsigned char z[16];
    if (s->si_family == AF_INET) return memcmp(&s->Ipv4.sin_addr, z, 4) == 0;
    return memcmp(&s->Ipv6.sin6_addr, z, 16) == 0;
}

/* One line for every adapter that is not disabled: {GUID}, 1 if it is connected,
   its name. A quick look, for watching adapters. Returns -1 if it cannot. */
int net_enabled_adapters(char *out, int cap) {
    Buf b = {out, cap, 0};
    out[0] = 0;
    MIB_IF_TABLE2 *t;
    if (GetIfTable2(&t) != NO_ERROR) return -1;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_IF_ROW2 *r = &t->Table[i];
        if (r->InterfaceAndOperStatusFlags.FilterInterface) continue;
        if (r->AdminStatus != NET_IF_ADMIN_STATUS_UP || r->OperStatus == IfOperStatusNotPresent) continue;
        char name[3 * IF_MAX_STRING_SIZE + 3];
        if (!WideCharToMultiByte(CP_UTF8, 0, r->Alias, -1, name, sizeof name, NULL, NULL)) name[0] = 0;
        const GUID *g = &r->InterfaceGuid;
        put(&b, "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\t%d\t%s\n", g->Data1, g->Data2, g->Data3,
            g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3], g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7],
            r->MediaConnectState == MediaConnectStateConnected, name);
    }
    FreeMibTable(t);
    return 0;
}

/* The adapter through which the Internet is currently reached over IPv4, or
   with v6 over IPv6. Returns 0 if there is none. */
int net_best_luid(int v6, uint64_t *out) {
    SOCKADDR_INET d;
    memset(&d, 0, sizeof d);
    if (!v6) { d.Ipv4.sin_family = AF_INET; inet_pton(AF_INET, "1.1.1.1", &d.Ipv4.sin_addr); }
    else { d.Ipv6.sin6_family = AF_INET6; inet_pton(AF_INET6, "2606:4700:4700::1111", &d.Ipv6.sin6_addr); }
    DWORD idx = 0;
    NET_LUID l;
    if (GetBestInterfaceEx((struct sockaddr *)&d, &idx) != NO_ERROR) return 0;
    if (ConvertInterfaceIndexToLuid(idx, &l) != NO_ERROR) return 0;
    *out = l.Value;
    return 1;
}

/* Adapters through which the Internet is currently reached (IPv4 and IPv6). */
int net_best_luids(uint64_t *out, int cap) {
    int n = 0;
    for (int v6 = 0; v6 < 2 && n < cap; v6++) {
        uint64_t l;
        if (!net_best_luid(v6, &l)) continue;
        if (n && out[0] == l) continue;
        out[n++] = l;
    }
    return n;
}

/* A text snapshot of everything local that can influence the outgoing path.
   Returns -1 if it cannot be read. Line order is normalised by the caller. */
int net_fingerprint(char *out, int cap) {
    Buf b = {out, cap, 0};
    out[0] = 0;

    ULONG size = 32768, rc;
    IP_ADAPTER_ADDRESSES *list = NULL;
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for (int tries = 0; tries < 4; tries++) {
        free(list);
        list = malloc(size);
        if (!list) return -1;
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, list, &size);
        if (rc != ERROR_BUFFER_OVERFLOW) break;
    }
    if (rc != NO_ERROR && rc != ERROR_NO_DATA) { free(list); return -1; }
    for (IP_ADAPTER_ADDRESSES *a = rc == NO_ERROR ? list : NULL; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        put(&b, "if %llx\n", (unsigned long long)a->Luid.Value);
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            SOCKADDR_INET s;
            memset(&s, 0, sizeof s);
            memcpy(&s, u->Address.lpSockaddr, u->Address.iSockaddrLength < (int)sizeof s ? u->Address.iSockaddrLength : (int)sizeof s);
            if (s.si_family == AF_INET6) {
                const unsigned char *p = (const unsigned char *)&s.Ipv6.sin6_addr;
                if (p[0] == 0xfe && (p[1] & 0xc0) == 0x80) continue;  /* link local */
                if (u->SuffixOrigin == IpSuffixOriginRandom) continue; /* rotating temporary address */
            }
            put(&b, "addr %llx ", (unsigned long long)a->Luid.Value);
            hexaddr(&b, &s);
            put(&b, "\n");
        }
    }
    free(list);

    MIB_IPFORWARD_TABLE2 *t = NULL;
    if (GetIpForwardTable2(AF_UNSPEC, &t) != NO_ERROR) return -1;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        MIB_IPFORWARD_ROW2 *r = &t->Table[i];
        if (r->Loopback) continue;
        if (r->DestinationPrefix.PrefixLength > 1 && addr_zero(&r->NextHop)) continue; /* on-link routes */
        put(&b, "route %llx ", (unsigned long long)r->InterfaceLuid.Value);
        hexaddr(&b, &r->DestinationPrefix.Prefix);
        put(&b, "/%u ", r->DestinationPrefix.PrefixLength);
        hexaddr(&b, &r->NextHop);
        put(&b, " %lu\n", (unsigned long)r->Metric);
    }
    FreeMibTable(t);

    uint64_t l[2];
    int n = net_best_luids(l, 2);
    for (int i = 0; i < n; i++) put(&b, "best %llx\n", (unsigned long long)l[i]);
    if (b.n >= cap - 1) return -1;
    return b.n;
}

/* "enabled\nserver\nautoconfig-url" of the Windows system proxy, UTF-8. */
void net_proxy(char *out, int cap) {
    const wchar_t *key = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    DWORD enabled = 0, n = sizeof enabled;
    wchar_t server[1024] = L"", pac[2048] = L"";
    RegGetValueW(HKEY_CURRENT_USER, key, L"ProxyEnable", RRF_RT_REG_DWORD, NULL, &enabled, &n);
    n = sizeof server;
    if (RegGetValueW(HKEY_CURRENT_USER, key, L"ProxyServer", RRF_RT_REG_SZ, NULL, server, &n) != ERROR_SUCCESS) server[0] = 0;
    n = sizeof pac;
    if (RegGetValueW(HKEY_CURRENT_USER, key, L"AutoConfigURL", RRF_RT_REG_SZ, NULL, pac, &n) != ERROR_SUCCESS) pac[0] = 0;
    char s8[2048] = "", p8[4096] = "";
    WideCharToMultiByte(CP_UTF8, 0, server, -1, s8, sizeof s8 - 1, NULL, NULL);
    WideCharToMultiByte(CP_UTF8, 0, pac, -1, p8, sizeof p8 - 1, NULL, NULL);
    snprintf(out, cap, "%lu\n%s\n%s", (unsigned long)(enabled ? 1 : 0), s8, p8);
}

static void add_program(Buf *b, DWORD pid, DWORD *seen, int *nseen) {
    if (pid <= 4 || pid == GetCurrentProcessId()) return;
    for (int i = 0; i < *nseen; i++)
        if (seen[i] == pid) return;
    if (*nseen >= 1024) return;
    seen[(*nseen)++] = pid;
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) return;
    static wchar_t path[32768];
    static char utf[4096];
    DWORD n = 32768;
    if (QueryFullProcessImageNameW(p, 0, path, &n) &&
        WideCharToMultiByte(CP_UTF8, 0, path, -1, utf, sizeof utf, NULL, NULL) > 0 &&
        (int)strlen(utf) + 2 < b->cap - b->n)
        put(b, "%s\n", utf);
    CloseHandle(p);
}

/* One program path per line, for every process that owns a TCP or UDP socket. */
void net_programs(char *out, int cap) {
    Buf b = {out, cap, 0};
    static DWORD seen[1024];
    int nseen = 0;
    out[0] = 0;
    const int family[2] = {AF_INET, AF_INET6};
    for (int f = 0; f < 2; f++)
        for (int udp = 0; udp < 2; udp++) {
            DWORD size = 0;
            if (udp) GetExtendedUdpTable(NULL, &size, FALSE, family[f], UDP_TABLE_OWNER_PID, 0);
            else GetExtendedTcpTable(NULL, &size, FALSE, family[f], TCP_TABLE_OWNER_PID_ALL, 0);
            size += 16384;
            void *t = malloc(size);
            if (!t) continue;
            DWORD rc = udp ? GetExtendedUdpTable(t, &size, FALSE, family[f], UDP_TABLE_OWNER_PID, 0)
                           : GetExtendedTcpTable(t, &size, FALSE, family[f], TCP_TABLE_OWNER_PID_ALL, 0);
            if (rc == NO_ERROR) {
                DWORD count = *(DWORD *)t;
                for (DWORD i = 0; i < count; i++) {
                    DWORD pid;
                    if (!udp && f == 0) pid = ((MIB_TCPTABLE_OWNER_PID *)t)->table[i].dwOwningPid;
                    else if (!udp) pid = ((MIB_TCP6TABLE_OWNER_PID *)t)->table[i].dwOwningPid;
                    else if (f == 0) pid = ((MIB_UDPTABLE_OWNER_PID *)t)->table[i].dwOwningPid;
                    else pid = ((MIB_UDP6TABLE_OWNER_PID *)t)->table[i].dwOwningPid;
                    add_program(&b, pid, seen, &nseen);
                }
            }
            free(t);
        }
}

/* Facts about an adapter, used to decide whether traffic can be locked to it.
   name receives the driver description in UTF-8. Returns 0 on failure. */
int net_adapter(uint64_t luid, uint32_t *ifType, int *hardware, char *name, int cap) {
    MIB_IF_ROW2 r;
    memset(&r, 0, sizeof r);
    r.InterfaceLuid.Value = luid;
    name[0] = 0;
    if (GetIfEntry2(&r) != NO_ERROR) return 0;
    *ifType = r.Type;
    *hardware = r.InterfaceAndOperStatusFlags.HardwareInterface ? 1 : 0;
    if (WideCharToMultiByte(CP_UTF8, 0, r.Description, -1, name, cap, NULL, NULL) <= 0) name[0] = 0;
    return 1;
}

/* Programs whose TCP connections skip the adapter that carries the Internet
   traffic. When that adapter is a tunnel, those are usually the VPN client. */
void net_bypassers(char *out, int cap) {
    Buf b = {out, cap, 0};
    static DWORD seen[1024];
    int nseen = 0;
    out[0] = 0;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof dst);
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, "1.1.1.1", &dst.sin_addr);
    DWORD best = 0;
    NET_LUID l;
    if (GetBestInterfaceEx((struct sockaddr *)&dst, &best) != NO_ERROR) return;
    if (ConvertInterfaceIndexToLuid(best, &l) != NO_ERROR) return;
    MIB_IF_ROW2 row;
    memset(&row, 0, sizeof row);
    row.InterfaceLuid = l;
    if (GetIfEntry2(&row) != NO_ERROR || row.InterfaceAndOperStatusFlags.HardwareInterface) return;

    MIB_UNICASTIPADDRESS_TABLE *ua = NULL;
    if (GetUnicastIpAddressTable(AF_INET, &ua) != NO_ERROR) return;
    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    size += 16384;
    MIB_TCPTABLE_OWNER_PID *t = malloc(size);
    if (t && GetExtendedTcpTable(t, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            MIB_TCPROW_OWNER_PID *c = &t->table[i];
            uint32_t remote = ntohl(c->dwRemoteAddr), local = ntohl(c->dwLocalAddr);
            if (c->dwState != MIB_TCP_STATE_ESTAB || (local >> 24) == 127) continue;
            if ((remote >> 24) == 127 || (remote >> 24) == 10 || (remote >> 20) == 0xAC1 ||
                (remote >> 16) == 0xC0A8 || (remote >> 16) == 0xA9FE) continue;
            int tunnel = 0;
            for (ULONG k = 0; k < ua->NumEntries; k++)
                if (ua->Table[k].InterfaceIndex == best && ua->Table[k].Address.Ipv4.sin_addr.s_addr == c->dwLocalAddr)
                    tunnel = 1;
            if (!tunnel) add_program(&b, c->dwOwningPid, seen, &nseen);
        }
    }
    free(t);
    FreeMibTable(ua);
}

/* DNS servers of every adapter that is up, one per line, best adapter first. */
void net_dns_servers(char *out, int cap) {
    Buf b = {out, cap, 0};
    out[0] = 0;
    ULONG size = 32768, rc = ERROR_BUFFER_OVERFLOW;
    IP_ADAPTER_ADDRESSES *list = NULL;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST;
    for (int tries = 0; tries < 4 && rc == ERROR_BUFFER_OVERFLOW; tries++) {
        free(list);
        list = malloc(size);
        if (!list) return;
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, list, &size);
    }
    if (rc != NO_ERROR) { free(list); return; }
    /* repeatedly take the not yet listed adapter with the lowest metric */
    char done[256];
    memset(done, 0, sizeof done);
    for (;;) {
        IP_ADAPTER_ADDRESSES *pick = NULL;
        int pickAt = -1, i = 0;
        for (IP_ADAPTER_ADDRESSES *a = list; a && i < 256; a = a->Next, i++) {
            if (done[i] || a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            if (!pick || a->Ipv4Metric < pick->Ipv4Metric) { pick = a; pickAt = i; }
        }
        if (!pick) break;
        done[pickAt] = 1;
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = pick->FirstDnsServerAddress; d; d = d->Next) {
            SOCKADDR *sa = d->Address.lpSockaddr;
            char text[INET6_ADDRSTRLEN];
            const void *addr;
            if (sa->sa_family == AF_INET) {
                addr = &((SOCKADDR_IN *)sa)->sin_addr;
            } else {
                const unsigned char *p = (const unsigned char *)&((SOCKADDR_IN6 *)sa)->sin6_addr;
                if (p[0] == 0xfe) continue; /* link and site local placeholders */
                addr = &((SOCKADDR_IN6 *)sa)->sin6_addr;
            }
            if (inet_ntop(sa->sa_family, (void *)addr, text, sizeof text)) put(&b, "%s\n", text);
        }
    }
    free(list);
}

/* Connections to or from the loopback addresses of protected sites
   (127.53.0.0/16): the site address in host byte order and the port at the other
   end. Closed connections are listed for a while too. Returns how many. */
int net_site_visits(uint32_t *ips, uint16_t *ports, int cap) {
    DWORD size = 0;
    int n = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    size += 16384;
    MIB_TCPTABLE_OWNER_PID *t = malloc(size);
    if (!t) return 0;
    if (GetExtendedTcpTable(t, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        for (DWORD i = 0; i < t->dwNumEntries && n < cap; i++) {
            MIB_TCPROW_OWNER_PID *r = &t->table[i];
            if (r->dwState == MIB_TCP_STATE_LISTEN) continue;
            uint32_t local = ntohl(r->dwLocalAddr), remote = ntohl(r->dwRemoteAddr);
            if ((remote >> 16) == 0x7F35) {
                ips[n] = remote;
                ports[n++] = ntohs((u_short)r->dwLocalPort);
            } else if ((local >> 16) == 0x7F35) {
                ips[n] = local;
                ports[n++] = ntohs((u_short)r->dwRemotePort);
            }
        }
    }
    free(t);
    return n;
}
