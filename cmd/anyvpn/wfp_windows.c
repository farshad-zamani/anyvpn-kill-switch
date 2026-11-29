#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <rpc.h>
#include <initguid.h>
#include <fwpmu.h>
#include <string.h>
#include "native.h"

/* Constants that the MinGW headers do not provide (values as in the Windows SDK). */
#define F_SESSION_DYNAMIC      0x00000001u
#define F_FILTER_CLEAR_ACTION  0x00000008u
#define F_LOOPBACK             0x00000001u
#define E_ALREADY_EXISTS       0x80320009u
#define E_FILTER_NOT_FOUND     0x80320003u
#define E_PROVIDER_NOT_FOUND   0x80320005u
#define E_SUBLAYER_NOT_FOUND   0x80320007u
#define F_FILTER_PERSISTENT    0x00000001u
#define F_PROVIDER_PERSISTENT  0x00000001u
#define F_SUBLAYER_PERSISTENT  0x00000001u
#define F_REAUTHORIZE          0x00000004u

static const GUID L_CONNECT4 = {0xc38d57d1,0x05a7,0x4c33,{0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82}};
static const GUID L_CONNECT6 = {0x4a72393b,0x319f,0x44bc,{0x84,0xc3,0xba,0x54,0xdc,0xb3,0xb6,0xb4}};
static const GUID L_ACCEPT4  = {0xe1cd9fe7,0xf4b5,0x4273,{0x96,0xc0,0x59,0x2e,0x48,0x7b,0x86,0x50}};
static const GUID L_ACCEPT6  = {0xa3b42c97,0x9f04,0x4672,{0xb8,0x7e,0xce,0xe9,0xc4,0x83,0x25,0x7f}};
static const GUID L_FORWARD4 = {0xa82acc24,0x4ee1,0x4ee1,{0xb4,0x65,0xfd,0x1d,0x25,0xcb,0x10,0xa4}};
static const GUID L_FORWARD6 = {0x7b964818,0x19c7,0x493a,{0xb7,0x1f,0x83,0x2c,0x36,0x84,0xd2,0x8c}};

static const GUID C_APP_ID      = {0xd78e1e87,0x8644,0x4ea5,{0x94,0x37,0xd8,0x09,0xec,0xef,0xc9,0x71}};
static const GUID C_LOCAL_IF    = {0x4cd62a49,0x59c3,0x4969,{0xb7,0xf3,0xbd,0xa5,0xd3,0x28,0x90,0xa4}};
static const GUID C_FLAGS       = {0x632ce23b,0x5167,0x435c,{0x86,0xd7,0xe9,0x03,0x68,0x4a,0xa8,0x0c}};
static const GUID C_REMOTE_ADDR = {0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
static const GUID C_PROTOCOL    = {0x3971ef2b,0x623e,0x4f9a,{0x8c,0xb1,0x6e,0x79,0xb8,0x06,0xb9,0xa7}};
static const GUID C_LOCAL_PORT  = {0x0c1ba1af,0x5765,0x453f,{0xaf,0x22,0xa8,0xf7,0x91,0xac,0x77,0x5b}};
static const GUID C_REMOTE_PORT = {0xc35a604d,0xd22b,0x4e1a,{0x91,0xb4,0x68,0xf6,0x74,0xee,0x67,0x4b}};

/* Our own object identifiers. */
static GUID K_PROVIDER = {0x9d4c2b16,0x7a3e,0x4c92,{0xb1,0x58,0x2f,0x8a,0x6d,0x40,0xc7,0x01}};
static GUID K_SUBLAYER = {0x9d4c2b16,0x7a3e,0x4c92,{0xb1,0x58,0x2f,0x8a,0x6d,0x40,0xc7,0x02}};
#define NLAYERS 6
static const GUID *LAYERS[NLAYERS] = {&L_CONNECT4,&L_ACCEPT4,&L_CONNECT6,&L_ACCEPT6,&L_FORWARD4,&L_FORWARD6};
static GUID block_key(int i) {
    GUID g = K_PROVIDER;
    g.Data4[7] = (unsigned char)(0x10 + i);
    return g;
}

/* Static session: block filters. They survive a crash or kill of this program
   (fail closed) and disappear at reboot or through wf_remove_all.
   Dynamic session: every permit filter. Windows removes them as soon as this process dies. */
static HANDLE hStatic, hDyn;
static CRITICAL_SECTION lock;
static int lockReady;
static wchar_t self[32768];

#define MAXIDS 600
typedef struct { UINT64 id[MAXIDS]; int n; } IdList;
static IdList base, gate, guarded;

/* Protected programs: their own provider and sublayer, so that nothing here
   changes how the kill switch itself decides. */
static GUID K_GPROVIDER = {0x9d4c2b16,0x7a3e,0x4c92,{0xb1,0x58,0x2f,0x8a,0x6d,0x40,0xc7,0x03}};
static GUID K_GSUBLAYER = {0x9d4c2b16,0x7a3e,0x4c92,{0xb1,0x58,0x2f,0x8a,0x6d,0x40,0xc7,0x04}};
#define MAXGUARD 64
#define GKINDS 6 /* persistent filters per program */

static DWORD open_engine(HANDLE *h, int dynamic) {
    FWPM_SESSION0 s;
    memset(&s, 0, sizeof s);
    s.displayData.name = L"AnyVPN Kill Switch";
    s.txnWaitTimeoutInMSec = 5000;
    if (dynamic) s.flags = F_SESSION_DYNAMIC;
    return FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &s, h);
}

static DWORD add_filter(HANDLE h, const GUID *key, const GUID *layer, int permit, UINT8 weight,
                        FWPM_FILTER_CONDITION0 *cond, UINT32 ncond, IdList *list) {
    FWPM_FILTER0 f;
    UINT64 id = 0;
    memset(&f, 0, sizeof f);
    if (key) f.filterKey = *key;
    f.displayData.name = permit ? L"AnyVPN Kill Switch permit" : L"AnyVPN Kill Switch block";
    f.providerKey = &K_PROVIDER;
    f.layerKey = *layer;
    f.subLayerKey = K_SUBLAYER;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = weight;
    f.numFilterConditions = ncond;
    f.filterCondition = cond;
    f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    if (!permit) f.flags = F_FILTER_CLEAR_ACTION; /* a block no other filter may override */
    DWORD e = FwpmFilterAdd0(h, &f, NULL, &id);
    if (e == ERROR_SUCCESS && list) {
        if (list->n >= MAXIDS) return ERROR_INSUFFICIENT_BUFFER;
        list->id[list->n++] = id;
    }
    return e;
}

int wf_leftover(void) {
    HANDLE h;
    int found = 0;
    if (open_engine(&h, 0) != ERROR_SUCCESS) return 0;
    for (int i = 0; i < NLAYERS; i++) {
        GUID k = block_key(i);
        FWPM_FILTER0 *f = NULL;
        if (FwpmFilterGetByKey0(h, &k, &f) == ERROR_SUCCESS) {
            found = 1;
            FwpmFreeMemory0((void **)&f);
        }
    }
    FwpmEngineClose0(h);
    return found;
}

uint32_t wf_init(const wchar_t *selfPath) {
    if (!lockReady) { InitializeCriticalSection(&lock); lockReady = 1; }
    wcsncpy(self, selfPath, 32767);
    DWORD e = open_engine(&hStatic, 0);
    if (e) return e;

    FWPM_PROVIDER0 p;
    memset(&p, 0, sizeof p);
    p.providerKey = K_PROVIDER;
    p.displayData.name = L"AnyVPN Kill Switch";
    e = FwpmProviderAdd0(hStatic, &p, NULL);
    if (e && e != E_ALREADY_EXISTS) return e;

    FWPM_SUBLAYER0 s;
    memset(&s, 0, sizeof s);
    s.subLayerKey = K_SUBLAYER;
    s.displayData.name = L"AnyVPN Kill Switch";
    s.providerKey = &K_PROVIDER;
    s.weight = 0xFFFF;
    e = FwpmSubLayerAdd0(hStatic, &s, NULL);
    if (e && e != E_ALREADY_EXISTS) return e;

    return open_engine(&hDyn, 1);
}

/* Adds only the block filters that are not there: writing waits for other
   programs' firewall changes, reading usually does not. */
static DWORD ensure_blocks(void) {
    DWORD first = 0;
    for (int i = 0; i < NLAYERS; i++) {
        GUID k = block_key(i);
        FWPM_FILTER0 *f = NULL;
        if (FwpmFilterGetByKey0(hStatic, &k, &f) == ERROR_SUCCESS) {
            FwpmFreeMemory0((void **)&f);
            continue;
        }
        DWORD e = add_filter(hStatic, &k, LAYERS[i], 0, 0, NULL, 0, NULL);
        if (e && e != E_ALREADY_EXISTS && !first) first = e;
    }
    return first;
}

/* Returns 1 if all block filters were present; otherwise re-adds them and returns 0. */
int wf_verify(void) {
    int ok = 1;
    EnterCriticalSection(&lock);
    for (int i = 0; i < NLAYERS && hStatic; i++) {
        GUID k = block_key(i);
        FWPM_FILTER0 *f = NULL;
        DWORD e = FwpmFilterGetByKey0(hStatic, &k, &f);
        /* only a definite "not there" counts: a busy firewall is not a removed filter */
        if (e == ERROR_SUCCESS) FwpmFreeMemory0((void **)&f);
        else if (e == E_FILTER_NOT_FOUND) ok = 0;
    }
    if (!ok) ensure_blocks();
    LeaveCriticalSection(&lock);
    return ok;
}

static DWORD delete_list(IdList *l) {
    for (int i = 0; i < l->n; i++) {
        DWORD e = FwpmFilterDeleteById0(hDyn, l->id[i]);
        if (e && e != E_FILTER_NOT_FOUND) return e;
    }
    return 0;
}

#define CHECK(x) do { e = (x); if (e) goto fail; } while (0)

static void cond_u8(FWPM_FILTER_CONDITION0 *c, const GUID *field, UINT8 v) {
    c->fieldKey = *field; c->matchType = FWP_MATCH_EQUAL;
    c->conditionValue.type = FWP_UINT8; c->conditionValue.uint8 = v;
}
static void cond_u16(FWPM_FILTER_CONDITION0 *c, const GUID *field, UINT16 v) {
    c->fieldKey = *field; c->matchType = FWP_MATCH_EQUAL;
    c->conditionValue.type = FWP_UINT16; c->conditionValue.uint16 = v;
}

/* Permits that stay active whether the gate is open or closed:
   loopback, DHCP, IPv6 neighbour discovery, optional LAN, this program, user allowed apps. */
static DWORD add_base(const wchar_t **apps, int napps, int allowLan, int *badApps) {
    DWORD e = 0;
    FWPM_FILTER_CONDITION0 c[16];
    const GUID *ale[4] = {&L_CONNECT4, &L_ACCEPT4, &L_CONNECT6, &L_ACCEPT6};

    for (int i = 0; i < 4; i++) {
        memset(c, 0, sizeof c);
        c[0].fieldKey = C_FLAGS; c[0].matchType = FWP_MATCH_FLAGS_ALL_SET;
        c[0].conditionValue.type = FWP_UINT32; c[0].conditionValue.uint32 = F_LOOPBACK;
        CHECK(add_filter(hDyn, NULL, ale[i], 1, 12, c, 1, &base));

        int v6 = i >= 2;
        memset(c, 0, sizeof c);
        cond_u8(&c[0], &C_PROTOCOL, IPPROTO_UDP);
        cond_u16(&c[1], &C_LOCAL_PORT, v6 ? 546 : 68);
        cond_u16(&c[2], &C_REMOTE_PORT, v6 ? 547 : 67);
        CHECK(add_filter(hDyn, NULL, ale[i], 1, 12, c, 3, &base));
    }

    FWP_V6_ADDR_AND_MASK ll, mc, ula;
    memset(&ll, 0, sizeof ll); memset(&mc, 0, sizeof mc); memset(&ula, 0, sizeof ula);
    ll.addr[0] = 0xfe; ll.addr[1] = 0x80; ll.prefixLength = 10;
    mc.addr[0] = 0xff; mc.addr[1] = 0x02; mc.prefixLength = 16;
    ula.addr[0] = 0xfc; ula.prefixLength = 7;
    for (int i = 2; i < 4; i++) {
        memset(c, 0, sizeof c);
        cond_u8(&c[0], &C_PROTOCOL, 58 /* ICMPv6 */);
        c[1].fieldKey = C_REMOTE_ADDR; c[1].matchType = FWP_MATCH_EQUAL;
        c[1].conditionValue.type = FWP_V6_ADDR_MASK; c[1].conditionValue.v6AddrMask = &ll;
        c[2] = c[1]; c[2].conditionValue.v6AddrMask = &mc;
        CHECK(add_filter(hDyn, NULL, ale[i], 1, 12, c, 3, &base));
    }

    if (allowLan) {
        FWP_V4_ADDR_AND_MASK v4[4] = {
            {0x0A000000u, 0xFF000000u}, {0xAC100000u, 0xFFF00000u},
            {0xC0A80000u, 0xFFFF0000u}, {0xA9FE0000u, 0xFFFF0000u}};
        /* every remote port except DNS, so queries cannot leak through the router */
        FWP_RANGE0 low, high;
        memset(&low, 0, sizeof low); memset(&high, 0, sizeof high);
        low.valueLow.type = low.valueHigh.type = FWP_UINT16;
        high.valueLow.type = high.valueHigh.type = FWP_UINT16;
        low.valueLow.uint16 = 0;   low.valueHigh.uint16 = 52;
        high.valueLow.uint16 = 54; high.valueHigh.uint16 = 65535;
        for (int i = 0; i < 4; i++) {
            int n = 0;
            memset(c, 0, sizeof c);
            if (i < 2) {
                for (int j = 0; j < 4; j++, n++) {
                    c[n].fieldKey = C_REMOTE_ADDR; c[n].matchType = FWP_MATCH_EQUAL;
                    c[n].conditionValue.type = FWP_V4_ADDR_MASK; c[n].conditionValue.v4AddrMask = &v4[j];
                }
            } else {
                FWP_V6_ADDR_AND_MASK *m[2] = {&ll, &ula};
                for (int j = 0; j < 2; j++, n++) {
                    c[n].fieldKey = C_REMOTE_ADDR; c[n].matchType = FWP_MATCH_EQUAL;
                    c[n].conditionValue.type = FWP_V6_ADDR_MASK; c[n].conditionValue.v6AddrMask = m[j];
                }
            }
            c[n].fieldKey = C_REMOTE_PORT; c[n].matchType = FWP_MATCH_RANGE;
            c[n].conditionValue.type = FWP_RANGE_TYPE; c[n].conditionValue.rangeValue = &low; n++;
            c[n] = c[n - 1]; c[n].conditionValue.rangeValue = &high; n++;
            CHECK(add_filter(hDyn, NULL, ale[i], 1, 10, c, n, &base));
        }
    }

    for (int a = -1; a < napps; a++) {
        const wchar_t *path = a < 0 ? self : apps[a];
        FWP_BYTE_BLOB *blob = NULL;
        e = FwpmGetAppIdFromFileName0(path, &blob);
        if (e) {
            if (a < 0) goto fail;       /* without our own permit we cannot probe */
            if (badApps) (*badApps)++;  /* missing allowed app: simply not permitted */
            e = 0;
            continue;
        }
        for (int i = 0; i < 4 && !e; i++) {
            memset(c, 0, sizeof c);
            c[0].fieldKey = C_APP_ID; c[0].matchType = FWP_MATCH_EQUAL;
            c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE; c[0].conditionValue.byteBlob = blob;
            e = add_filter(hDyn, NULL, ale[i], 1, 12, c, 1, &base);
        }
        FwpmFreeMemory0((void **)&blob);
        if (e) goto fail;
    }
fail:
    return e;
}

uint32_t wf_set_base(const wchar_t **apps, int napps, int allowLan, int *badApps) {
    EnterCriticalSection(&lock);
    DWORD e = hDyn ? 0 : ERROR_INVALID_HANDLE;
    if (badApps) *badApps = 0;
    if (!e) e = FwpmTransactionBegin0(hDyn, 0);
    if (!e) {
        IdList old = base;
        e = delete_list(&base);
        base.n = 0;
        if (!e) e = add_base(apps, napps, allowLan, badApps);
        if (!e) e = FwpmTransactionCommit0(hDyn);
        if (e) { FwpmTransactionAbort0(hDyn); base = old; }
    }
    LeaveCriticalSection(&lock);
    return e;
}

/* Open the gate. With nluids > 0 only traffic through those adapters is permitted. */
uint32_t wf_open(int ipv6, const uint64_t *luids, int nluids) {
    EnterCriticalSection(&lock);
    DWORD e = hDyn ? 0 : ERROR_INVALID_HANDLE;
    UINT64 ids[8];
    FWPM_FILTER_CONDITION0 c[8];
    if (nluids > 8) nluids = 8;
    if (!e) e = FwpmTransactionBegin0(hDyn, 0);
    if (!e) {
        IdList old = gate;
        e = delete_list(&gate);
        gate.n = 0;
        memset(c, 0, sizeof c);
        for (int j = 0; j < nluids; j++) {
            ids[j] = luids[j];
            c[j].fieldKey = C_LOCAL_IF; c[j].matchType = FWP_MATCH_EQUAL;
            c[j].conditionValue.type = FWP_UINT64; c[j].conditionValue.uint64 = &ids[j];
        }
        for (int i = 0; i < NLAYERS && !e; i++) {
            int is6 = (i == 2 || i == 3 || i == 5);
            int forward = i >= 4;
            if (is6 && !ipv6) continue;
            if (forward && nluids) continue; /* strict mode: no forwarding (VMs) */
            e = add_filter(hDyn, NULL, LAYERS[i], 1, 5, nluids ? c : NULL, nluids, &gate);
        }
        if (!e) e = FwpmTransactionCommit0(hDyn);
        if (e) { FwpmTransactionAbort0(hDyn); gate = old; }
    }
    /* The block goes in after the gate exists, so a first arm does not interrupt traffic. */
    if (!e) e = ensure_blocks();
    LeaveCriticalSection(&lock);
    return e;
}

uint32_t wf_close(void) {
    EnterCriticalSection(&lock);
    DWORD blockErr = hStatic ? ensure_blocks() : ERROR_INVALID_HANDLE;
    DWORD e = hDyn ? 0 : ERROR_INVALID_HANDLE;
    int open = gate.n > 0; /* nothing to delete: do not wait for a transaction */
    if (!e && open) e = FwpmTransactionBegin0(hDyn, 0);
    if (!e && open) {
        e = delete_list(&gate);
        if (!e) e = FwpmTransactionCommit0(hDyn);
        if (e) FwpmTransactionAbort0(hDyn);
        else gate.n = 0;
    }
    LeaveCriticalSection(&lock);
    return blockErr ? blockErr : e;
}

/* Last resort: dropping the dynamic session removes every permit at once. */
void wf_fail_closed(void) {
    EnterCriticalSection(&lock);
    if (hStatic) ensure_blocks();
    if (hDyn) { FwpmEngineClose0(hDyn); hDyn = NULL; }
    base.n = gate.n = guarded.n = 0;
    if (open_engine(&hDyn, 1) != ERROR_SUCCESS) hDyn = NULL;
    LeaveCriticalSection(&lock);
}

uint32_t wf_remove_all(void) {
    if (!lockReady) { InitializeCriticalSection(&lock); lockReady = 1; }
    EnterCriticalSection(&lock);
    DWORD e = 0, first = 0;
    if (!hStatic) first = open_engine(&hStatic, 0);
    if (!first) {
        for (int i = 0; i < NLAYERS; i++) {
            GUID k = block_key(i);
            e = FwpmFilterDeleteByKey0(hStatic, &k);
            if (e && e != E_FILTER_NOT_FOUND && !first) first = e;
        }
        if (hDyn) { FwpmEngineClose0(hDyn); hDyn = NULL; base.n = gate.n = guarded.n = 0; }
        e = FwpmSubLayerDeleteByKey0(hStatic, &K_SUBLAYER);
        if (e && e != E_SUBLAYER_NOT_FOUND && !first) first = e;
        e = FwpmProviderDeleteByKey0(hStatic, &K_PROVIDER);
        if (e && e != E_PROVIDER_NOT_FOUND && !first) first = e;
        FwpmEngineClose0(hStatic);
        hStatic = NULL;
    }
    LeaveCriticalSection(&lock);
    return first;
}

static int pid_allowed(DWORD pid, const wchar_t **apps, int napps) {
    if (pid == GetCurrentProcessId()) return 1;
    if (napps == 0) return 0;
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) return 0;
    static wchar_t path[32768];
    DWORD n = 32768;
    int hit = 0;
    if (QueryFullProcessImageNameW(p, 0, path, &n))
        for (int i = 0; i < napps; i++)
            if (_wcsicmp(path, apps[i]) == 0) hit = 1;
    CloseHandle(p);
    return hit;
}

/* Reset established IPv4 TCP connections. (IPv6 and UDP flows are cut by the
   filters themselves when Windows re-authorizes them.) */
void wf_kill_tcp(const wchar_t **apps, int napps, int allowLan) {
    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    size += 16384;
    MIB_TCPTABLE_OWNER_PID *t = malloc(size);
    if (!t) return;
    if (GetExtendedTcpTable(t, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            MIB_TCPROW_OWNER_PID *r = &t->table[i];
            uint32_t ip = ntohl(r->dwRemoteAddr);
            if ((ip >> 24) == 127 || r->dwRemoteAddr == r->dwLocalAddr) continue;
            if (allowLan && ((ip >> 24) == 10 || (ip >> 20) == 0xAC1 || (ip >> 16) == 0xC0A8 || (ip >> 16) == 0xA9FE))
                continue;
            if (pid_allowed(r->dwOwningPid, apps, napps)) continue;
            MIB_TCPROW k;
            memset(&k, 0, sizeof k);
            k.dwState = MIB_TCP_STATE_DELETE_TCB;
            k.dwLocalAddr = r->dwLocalAddr;   k.dwLocalPort = r->dwLocalPort;
            k.dwRemoteAddr = r->dwRemoteAddr; k.dwRemotePort = r->dwRemotePort;
            SetTcpEntry(&k);
        }
    }
    free(t);
}

/* ------------------------------------------------------------------------
   Protected programs may use the network only while the gate is open.

   Their block filters are persistent: they stay when this program is closed or
   crashes, and after Windows restarts, until they are removed here. While the
   gate is open, permits from the dynamic session outweigh them; Windows drops
   those as soon as this process ends.
   ------------------------------------------------------------------------ */

static GUID guard_key(int app, int kind) {
    GUID g = K_GPROVIDER;
    g.Data1 = 0x6a2d0000u + (UINT32)(app * 8 + kind);
    g.Data4[7] = 0x20;
    return g;
}

static DWORD add_guard_filter(HANDLE h, const GUID *key, const GUID *layer, int permit, UINT8 weight,
                              FWPM_FILTER_CONDITION0 *cond, UINT32 ncond, IdList *list) {
    FWPM_FILTER0 f;
    UINT64 id = 0;
    memset(&f, 0, sizeof f);
    if (key) { f.filterKey = *key; f.flags = F_FILTER_PERSISTENT; }
    f.displayData.name = permit ? L"AnyVPN protected program permit" : L"AnyVPN protected program block";
    f.providerKey = &K_GPROVIDER;
    f.layerKey = *layer;
    f.subLayerKey = K_GSUBLAYER;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = weight;
    f.numFilterConditions = ncond;
    f.filterCondition = cond;
    f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    if (!permit) f.flags |= F_FILTER_CLEAR_ACTION;
    DWORD e = FwpmFilterAdd0(h, &f, NULL, &id);
    if (e == ERROR_SUCCESS && list) {
        if (list->n >= MAXIDS) return ERROR_INSUFFICIENT_BUFFER;
        list->id[list->n++] = id;
    }
    return e;
}

/* The identity Windows filters a program by. If the file is missing for the
   moment (it is being updated, say) it is built from the path, so that the
   program does not slip out of protection. *owned says what must be freed. */
static FWP_BYTE_BLOB *app_blob(const wchar_t *path, FWP_BYTE_BLOB *spare, wchar_t *buf, int cap, int *owned) {
    FWP_BYTE_BLOB *blob = NULL;
    *owned = 0;
    if (FwpmGetAppIdFromFileName0(path, &blob) == ERROR_SUCCESS) { *owned = 1; return blob; }
    if (!path[0] || path[1] != L':') return NULL;
    wchar_t drive[3] = {path[0], L':', 0}, device[512];
    if (!QueryDosDeviceW(drive, device, 512)) return NULL;
    _snwprintf(buf, cap - 1, L"%ls%ls", device, path + 2);
    buf[cap - 1] = 0;
    CharLowerW(buf);
    spare->data = (UINT8 *)buf;
    spare->size = (UINT32)((wcslen(buf) + 1) * sizeof(wchar_t));
    return spare;
}

static DWORD add_guard_blocks(HANDLE h, int app, FWP_BYTE_BLOB *blob) {
    const GUID *connect[2] = {&L_CONNECT4, &L_CONNECT6};
    const GUID *receive[2] = {&L_ACCEPT4, &L_ACCEPT6};
    FWPM_FILTER_CONDITION0 c[2];
    DWORD e = 0;
    for (int v = 0; v < 2 && !e; v++) {
        memset(c, 0, sizeof c);
        c[0].fieldKey = C_APP_ID; c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE; c[0].conditionValue.byteBlob = blob;
        /* every new outgoing connection, also to this computer: a local proxy
           would otherwise carry the program to the Internet */
        GUID k = guard_key(app, v * 3);
        e = add_guard_filter(h, &k, connect[v], 0, 5, c, 1, NULL);
        if (e) break;
        /* connections the program already has to this computer stay: breaking
           them at every short pause would crash the program */
        c[1].fieldKey = C_FLAGS; c[1].matchType = FWP_MATCH_FLAGS_ALL_SET;
        c[1].conditionValue.type = FWP_UINT32; c[1].conditionValue.uint32 = F_LOOPBACK | F_REAUTHORIZE;
        k = guard_key(app, v * 3 + 1);
        e = add_guard_filter(h, &k, connect[v], 1, 7, c, 2, NULL);
        if (e) break;
        /* incoming, except from this computer itself */
        c[1].matchType = FWP_MATCH_FLAGS_NONE_SET;
        c[1].conditionValue.uint32 = F_LOOPBACK;
        k = guard_key(app, v * 3 + 2);
        e = add_guard_filter(h, &k, receive[v], 0, 5, c, 2, NULL);
    }
    return e;
}

/* Replaces the persistent blocks with those for these programs. Works without
   wf_init. With napps == 0 everything of the protected programs is removed
   (wf_guard_permit(NULL, 0) must have run first). *bad counts the paths that
   could not be turned into a filter; *added those that were. */
uint32_t wf_guard_set(const wchar_t **apps, int napps, int *added, int *bad) {
    HANDLE h;
    static wchar_t buf[32768];
    DWORD e = open_engine(&h, 0);
    int slot = 0, skipped = 0;
    if (added) *added = 0;
    if (bad) *bad = 0;
    if (e) return e;
    if (napps > MAXGUARD) napps = MAXGUARD;
    e = FwpmTransactionBegin0(h, 0);
    if (e) { FwpmEngineClose0(h); return e; }

    for (int a = 0; a < MAXGUARD; a++)
        for (int k = 0; k < GKINDS; k++) {
            GUID key = guard_key(a, k);
            DWORD d = FwpmFilterDeleteByKey0(h, &key);
            if (d && d != E_FILTER_NOT_FOUND) { e = d; goto done; }
        }

    if (napps > 0) {
        FWPM_PROVIDER0 p;
        memset(&p, 0, sizeof p);
        p.providerKey = K_GPROVIDER;
        p.displayData.name = L"AnyVPN Kill Switch protected programs";
        p.flags = F_PROVIDER_PERSISTENT;
        e = FwpmProviderAdd0(h, &p, NULL);
        if (e && e != E_ALREADY_EXISTS) goto done;

        FWPM_SUBLAYER0 s;
        memset(&s, 0, sizeof s);
        s.subLayerKey = K_GSUBLAYER;
        s.displayData.name = L"AnyVPN Kill Switch protected programs";
        s.providerKey = &K_GPROVIDER;
        s.flags = F_SUBLAYER_PERSISTENT;
        s.weight = 0xFFFE;
        e = FwpmSubLayerAdd0(h, &s, NULL);
        if (e && e != E_ALREADY_EXISTS) goto done;
        e = 0;

        for (int a = 0; a < napps && !e; a++) {
            FWP_BYTE_BLOB spare, *blob;
            int owned;
            blob = app_blob(apps[a], &spare, buf, 32768, &owned);
            if (!blob) { skipped++; continue; }
            e = add_guard_blocks(h, slot++, blob);
            if (owned) FwpmFreeMemory0((void **)&blob);
        }
    } else {
        DWORD d = FwpmSubLayerDeleteByKey0(h, &K_GSUBLAYER);
        if (d && d != E_SUBLAYER_NOT_FOUND) { e = d; goto done; }
        d = FwpmProviderDeleteByKey0(h, &K_GPROVIDER);
        if (d && d != E_PROVIDER_NOT_FOUND) e = d;
    }
done:
    if (!e) e = FwpmTransactionCommit0(h);
    if (e) FwpmTransactionAbort0(h);
    else {
        if (added) *added = slot;
        if (bad) *bad = skipped;
    }
    FwpmEngineClose0(h);
    return e;
}

/* Returns 0 only if there is definitely nothing of the protected programs in the
   firewall. Reading does not wait for other programs' changes. */
int wf_guard_present(void) {
    HANDLE h;
    int present = 1;
    FWPM_SUBLAYER0 *s = NULL;
    if (open_engine(&h, 0) != ERROR_SUCCESS) return 1;
    DWORD e = FwpmSubLayerGetByKey0(h, &K_GSUBLAYER, &s);
    if (e == ERROR_SUCCESS) FwpmFreeMemory0((void **)&s);
    else if (e == E_SUBLAYER_NOT_FOUND) present = 0;
    FwpmEngineClose0(h);
    return present;
}

/* Returns 0 only if one of the napps persistent blocks is definitely missing. */
int wf_guard_verify(int napps) {
    HANDLE h;
    int ok = 1;
    if (open_engine(&h, 0) != ERROR_SUCCESS) return 1;
    for (int a = 0; a < napps && a < MAXGUARD; a++) {
        GUID k = guard_key(a, 0);
        FWPM_FILTER0 *f = NULL;
        DWORD e = FwpmFilterGetByKey0(h, &k, &f);
        if (e == ERROR_SUCCESS) FwpmFreeMemory0((void **)&f);
        else if (e == E_FILTER_NOT_FOUND) ok = 0;
    }
    FwpmEngineClose0(h);
    return ok;
}

/* Lets the protected programs through (napps > 0) or takes that back. */
uint32_t wf_guard_permit(const wchar_t **apps, int napps) {
    EnterCriticalSection(&lock);
    DWORD e = hDyn ? 0 : ERROR_INVALID_HANDLE;
    int wanted = napps > 0 || guarded.n > 0;
    if (!e && wanted) e = FwpmTransactionBegin0(hDyn, 0);
    if (!e && wanted) {
        IdList old = guarded;
        e = delete_list(&guarded);
        guarded.n = 0;
        const GUID *ale[4] = {&L_CONNECT4, &L_ACCEPT4, &L_CONNECT6, &L_ACCEPT6};
        for (int a = 0; a < napps && a < MAXGUARD && !e; a++) {
            FWP_BYTE_BLOB *blob = NULL;
            if (FwpmGetAppIdFromFileName0(apps[a], &blob) != ERROR_SUCCESS) continue; /* not there: stays blocked */
            for (int i = 0; i < 4 && !e; i++) {
                FWPM_FILTER_CONDITION0 c[1];
                memset(c, 0, sizeof c);
                c[0].fieldKey = C_APP_ID; c[0].matchType = FWP_MATCH_EQUAL;
                c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE; c[0].conditionValue.byteBlob = blob;
                e = add_guard_filter(hDyn, NULL, ale[i], 1, 10, c, 1, &guarded);
            }
            FwpmFreeMemory0((void **)&blob);
        }
        if (!e) e = FwpmTransactionCommit0(hDyn);
        if (e) { FwpmTransactionAbort0(hDyn); guarded = old; }
    }
    LeaveCriticalSection(&lock);
    return e;
}

/* Resets the IPv4 TCP connections of these programs, so that none of them keeps
   talking after losing its permit. proxyPort, if not 0, is a proxy on this
   computer whose connections are reset too. (Windows re-checks every other flow
   against the filters by itself.) */
void wf_kill_apps(const wchar_t **apps, int napps, int proxyPort) {
    DWORD size = 0;
    if (napps <= 0) return;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    size += 16384;
    MIB_TCPTABLE_OWNER_PID *t = malloc(size);
    if (!t) return;
    if (GetExtendedTcpTable(t, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            MIB_TCPROW_OWNER_PID *r = &t->table[i];
            int loopback = (ntohl(r->dwRemoteAddr) >> 24) == 127;
            if (loopback && (!proxyPort || ntohs((u_short)r->dwRemotePort) != proxyPort)) continue;
            if (r->dwOwningPid == GetCurrentProcessId() || !pid_allowed(r->dwOwningPid, apps, napps)) continue;
            MIB_TCPROW k;
            memset(&k, 0, sizeof k);
            k.dwState = MIB_TCP_STATE_DELETE_TCB;
            k.dwLocalAddr = r->dwLocalAddr;   k.dwLocalPort = r->dwLocalPort;
            k.dwRemoteAddr = r->dwRemoteAddr; k.dwRemotePort = r->dwRemotePort;
            SetTcpEntry(&k);
        }
    }
    free(t);
}

/* Resets the IPv4 TCP connections to these addresses (host byte order). */
void wf_kill_remote(const uint32_t *ips, int n) {
    DWORD size = 0;
    if (n <= 0) return;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    size += 16384;
    MIB_TCPTABLE_OWNER_PID *t = malloc(size);
    if (!t) return;
    if (GetExtendedTcpTable(t, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            MIB_TCPROW_OWNER_PID *r = &t->table[i];
            if (r->dwOwningPid == GetCurrentProcessId()) continue;
            uint32_t ip = ntohl(r->dwRemoteAddr);
            for (int j = 0; j < n; j++) {
                if (ips[j] != ip) continue;
                MIB_TCPROW k;
                memset(&k, 0, sizeof k);
                k.dwState = MIB_TCP_STATE_DELETE_TCB;
                k.dwLocalAddr = r->dwLocalAddr;   k.dwLocalPort = r->dwLocalPort;
                k.dwRemoteAddr = r->dwRemoteAddr; k.dwRemotePort = r->dwRemotePort;
                SetTcpEntry(&k);
                break;
            }
        }
    }
    free(t);
}

/* ------------------------------------------------------------------------
   Addresses of blocked sites. A browser keeps connections it already has (also
   QUIC) and remembers addresses, so blocking names alone is not enough. These
   filters live in a dynamic session of their own that is replaced as a whole;
   Windows removes them when this process ends. Callers serialise.
   ------------------------------------------------------------------------ */
static HANDLE hSites;

static DWORD cut_filter(HANDLE h, const GUID *sublayer, const GUID *layer, int permit, UINT8 weight,
                        FWPM_FILTER_CONDITION0 *cond, UINT32 ncond) {
    FWPM_FILTER0 f;
    memset(&f, 0, sizeof f);
    f.displayData.name = permit ? L"AnyVPN protected site exception" : L"AnyVPN protected site block";
    f.layerKey = *layer;
    f.subLayerKey = *sublayer;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = weight;
    f.numFilterConditions = ncond;
    f.filterCondition = cond;
    f.action.type = permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    if (!permit) f.flags = F_FILTER_CLEAR_ACTION;
    return FwpmFilterAdd0(h, &f, NULL, NULL);
}

static DWORD add_cut(HANDLE h, const uint32_t *v4, int n4, const uint8_t *v6, int n6,
                     const wchar_t **exempt, int nexempt, const wchar_t **quic, int nquic) {
    static wchar_t me[32768];
    GUID key;
    FWPM_SUBLAYER0 s;
    FWPM_FILTER_CONDITION0 c[3];
    const GUID *connect[2] = {&L_CONNECT4, &L_CONNECT6};
    DWORD e;

    UuidCreate(&key);
    memset(&s, 0, sizeof s);
    s.subLayerKey = key;
    s.displayData.name = L"AnyVPN Kill Switch protected sites";
    s.weight = 0xFFFD;
    e = FwpmSubLayerAdd0(h, &s, NULL);
    if (e) return e;

    /* this program (its checks may use the same servers) and the VPN programs */
    if (!GetModuleFileNameW(NULL, me, 32768)) return GetLastError();
    for (int a = -1; a < nexempt; a++) {
        FWP_BYTE_BLOB *blob = NULL;
        if (FwpmGetAppIdFromFileName0(a < 0 ? me : exempt[a], &blob) != ERROR_SUCCESS) continue;
        memset(c, 0, sizeof c);
        c[0].fieldKey = C_APP_ID; c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE; c[0].conditionValue.byteBlob = blob;
        for (int i = 0; i < 2 && !e; i++) e = cut_filter(h, &key, connect[i], 1, 10, c, 1);
        FwpmFreeMemory0((void **)&blob);
        if (e) return e;
    }
    for (int i = 0; i < n4; i++) {
        memset(c, 0, sizeof c);
        c[0].fieldKey = C_REMOTE_ADDR; c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_UINT32; c[0].conditionValue.uint32 = v4[i];
        e = cut_filter(h, &key, &L_CONNECT4, 0, 5, c, 1);
        if (e) return e;
    }
    for (int i = 0; i < n6; i++) {
        FWP_BYTE_ARRAY16 address;
        memcpy(address.byteArray16, v6 + 16 * i, 16);
        memset(c, 0, sizeof c);
        c[0].fieldKey = C_REMOTE_ADDR; c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_BYTE_ARRAY16_TYPE; c[0].conditionValue.byteArray16 = &address;
        e = cut_filter(h, &key, &L_CONNECT6, 0, 5, c, 1);
        if (e) return e;
    }
    /* QUIC of the browsers only: other programs, a VPN tunnel among them, may
       use the same port */
    for (int a = 0; a < nquic; a++) {
        FWP_BYTE_BLOB *blob = NULL;
        if (FwpmGetAppIdFromFileName0(quic[a], &blob) != ERROR_SUCCESS) continue;
        memset(c, 0, sizeof c);
        c[0].fieldKey = C_APP_ID; c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE; c[0].conditionValue.byteBlob = blob;
        cond_u8(&c[1], &C_PROTOCOL, IPPROTO_UDP);
        cond_u16(&c[2], &C_REMOTE_PORT, 443);
        for (int i = 0; i < 2 && !e; i++) e = cut_filter(h, &key, connect[i], 0, 5, c, 3);
        FwpmFreeMemory0((void **)&blob);
        if (e) return e;
    }
    return 0;
}

/* v4 holds addresses in host byte order, v6 16 bytes each. UDP port 443 is also
   closed for the programs in quic. With nothing to block the filters are
   removed. */
uint32_t wf_site_cut(const uint32_t *v4, int n4, const uint8_t *v6, int n6,
                     const wchar_t **exempt, int nexempt, const wchar_t **quic, int nquic) {
    HANDLE h = NULL;
    if (n4 > 0 || n6 > 0 || nquic > 0) {
        DWORD e = open_engine(&h, 1);
        if (e) return e;
        e = FwpmTransactionBegin0(h, 0);
        if (!e) {
            e = add_cut(h, v4, n4, v6, n6, exempt, nexempt, quic, nquic);
            if (!e) e = FwpmTransactionCommit0(h);
            if (e) FwpmTransactionAbort0(h);
        }
        if (e) {
            FwpmEngineClose0(h);
            return e; /* the previous filters stay */
        }
    }
    if (hSites) FwpmEngineClose0(hSites); /* only now: no gap in between */
    hSites = h;
    return 0;
}
