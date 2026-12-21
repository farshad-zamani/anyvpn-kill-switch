#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <commdlg.h>
#include <objbase.h>
#include <wininet.h>
#include <string.h>
#include <wchar.h>
#include "native.h"

#define PIPE_NAME L"\\\\.\\pipe\\AnyVPNKillSwitch"
static HANDLE pipe = INVALID_HANDLE_VALUE;

int sys_single_instance(void) {
    HANDLE m = CreateMutexW(NULL, FALSE, L"Global\\AnyVPNKillSwitch.single");
    return m != NULL && GetLastError() != ERROR_ALREADY_EXISTS;
}

/* Only administrators and SYSTEM may talk to the daemon. */
int sys_pipe_listen(void) {
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;BA)(A;;GA;;;SY)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
        return 0;
    pipe = CreateNamedPipeW(PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                            1, 65536, 4096, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    return pipe != INVALID_HANDLE_VALUE;
}

/* Blocks until a client sends a request. Returns its length, or -1. */
int sys_pipe_next(char *buf, int cap) {
    if (!ConnectNamedPipe(pipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        DisconnectNamedPipe(pipe);
        Sleep(100);
        return -1;
    }
    DWORD n = 0;
    if (!ReadFile(pipe, buf, cap, &n, NULL)) {
        DisconnectNamedPipe(pipe);
        return -1;
    }
    return (int)n;
}

void sys_pipe_reply(const char *data, int len) {
    DWORD n = 0;
    WriteFile(pipe, data, len, &n, NULL);
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
}

/* Returns the response length, -1 if the daemon is not running, -2 on other errors. */
int sys_pipe_call(const char *req, int reqLen, char *resp, int cap) {
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 300; i++) {
        h = CreateFileW(PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return -1;
        if (GetLastError() != ERROR_PIPE_BUSY) return -2;
        WaitNamedPipeW(PIPE_NAME, 100);
        Sleep(20);
    }
    if (h == INVALID_HANDLE_VALUE) return -2;
    DWORD mode = PIPE_READMODE_MESSAGE, n = 0;
    SetNamedPipeHandleState(h, &mode, NULL, NULL);
    int result = -2;
    if (WriteFile(h, req, reqLen, &n, NULL) && ReadFile(h, resp, cap, &n, NULL)) result = (int)n;
    CloseHandle(h);
    return result;
}

/* Start a process either detached (no window at all) or in its own console. */
uint32_t sys_spawn(wchar_t *cmdline, int newConsole) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    DWORD flags = newConsole ? CREATE_NEW_CONSOLE : (DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    BOOL ok = CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, flags | CREATE_BREAKAWAY_FROM_JOB, NULL, NULL, &si, &pi);
    if (!ok) ok = CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi);
    if (!ok) return GetLastError();
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

/* Waits until a process has ended (or the time is up). */
void sys_wait_process(uint32_t pid, uint32_t ms) {
    HANDLE p = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!p) return;
    WaitForSingleObject(p, ms);
    CloseHandle(p);
}

/* Hands something to Explorer, so that what opens it has the user's ordinary
   rights and not this program's Administrator rights. */
static void explorer(const wchar_t *what) {
    wchar_t dir[MAX_PATH], cmd[2300];
    if (!GetWindowsDirectoryW(dir, MAX_PATH)) return;
    _snwprintf(cmd, 2299, L"\"%ls\\explorer.exe\" \"%ls\"", dir, what);
    cmd[2299] = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* Opens a web page. */
void sys_open(const wchar_t *url) {
    if (wcsncmp(url, L"https://", 8) != 0 || wcschr(url, L'"') || wcslen(url) > 1900) return;
    explorer(url);
}

/* Opens the adapter page of Windows Settings. */
void sys_open_adapter_settings(void) { explorer(L"ms-settings:network-advancedsettings"); }

/* 1 while the location services of Windows are on: Windows, and the apps it
   lets, can then tell where the computer is from the Wi-Fi networks around it,
   whatever address a VPN gives. Only reads the setting. */
int sys_location_on(void) {
    DWORD v = 0, n = sizeof v;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors",
                     L"DisableLocation", RRF_RT_REG_DWORD, NULL, &v, &n) == ERROR_SUCCESS && v == 1)
        return 0;
    wchar_t s[32];
    DWORD sn = sizeof s;
    if (RegGetValueW(HKEY_LOCAL_MACHINE,
                     L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location",
                     L"Value", RRF_RT_REG_SZ, NULL, s, &sn) != ERROR_SUCCESS)
        return 0; /* not known: nothing is claimed */
    return _wcsicmp(s, L"Allow") == 0;
}

/* Opens the location page of Windows Settings. */
void sys_open_location_settings(void) { explorer(L"ms-settings:privacy-location"); }

/* The program has no console of its own. For the text panel a new one is
   created; for one line commands the caller's console is borrowed. */
void sys_console(int newWindow) {
    if (newWindow) {
        FreeConsole();
        if (!AllocConsole()) return;
    } else {
        HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
        if (o && o != INVALID_HANDLE_VALUE && GetFileType(o) != FILE_TYPE_UNKNOWN) return; /* redirected */
        if (!AttachConsole(ATTACH_PARENT_PROCESS)) return;
    }
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    HANDLE in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0, NULL);
    SetStdHandle(STD_OUTPUT_HANDLE, out);
    SetStdHandle(STD_ERROR_HANDLE, out);
    SetStdHandle(STD_INPUT_HANDLE, in);
}

void sys_console_init(void) {
    HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD m = 0;
    SetConsoleOutputCP(CP_UTF8);
    if (GetConsoleMode(o, &m)) SetConsoleMode(o, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    SetConsoleTitleW(L"AnyVPN Kill Switch - text panel");
}

int sys_msgbox(const wchar_t *text, const wchar_t *title, int yesNo) {
    UINT f = MB_TOPMOST | MB_SETFOREGROUND | MB_ICONWARNING;
    f |= yesNo ? MB_YESNO | MB_DEFBUTTON2 : MB_OK;
    return MessageBoxW(NULL, text, title, f) == IDYES;
}

uint32_t sys_thread_id(void) { return GetCurrentThreadId(); }

static BOOL CALLBACK dismiss_box(HWND h, LPARAM unused) {
    (void)unused;
    wchar_t cls[16] = L"";
    if (!GetClassNameW(h, cls, 16) || wcscmp(cls, L"#32770") != 0) return TRUE; /* not a message box */
    int id = GetDlgItem(h, IDNO) ? IDNO : IDOK;
    PostMessageW(h, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), (LPARAM)GetDlgItem(h, id));
    return TRUE;
}

/* Answers the message box that the given thread shows with No (or OK). */
void sys_msgbox_dismiss(uint32_t thread) { EnumThreadWindows(thread, dismiss_box, 0); }

/* 1 if nobody seems to be at the computer: no key or mouse input for idleMs, or
   the input goes to another desktop than the user's, as while the computer is
   locked or the screen saver runs. */
int sys_user_away(uint32_t idleMs) {
    LASTINPUTINFO li;
    li.cbSize = sizeof li;
    if (GetLastInputInfo(&li) && GetTickCount() - li.dwTime >= idleMs) return 1;
    HDESK d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!d) return GetLastError() == ERROR_ACCESS_DENIED; /* the locked screen belongs to the system */
    wchar_t name[64] = L"";
    DWORD n = 0;
    int away = GetUserObjectInformationW(d, UOI_NAME, name, sizeof name, &n) && _wcsicmp(name, L"Default") != 0;
    CloseDesktop(d);
    return away;
}

static int image_path(DWORD pid, wchar_t *out, DWORD cap) {
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) return 0;
    BOOL ok = QueryFullProcessImageNameW(p, 0, out, &cap);
    CloseHandle(p);
    return ok;
}

static const wchar_t *base_name(const wchar_t *path) {
    const wchar_t *s = wcsrchr(path, L'\\');
    return s ? s + 1 : path;
}

/* Sets running[i] to 1 if a process of the program apps[i] exists. */
void sys_running(const wchar_t **apps, int napps, char *running) {
    memset(running, 0, napps);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W e;
    e.dwSize = sizeof e;
    static wchar_t path[32768];
    for (BOOL ok = Process32FirstW(snap, &e); ok; ok = Process32NextW(snap, &e)) {
        int looked = 0;
        for (int i = 0; i < napps; i++) {
            if (running[i] || _wcsicmp(e.szExeFile, base_name(apps[i])) != 0) continue;
            if (!looked) { /* open the process only if a name matches */
                if (!image_path(e.th32ProcessID, path, 32768)) break;
                looked = 1;
            }
            if (_wcsicmp(path, apps[i]) == 0) running[i] = 1;
        }
    }
    CloseHandle(snap);
}

/* Finds the other processes of the image called name. Writes their full paths,
   one per line in UTF-8, and ends them if asked to. Returns how many. */
int sys_others(const wchar_t *name, char *paths, int cap, int end) {
    int n = 0, used = 0;
    if (cap > 0) paths[0] = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W e;
    e.dwSize = sizeof e;
    static wchar_t path[32768];
    for (BOOL ok = Process32FirstW(snap, &e); ok; ok = Process32NextW(snap, &e)) {
        if (e.th32ProcessID == GetCurrentProcessId() || _wcsicmp(e.szExeFile, name) != 0) continue;
        n++;
        if (image_path(e.th32ProcessID, path, 32768) && used < cap - 1) {
            int w = WideCharToMultiByte(CP_UTF8, 0, path, -1, paths + used, cap - used - 1, NULL, NULL);
            if (w > 0) {
                used += w - 1;
                paths[used++] = '\n';
                paths[used] = 0;
            }
        }
        if (end) {
            HANDLE p = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, e.th32ProcessID);
            if (p) {
                TerminateProcess(p, 0);
                WaitForSingleObject(p, 5000);
                CloseHandle(p);
            }
        }
    }
    CloseHandle(snap);
    return n;
}

/* Keeps the version shown under Installed apps right after an update made from
   inside the program. Does nothing unless this copy is the installed one. */
void sys_set_installed_version(const wchar_t *key, const wchar_t *dir, const wchar_t *version) {
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return;
    wchar_t where[1024];
    DWORD n = sizeof where, type = 0;
    if (RegQueryValueExW(k, L"InstallLocation", NULL, &type, (BYTE *)where, &n) == ERROR_SUCCESS && type == REG_SZ) {
        where[(sizeof where / sizeof where[0]) - 1] = 0;
        size_t len = wcslen(where);
        while (len && where[len - 1] == L'\\') where[--len] = 0;
        if (_wcsicmp(where, dir) == 0)
            RegSetValueExW(k, L"DisplayVersion", 0, REG_SZ, (const BYTE *)version, (DWORD)((wcslen(version) + 1) * sizeof(wchar_t)));
    }
    RegCloseKey(k);
}

/* Ends the process that holds the control channel, whatever its file is called. */
void sys_end_pipe_server(void) {
    HANDLE h = CreateFileW(PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    ULONG pid = 0;
    BOOL ok = GetNamedPipeServerProcessId(h, &pid);
    CloseHandle(h);
    if (!ok || pid == 0 || pid == GetCurrentProcessId()) return;
    HANDLE p = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    if (!p) return;
    TerminateProcess(p, 0);
    WaitForSingleObject(p, 5000);
    CloseHandle(p);
}

#define OWN_KEY L"SOFTWARE\\AnyVPN Kill Switch"
#define PROXY_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"

/* A record of the program in the machine registry, which only Administrators
   can change. Read as UTF-8; an empty value removes it. */
void sys_state_get(const wchar_t *name, char *out, int cap) {
    static wchar_t value[32768];
    DWORD n = sizeof value - sizeof(wchar_t);
    out[0] = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, OWN_KEY, name, RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, value, &n) != ERROR_SUCCESS) return;
    if (WideCharToMultiByte(CP_UTF8, 0, value, -1, out, cap, NULL, NULL) <= 0) out[0] = 0;
}

void sys_state_set(const wchar_t *name, const wchar_t *value) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, OWN_KEY, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) != ERROR_SUCCESS) return;
    if (*value) RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)value, (DWORD)((wcslen(value) + 1) * sizeof(wchar_t)));
    else RegDeleteValueW(k, name);
    RegCloseKey(k);
}

/* The system proxy's exception list, in UTF-8. configured: a proxy server is set. */
void sys_proxy_override_get(char *out, int cap, int *configured) {
    static wchar_t value[16384];
    wchar_t server[1024] = L"";
    DWORD n = sizeof value - sizeof(wchar_t);
    out[0] = 0;
    if (RegGetValueW(HKEY_CURRENT_USER, PROXY_KEY, L"ProxyOverride", RRF_RT_REG_SZ, NULL, value, &n) == ERROR_SUCCESS)
        if (WideCharToMultiByte(CP_UTF8, 0, value, -1, out, cap, NULL, NULL) <= 0) out[0] = 0;
    n = sizeof server;
    *configured = RegGetValueW(HKEY_CURRENT_USER, PROXY_KEY, L"ProxyServer", RRF_RT_REG_SZ, NULL, server, &n) == ERROR_SUCCESS && server[0];
}

/* Writes the exception list and tells running programs. An empty list is removed. */
int sys_proxy_override_set(const wchar_t *value) {
    HKEY k;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, PROXY_KEY, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) return 0;
    LONG e;
    if (*value) {
        e = RegSetValueExW(k, L"ProxyOverride", 0, REG_SZ, (const BYTE *)value, (DWORD)((wcslen(value) + 1) * sizeof(wchar_t)));
    } else {
        e = RegDeleteValueW(k, L"ProxyOverride");
        if (e == ERROR_FILE_NOT_FOUND) e = ERROR_SUCCESS;
    }
    RegCloseKey(k);
    InternetSetOptionW(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    InternetSetOptionW(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
    return e == ERROR_SUCCESS;
}

/* Browser policies in the machine registry. A value is read as text, numbers in
   decimal. Returns 0 if it is not there. */
int sys_policy_get(const wchar_t *key, const wchar_t *name, char *out, int cap) {
    static wchar_t value[1024];
    DWORD type = 0, n = sizeof value - sizeof(wchar_t);
    HKEY k;
    out[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 0;
    memset(value, 0, sizeof value);
    LONG e = RegQueryValueExW(k, name, NULL, &type, (BYTE *)value, &n);
    RegCloseKey(k);
    if (e != ERROR_SUCCESS) return e == ERROR_FILE_NOT_FOUND ? 0 : 1; /* unreadable: there, and not ours */
    if (type == REG_DWORD) snprintf(out, cap, "%lu", (unsigned long)*(DWORD *)value);
    else if (type != REG_SZ || WideCharToMultiByte(CP_UTF8, 0, value, -1, out, cap, NULL, NULL) <= 0) out[0] = 0;
    return 1;
}

/* An empty text writes the number as a DWORD. Returns 0 on failure. */
int sys_policy_set(const wchar_t *key, const wchar_t *name, const wchar_t *text, uint32_t number) {
    HKEY k;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL) != ERROR_SUCCESS) return 0;
    LONG e;
    if (*text) {
        e = RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)text, (DWORD)((wcslen(text) + 1) * sizeof(wchar_t)));
    } else {
        DWORD v = number;
        e = RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE *)&v, sizeof v);
    }
    RegCloseKey(k);
    return e == ERROR_SUCCESS;
}

/* Deletes the value, and the key too if nothing else is in it. */
int sys_policy_delete(const wchar_t *key, const wchar_t *name) {
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 1;
    LONG e = RegDeleteValueW(k, name);
    DWORD keys = 1, values = 1;
    RegQueryInfoKeyW(k, NULL, NULL, NULL, &keys, NULL, NULL, &values, NULL, NULL, NULL, NULL);
    RegCloseKey(k);
    if (keys == 0 && values == 0) RegDeleteKeyExW(HKEY_LOCAL_MACHINE, key, KEY_WOW64_64KEY, 0);
    return e == ERROR_SUCCESS || e == ERROR_FILE_NOT_FOUND;
}

/* Lets the user choose a program file without a window of ours. Returns 1 and
   the path, or 0 if cancelled. Call it from a thread of its own. */
int sys_choose_program(const wchar_t *title, const wchar_t *dir, wchar_t *out, int cap) {
    OPENFILENAMEW o;
    HRESULT com = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    memset(&o, 0, sizeof o);
    out[0] = 0;
    o.lStructSize = sizeof o;
    o.lpstrFilter = L"Programs (*.exe)\0*.exe\0";
    o.lpstrFile = out;
    o.nMaxFile = cap;
    o.lpstrTitle = title;
    o.lpstrInitialDir = dir;
    o.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY |
              OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    int ok = GetOpenFileNameW(&o) != 0;
    if (SUCCEEDED(com)) CoUninitialize();
    return ok;
}

/* The full paths, one per line in UTF-8, of the running processes whose file is
   called like one of names. */
void sys_paths_of(const wchar_t **names, int nnames, char *paths, int cap) {
    int used = 0;
    static wchar_t path[32768];
    if (cap > 0) paths[0] = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W e;
    e.dwSize = sizeof e;
    for (BOOL ok = Process32FirstW(snap, &e); ok; ok = Process32NextW(snap, &e)) {
        int wanted = 0;
        for (int i = 0; i < nnames && !wanted; i++) wanted = _wcsicmp(e.szExeFile, names[i]) == 0;
        if (!wanted || !image_path(e.th32ProcessID, path, 32768) || used >= cap - 1) continue;
        int w = WideCharToMultiByte(CP_UTF8, 0, path, -1, paths + used, cap - used - 1, NULL, NULL);
        if (w > 0) {
            used += w - 1;
            paths[used++] = '\n';
            paths[used] = 0;
        }
    }
    CloseHandle(snap);
}
