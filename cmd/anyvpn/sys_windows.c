#include <windows.h>
#include <sddl.h>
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

/* Opens a web page through Explorer, so that the browser starts with the
   user's ordinary rights and not with this program's Administrator rights. */
void sys_open(const wchar_t *url) {
    if (wcsncmp(url, L"https://", 8) != 0 || wcschr(url, L'"') || wcslen(url) > 1900) return;
    wchar_t dir[MAX_PATH], cmd[2300];
    if (!GetWindowsDirectoryW(dir, MAX_PATH)) return;
    _snwprintf(cmd, 2299, L"\"%ls\\explorer.exe\" \"%ls\"", dir, url);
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
