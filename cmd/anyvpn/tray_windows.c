#include <windows.h>
#include <shellapi.h>
#include <string.h>
#include "native.h"

extern void goTrayCommand(int cmd);

#define WM_TRAY    (WM_APP + 1)
#define WM_UPDATE  (WM_APP + 2)
#define WM_BALLOON (WM_APP + 3)

static HWND wnd;
static NOTIFYICONDATAW nid;
static HICON icons[4];
static UINT taskbarCreated;
static CRITICAL_SECTION cs;
static volatile LONG ready;
static int curState, curFlags;
static wchar_t curStatus[128] = L"AnyVPN Kill Switch";
static wchar_t balTitle[64], balText[256];
static int balWarn;

/* The program's own icon in the colour of the state: resources 11 to 14. */
static HICON state_icon(int state) {
    HICON ic = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(11 + state), IMAGE_ICON,
                                 GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    return ic ? ic : LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
}

static void apply_state(DWORD msg) {
    EnterCriticalSection(&cs);
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE | NIF_SHOWTIP;
    nid.hIcon = icons[curState & 3];
    wcsncpy(nid.szTip, curStatus, 127);
    nid.szTip[127] = 0;
    LeaveCriticalSection(&cs);
    Shell_NotifyIconW(msg, &nid);
}

static void add_icon(void) {
    apply_state(NIM_ADD);
    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
}

static void show_menu(void) {
    HMENU m = CreatePopupMenu();
    wchar_t status[128];
    int st, flags;
    EnterCriticalSection(&cs);
    wcscpy(status, curStatus);
    st = curState;
    flags = curFlags;
    LeaveCriticalSection(&cs);
    int off = flags & TRAY_OFF;
    AppendMenuW(m, MF_STRING | MF_GRAYED, 0, status);
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, TRAY_WINDOW, L"Open AnyVPN Kill Switch");
    if (off) {
        AppendMenuW(m, MF_STRING, TRAY_START, L"Turn protection on");
    } else {
        AppendMenuW(m, MF_STRING | (st >= 2 ? 0 : MF_GRAYED), TRAY_APPROVE, L"Approve current address and reconnect...");
        AppendMenuW(m, MF_STRING, TRAY_CHECK, L"Check the address now");
        AppendMenuW(m, MF_STRING | (st == 3 ? MF_GRAYED : 0), TRAY_BLOCK, L"Block the Internet now");
        AppendMenuW(m, MF_STRING, TRAY_STOP, L"Turn protection off...");
    }
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING | (flags & TRAY_WITH_WINDOWS ? MF_CHECKED : 0), TRAY_AUTOSTART, L"Start with Windows");
    AppendMenuW(m, MF_STRING, TRAY_PANEL, L"Text panel");
    if (!off) AppendMenuW(m, MF_STRING, TRAY_UPDATES, L"Check for updates");
    AppendMenuW(m, MF_STRING, TRAY_SITE, L"Made by CloudTart - cloudtart.com");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, TRAY_EXIT, L"Exit...");
    SetMenuDefaultItem(m, TRAY_WINDOW, FALSE);
    POINT p;
    GetCursorPos(&p);
    SetForegroundWindow(wnd);
    int cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, 0, wnd, NULL);
    PostMessageW(wnd, WM_NULL, 0, 0);
    DestroyMenu(m);
    if (cmd) goTrayCommand(cmd);
}

static LRESULT CALLBACK proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == taskbarCreated && taskbarCreated) { add_icon(); return 0; }
    switch (msg) {
    case WM_TRAY:
        switch (LOWORD(l)) {
        case WM_CONTEXTMENU: show_menu(); break;
        case WM_LBUTTONDBLCLK: goTrayCommand(TRAY_WINDOW); break;
        }
        return 0;
    case WM_UPDATE:
        apply_state(NIM_MODIFY);
        return 0;
    case WM_BALLOON: {
        NOTIFYICONDATAW b = nid;
        b.uFlags = NIF_INFO;
        /* an earlier message still on screen or waiting is out of date: take it away */
        b.szInfo[0] = b.szInfoTitle[0] = 0;
        Shell_NotifyIconW(NIM_MODIFY, &b);
        EnterCriticalSection(&cs);
        wcsncpy(b.szInfoTitle, balTitle, 63);
        wcsncpy(b.szInfo, balText, 255);
        b.dwInfoFlags = balWarn ? NIIF_WARNING : NIIF_INFO;
        LeaveCriticalSection(&cs);
        Shell_NotifyIconW(NIM_MODIFY, &b);
        return 0;
    }
    case WM_QUERYENDSESSION:
        return TRUE;
    case WM_ENDSESSION:
        goTrayCommand(w ? TRAY_ENDING : TRAY_NOT_ENDING);
        return 0;
    case WM_POWERBROADCAST:
        if (w == PBT_APMSUSPEND) goTrayCommand(TRAY_SUSPEND);
        if (w == PBT_APMRESUMEAUTOMATIC) goTrayCommand(TRAY_RESUME);
        return TRUE;
    case WM_CLOSE:
        Shell_NotifyIconW(NIM_DELETE, &nid);
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

/* Must be called before any other tray function; runs until tray_quit. */
int tray_run(void) {
    if (!ready) InitializeCriticalSection(&cs);
    /* grey: not protecting, green: protected, yellow: checking, red: blocked */
    for (int i = 0; i < 4; i++) icons[i] = state_icon(i);
    taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"AnyVPNTray";
    RegisterClassW(&wc);
    wnd = CreateWindowExW(0, wc.lpszClassName, L"AnyVPN Kill Switch", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    if (!wnd) return 0;
    /* we run elevated; let the non elevated Explorer tell us it restarted */
    ChangeWindowMessageFilterEx(wnd, taskbarCreated, MSGFLT_ALLOW, NULL);
    memset(&nid, 0, sizeof nid);
    nid.cbSize = sizeof nid;
    nid.hWnd = wnd;
    nid.uID = 1;
    nid.uCallbackMessage = WM_TRAY;
    InterlockedExchange(&ready, 1);
    add_icon();
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return 1;
}

void tray_set(int state, int flags, const wchar_t *status) {
    if (!ready) return;
    EnterCriticalSection(&cs);
    curState = state;
    curFlags = flags;
    wcsncpy(curStatus, status, 127);
    curStatus[127] = 0;
    LeaveCriticalSection(&cs);
    PostMessageW(wnd, WM_UPDATE, 0, 0);
}

void tray_balloon(const wchar_t *title, const wchar_t *text, int warning) {
    if (!ready) return;
    EnterCriticalSection(&cs);
    wcsncpy(balTitle, title, 63);
    wcsncpy(balText, text, 255);
    balWarn = warning;
    LeaveCriticalSection(&cs);
    PostMessageW(wnd, WM_BALLOON, 0, 0);
}

void tray_quit(void) {
    if (ready) PostMessageW(wnd, WM_CLOSE, 0, 0);
}
