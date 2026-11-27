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
static int curState;
static wchar_t curStatus[128] = L"AnyVPN Kill Switch";
static wchar_t balTitle[64], balText[256];
static int balWarn;

/* A filled circle icon: no image files needed. */
static HICON make_icon(COLORREF color) {
    const int S = 32;
    BITMAPV5HEADER h;
    memset(&h, 0, sizeof h);
    h.bV5Size = sizeof h; h.bV5Width = S; h.bV5Height = -S; h.bV5Planes = 1; h.bV5BitCount = 32;
    h.bV5Compression = BI_BITFIELDS;
    h.bV5RedMask = 0x00FF0000; h.bV5GreenMask = 0x0000FF00; h.bV5BlueMask = 0x000000FF; h.bV5AlphaMask = 0xFF000000;
    DWORD *px = NULL;
    HDC dc = GetDC(NULL);
    HBITMAP col = CreateDIBSection(dc, (BITMAPINFO *)&h, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    ReleaseDC(NULL, dc);
    HBITMAP mask = CreateBitmap(S, S, 1, 1, NULL);
    for (int y = 0; px && y < S; y++)
        for (int x = 0; x < S; x++) {
            int dx = 2 * x - S + 1, dy = 2 * y - S + 1, d = dx * dx + dy * dy;
            DWORD v = 0;
            if (d <= 30 * 30) v = 0xFF000000u | (GetRValue(color) << 16) | (GetGValue(color) << 8) | GetBValue(color);
            if (d <= 30 * 30 && d > 25 * 25) v = 0xFFFFFFFFu;
            px[y * S + x] = v;
        }
    ICONINFO ii = {TRUE, 0, 0, mask, col};
    HICON ic = CreateIconIndirect(&ii);
    DeleteObject(col);
    DeleteObject(mask);
    return ic;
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
    int st;
    EnterCriticalSection(&cs);
    wcscpy(status, curStatus);
    st = curState;
    LeaveCriticalSection(&cs);
    AppendMenuW(m, MF_STRING | MF_GRAYED, 0, status);
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, TRAY_WINDOW, L"Open AnyVPN Kill Switch");
    AppendMenuW(m, MF_STRING | (st >= 2 ? 0 : MF_GRAYED), TRAY_APPROVE, L"Approve current address and reconnect...");
    AppendMenuW(m, MF_STRING, TRAY_CHECK, L"Check the address now");
    AppendMenuW(m, MF_STRING | (st == 3 ? MF_GRAYED : 0), TRAY_BLOCK, L"Block the Internet now");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, TRAY_PANEL, L"Text panel");
    AppendMenuW(m, MF_STRING, TRAY_UPDATES, L"Check for updates");
    AppendMenuW(m, MF_STRING, TRAY_SITE, L"Made by CloudTart - cloudtart.com");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, TRAY_STOP, L"Turn protection off and exit...");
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
        EnterCriticalSection(&cs);
        wcsncpy(b.szInfoTitle, balTitle, 63);
        wcsncpy(b.szInfo, balText, 255);
        b.dwInfoFlags = balWarn ? NIIF_WARNING : NIIF_INFO;
        LeaveCriticalSection(&cs);
        Shell_NotifyIconW(NIM_MODIFY, &b);
        return 0;
    }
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
    icons[0] = make_icon(RGB(130, 130, 130)); /* learning */
    icons[1] = make_icon(RGB(22, 163, 74));   /* protected */
    icons[2] = make_icon(RGB(234, 179, 8));   /* paused */
    icons[3] = make_icon(RGB(220, 38, 38));   /* blocked */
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

void tray_set(int state, const wchar_t *status) {
    if (!ready) return;
    EnterCriticalSection(&cs);
    curState = state;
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
