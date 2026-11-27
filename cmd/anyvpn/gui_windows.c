/* The window. It only shows what the protection program reports and passes the
   user's clicks to Go; it decides nothing itself. */
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <commctrl.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "native.h"

extern void goGUI(int action, wchar_t *arg);

#define CLASS_NAME L"AnyVPNMain"
#define TITLE L"AnyVPN Kill Switch"
#define WIN_W 860
#define WIN_H 604
#define HEADER_H 84
#define FOOTER_Y 544

#define WM_G_TEXT   (WM_APP + 20)
#define WM_G_COLOR  (WM_APP + 21)
#define WM_G_LIST   (WM_APP + 22)
#define WM_G_ENABLE (WM_APP + 23)
#define WM_G_FOLLOW (WM_APP + 24)
#define WM_G_ASK    (WM_APP + 25)
#define WM_G_MENU   (WM_APP + 26)
#define WM_G_CLOSE  (WM_APP + 27)

enum {
    ID_APPROVE = 101, ID_BLOCK, ID_CHECK, ID_PROGRAMS, ID_FOLLOW, ID_POWER, ID_UPDATE,
    ID_BLOCKED, ID_COUNTRY, ID_ADD_COUNTRY, ID_DEL_COUNTRY,
    ID_ROWS, ID_ROW_ALLOW, ID_ROW_BLOCK, ID_ROW_REMOVE, ID_RANGE, ID_ADD_RANGE,
    ID_INFO, ID_WARNING, ID_FOOT_SITE, ID_FOOT_CONTACT, ID_FOOT_VERSION
};

static HWND wnd;
static volatile LONG ready;
static int dpi = 96;
static HFONT font, fontSmall, fontTitle, fontDetail;
static HBRUSH white, footer;
static HBITMAP mark;
static int headerColor;
static wchar_t headline[160] = L"Starting", detail[600] = L"";
static int running, canApprove, rowSelected, blockedSelected;

#define S(v) MulDiv((v), dpi, 96)

static HWND item(int id) { return GetDlgItem(wnd, id); }

static HWND make(const wchar_t *cls, const wchar_t *text, DWORD style, DWORD ex,
                 int x, int y, int w, int h, int id, HFONT f) {
    HWND c = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(h),
                             wnd, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
    return c;
}

static void button(const wchar_t *text, int x, int y, int w, int h, int id) {
    make(L"BUTTON", text, WS_TABSTOP | BS_PUSHBUTTON, 0, x, y, w, h, id, font);
}

static void label(const wchar_t *text, int x, int y, int w, int h, int id, HFONT f) {
    make(L"STATIC", text, SS_NOPREFIX, 0, x, y, w, h, id, f);
}

static void link(const wchar_t *text, int x, int y, int w, int h, int id, HFONT f) {
    make(WC_LINK, text, WS_TABSTOP, 0, x, y, w, h, id, f);
}

static void column(HWND list, int i, const wchar_t *name, int width) {
    LVCOLUMNW c;
    memset(&c, 0, sizeof c);
    c.mask = LVCF_TEXT | LVCF_WIDTH;
    c.pszText = (wchar_t *)name;
    c.cx = S(width);
    SendMessageW(list, LVM_INSERTCOLUMNW, i, (LPARAM)&c);
}

static void create_controls(const wchar_t *version) {
    button(L"", 640, 27, 204, 30, ID_UPDATE);
    ShowWindow(item(ID_UPDATE), SW_HIDE);

    button(L"Approve address", 16, 96, 132, 30, ID_APPROVE);
    button(L"Block now", 154, 96, 100, 30, ID_BLOCK);
    button(L"Check now", 260, 96, 100, 30, ID_CHECK);
    button(L"VPN program \x25BE", 366, 96, 120, 30, ID_PROGRAMS);
    label(L"Accept:", 500, 103, 50, 18, 0, font);
    make(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 0, 550, 99, 170, 200, ID_FOLLOW, font);
    SendMessageW(item(ID_FOLLOW), CB_ADDSTRING, 0, (LPARAM)L"Only this address");
    SendMessageW(item(ID_FOLLOW), CB_ADDSTRING, 0, (LPARAM)L"Same country");
    SendMessageW(item(ID_FOLLOW), CB_ADDSTRING, 0, (LPARAM)L"Same country + provider");
    button(L"Turn off", 730, 96, 114, 30, ID_POWER);

    make(L"BUTTON", L"No Internet from these countries", BS_GROUPBOX, 0, 16, 138, 244, 332, 0, font);
    make(L"LISTBOX", L"", WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, WS_EX_CLIENTEDGE,
         26, 160, 224, 232, ID_BLOCKED, font);
    make(L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0, 26, 401, 156, 320, ID_COUNTRY, font);
    SendMessageW(item(ID_COUNTRY), CB_SETCUEBANNER, 0, (LPARAM)L"Choose a country" L"\x2026");
    button(L"Block", 188, 400, 62, 26, ID_ADD_COUNTRY);
    button(L"Allow selected country again", 26, 434, 224, 28, ID_DEL_COUNTRY);

    make(L"BUTTON", L"Accepted addresses", BS_GROUPBOX, 0, 270, 138, 574, 332, 0, font);
    HWND rows = make(WC_LISTVIEW, L"", WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, WS_EX_CLIENTEDGE,
                     280, 160, 554, 232, ID_ROWS, font);
    SendMessageW(rows, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    column(rows, 0, L"Address", 112);
    column(rows, 1, L"Country", 90);
    column(rows, 2, L"Provider", 152);
    column(rows, 3, L"Status", 98);
    column(rows, 4, L"Last used", 80);
    button(L"Always allow", 280, 400, 108, 26, ID_ROW_ALLOW);
    button(L"Never allow", 394, 400, 108, 26, ID_ROW_BLOCK);
    button(L"Remove", 508, 400, 90, 26, ID_ROW_REMOVE);
    make(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 280, 436, 250, 24, ID_RANGE, font);
    SendMessageW(item(ID_RANGE), EM_SETCUEBANNER, TRUE, (LPARAM)L"Address or range, e.g. 203.0.113.0/24");
    button(L"Always allow this", 536, 435, 130, 26, ID_ADD_RANGE);

    label(L"", 18, 482, 826, 18, ID_INFO, fontSmall);
    label(L"", 18, 504, 826, 34, ID_WARNING, font);

    link(L"Made by CloudTart  \x00B7  <a>cloudtart.com</a>", 64, 554, 560, 19, ID_FOOT_SITE, font);
    link(L"Web Design \x00B7 SEO \x00B7 Digital Marketing  \x2014  Need a website or better Google rankings? <a>Talk to CloudTart.</a>",
         64, 576, 640, 19, ID_FOOT_CONTACT, fontSmall);
    wchar_t v[160];
    _snwprintf(v, 159, L"v%ls  \x00B7  <a>Check for updates</a>", version);
    v[159] = 0;
    link(v, 700, 554, 150, 19, ID_FOOT_VERSION, fontSmall);
}

static void enable_controls(void) {
    EnableWindow(item(ID_APPROVE), running && canApprove);
    EnableWindow(item(ID_BLOCK), running);
    EnableWindow(item(ID_CHECK), running);
    EnableWindow(item(ID_PROGRAMS), running);
    EnableWindow(item(ID_FOLLOW), running);
    EnableWindow(item(ID_COUNTRY), running);
    EnableWindow(item(ID_ADD_COUNTRY), running);
    EnableWindow(item(ID_DEL_COUNTRY), running && blockedSelected);
    EnableWindow(item(ID_ROW_ALLOW), running && rowSelected);
    EnableWindow(item(ID_ROW_BLOCK), running && rowSelected);
    EnableWindow(item(ID_ROW_REMOVE), running && rowSelected);
    EnableWindow(item(ID_RANGE), running);
    EnableWindow(item(ID_ADD_RANGE), running);
}

static void selected_row(wchar_t *out, int cap) {
    HWND list = item(ID_ROWS);
    out[0] = 0;
    int i = (int)SendMessageW(list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED);
    if (i < 0) return;
    LVITEMW it;
    memset(&it, 0, sizeof it);
    it.pszText = out;
    it.cchTextMax = cap;
    SendMessageW(list, LVM_GETITEMTEXTW, i, (LPARAM)&it);
}

/* lines of tab separated fields: address, country, provider, status, last used */
static void fill_rows(const wchar_t *text) {
    HWND list = item(ID_ROWS);
    wchar_t keep[128];
    selected_row(keep, 128);
    int top = (int)SendMessageW(list, LVM_GETTOPINDEX, 0, 0);
    int page = (int)SendMessageW(list, LVM_GETCOUNTPERPAGE, 0, 0);
    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
    wchar_t *copy = _wcsdup(text);
    int row = 0, reselect = -1;
    for (wchar_t *line = copy; line && *line; row++) {
        wchar_t *next = wcschr(line, L'\n');
        if (next) *next++ = 0;
        wchar_t *field = line;
        for (int col = 0; col < 5 && field; col++) {
            wchar_t *tab = wcschr(field, L'\t');
            if (tab) *tab++ = 0;
            LVITEMW it;
            memset(&it, 0, sizeof it);
            it.mask = LVIF_TEXT;
            it.iItem = row;
            it.iSubItem = col;
            it.pszText = field;
            SendMessageW(list, col == 0 ? LVM_INSERTITEMW : LVM_SETITEMW, 0, (LPARAM)&it);
            if (col == 0 && keep[0] && wcscmp(keep, field) == 0) reselect = row;
            field = tab;
        }
        line = next;
    }
    free(copy);
    if (reselect >= 0) {
        LVITEMW it;
        memset(&it, 0, sizeof it);
        it.stateMask = it.state = LVIS_SELECTED | LVIS_FOCUSED;
        SendMessageW(list, LVM_SETITEMSTATE, reselect, (LPARAM)&it);
    }
    rowSelected = reselect >= 0;
    if (top > 0 && page > 0 && row > 0)
        SendMessageW(list, LVM_ENSUREVISIBLE, top + page - 1 < row ? top + page - 1 : row - 1, FALSE);
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(list, NULL, TRUE);
    enable_controls();
}

/* one entry per line, into a list box or combo box */
static void fill_strings(HWND list, UINT reset, UINT add, UINT getCur, UINT getText, UINT setCur, const wchar_t *text) {
    wchar_t keep[200] = L"";
    int i = (int)SendMessageW(list, getCur, 0, 0);
    if (i >= 0) SendMessageW(list, getText, i, (LPARAM)keep);
    SendMessageW(list, reset, 0, 0);
    wchar_t *copy = _wcsdup(text);
    for (wchar_t *line = copy; line && *line;) {
        wchar_t *next = wcschr(line, L'\n');
        if (next) *next++ = 0;
        int at = (int)SendMessageW(list, add, 0, (LPARAM)line);
        if (keep[0] && wcscmp(keep, line) == 0) SendMessageW(list, setCur, at, 0);
        line = next;
    }
    free(copy);
}

static void set_text(int field, const wchar_t *text) {
    switch (field) {
    case UI_HEADLINE: wcsncpy(headline, text, 159); break;
    case UI_DETAIL: wcsncpy(detail, text, 599); break;
    case UI_INFO: SetWindowTextW(item(ID_INFO), text); return;
    case UI_WARNING: SetWindowTextW(item(ID_WARNING), text); return;
    case UI_POWER_BUTTON: SetWindowTextW(item(ID_POWER), text); return;
    case UI_UPDATE_BUTTON:
        SetWindowTextW(item(ID_UPDATE), text);
        ShowWindow(item(ID_UPDATE), *text ? SW_SHOW : SW_HIDE);
        break;
    default: return;
    }
    RECT r = {0, 0, S(WIN_W), S(HEADER_H)};
    InvalidateRect(wnd, &r, FALSE);
}

static void paint(HWND h) {
    static const COLORREF colors[4] = {RGB(95, 99, 104), RGB(21, 128, 67), RGB(168, 118, 0), RGB(185, 36, 36)};
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(h, &ps);
    RECT r = {0, 0, S(WIN_W), S(HEADER_H)};
    HBRUSH b = CreateSolidBrush(colors[headerColor & 3]);
    FillRect(dc, &r, b);
    DeleteObject(b);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    int right = IsWindowVisible(item(ID_UPDATE)) ? 628 : 844;
    HGDIOBJ old = SelectObject(dc, fontTitle);
    RECT t = {S(18), S(10), S(right), S(48)};
    DrawTextW(dc, headline, -1, &t, DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    SelectObject(dc, fontDetail);
    RECT d = {S(19), S(52), S(right), S(78)};
    DrawTextW(dc, detail, -1, &d, DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);

    RECT f = {0, S(FOOTER_Y), S(WIN_W), S(WIN_H)};
    FillRect(dc, &f, footer);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(222, 210, 199));
    HGDIOBJ oldPen = SelectObject(dc, pen);
    MoveToEx(dc, 0, S(FOOTER_Y), NULL);
    LineTo(dc, S(WIN_W), S(FOOTER_Y));
    SelectObject(dc, oldPen);
    DeleteObject(pen);
    if (mark) {
        HDC mem = CreateCompatibleDC(dc);
        HGDIOBJ prev = SelectObject(mem, mark);
        BITMAP bm;
        GetObjectW(mark, sizeof bm, &bm);
        SetStretchBltMode(dc, HALFTONE);
        SetBrushOrgEx(dc, 0, 0, NULL);
        StretchBlt(dc, S(14), S(FOOTER_Y + 9), S(42), S(42), mem, 0, 0, bm.bmWidth, bm.bmHeight, SRCCOPY);
        SelectObject(mem, prev);
        DeleteDC(mem);
    }
    SelectObject(dc, old);
    EndPaint(h, &ps);
}

static int show_menu(const wchar_t *text) {
    HMENU m = CreatePopupMenu();
    wchar_t *copy = _wcsdup(text);
    int n = 0;
    for (wchar_t *line = copy; line && *line;) {
        wchar_t *next = wcschr(line, L'\n');
        if (next) *next++ = 0;
        n++;
        wchar_t kind = line[0];
        wchar_t *label = line[1] == L'\t' ? line + 2 : L"";
        if (kind == L's') AppendMenuW(m, MF_SEPARATOR, 0, NULL);
        else if (kind == L'h') AppendMenuW(m, MF_STRING | MF_GRAYED, 0, label);
        else AppendMenuW(m, MF_STRING | (kind == L'c' ? MF_CHECKED : 0), n, label);
        line = next;
    }
    free(copy);
    RECT r;
    GetWindowRect(item(ID_PROGRAMS), &r);
    int chosen = TrackPopupMenu(m, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN, r.left, r.bottom, 0, wnd, NULL);
    DestroyMenu(m);
    return chosen;
}

static void emit(int action, const wchar_t *arg) { goGUI(action, (wchar_t *)arg); }

static void command(int id, int code) {
    wchar_t text[300] = L"";
    switch (id) {
    case ID_APPROVE: emit(UI_APPROVE, L""); break;
    case ID_BLOCK: emit(UI_BLOCK, L""); break;
    case ID_CHECK: emit(UI_CHECK, L""); break;
    case ID_PROGRAMS: emit(UI_PROGRAMS, L""); break;
    case ID_POWER: emit(UI_POWER, L""); break;
    case ID_UPDATE: emit(UI_UPDATE, L""); break;
    case ID_FOLLOW:
        if (code == CBN_SELCHANGE) {
            _snwprintf(text, 8, L"%d", (int)SendMessageW(item(ID_FOLLOW), CB_GETCURSEL, 0, 0));
            emit(UI_FOLLOW, text);
        }
        break;
    case ID_BLOCKED:
        if (code == LBN_SELCHANGE) {
            blockedSelected = SendMessageW(item(ID_BLOCKED), LB_GETCURSEL, 0, 0) >= 0;
            enable_controls();
        }
        break;
    case ID_ADD_COUNTRY: {
        int i = (int)SendMessageW(item(ID_COUNTRY), CB_GETCURSEL, 0, 0);
        if (i >= 0 && SendMessageW(item(ID_COUNTRY), CB_GETLBTEXTLEN, i, 0) < 299) {
            SendMessageW(item(ID_COUNTRY), CB_GETLBTEXT, i, (LPARAM)text);
            emit(UI_ADD_COUNTRY, text);
        }
        break;
    }
    case ID_DEL_COUNTRY: {
        int i = (int)SendMessageW(item(ID_BLOCKED), LB_GETCURSEL, 0, 0);
        if (i >= 0 && SendMessageW(item(ID_BLOCKED), LB_GETTEXTLEN, i, 0) < 299) {
            SendMessageW(item(ID_BLOCKED), LB_GETTEXT, i, (LPARAM)text);
            emit(UI_DEL_COUNTRY, text);
        }
        break;
    }
    case ID_ROW_ALLOW: case ID_ROW_BLOCK: case ID_ROW_REMOVE:
        selected_row(text, 299);
        if (text[0]) emit(id == ID_ROW_ALLOW ? UI_ROW_ALLOW : id == ID_ROW_BLOCK ? UI_ROW_BLOCK : UI_ROW_REMOVE, text);
        break;
    case ID_ADD_RANGE:
        GetWindowTextW(item(ID_RANGE), text, 299);
        if (text[0]) {
            emit(UI_ADD_RANGE, text);
            SetWindowTextW(item(ID_RANGE), L"");
        }
        break;
    }
}

static LRESULT CALLBACK proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
    case WM_PAINT:
        paint(h);
        return 0;
    case WM_COMMAND:
        command(LOWORD(w), HIWORD(w));
        return 0;
    case WM_NOTIFY: {
        NMHDR *n = (NMHDR *)l;
        if (n->idFrom == ID_ROWS && n->code == LVN_ITEMCHANGED) {
            wchar_t text[128];
            selected_row(text, 128);
            rowSelected = text[0] != 0;
            enable_controls();
        } else if (n->code == NM_CLICK || n->code == NM_RETURN) {
            if (n->idFrom == ID_FOOT_SITE) emit(UI_SITE, L"");
            if (n->idFrom == ID_FOOT_CONTACT) emit(UI_CONTACT, L"");
            if (n->idFrom == ID_FOOT_VERSION) emit(UI_CHECK_UPDATE, L"");
        }
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        int id = GetDlgCtrlID((HWND)l);
        int onFooter = id == ID_FOOT_SITE || id == ID_FOOT_CONTACT || id == ID_FOOT_VERSION;
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, id == ID_INFO ? RGB(110, 110, 110) : id == ID_WARNING ? RGB(176, 88, 0)
                         : onFooter ? RGB(88, 70, 60) : RGB(25, 25, 25));
        SetBkColor(dc, onFooter ? RGB(247, 243, 239) : RGB(255, 255, 255));
        return (LRESULT)(onFooter ? footer : white);
    }
    case WM_G_TEXT: set_text((int)w, (const wchar_t *)l); return 0;
    case WM_G_COLOR: {
        headerColor = (int)w;
        RECT r = {0, 0, S(WIN_W), S(HEADER_H)};
        InvalidateRect(h, &r, FALSE);
        return 0;
    }
    case WM_G_LIST:
        if (w == UI_LIST_ROWS) fill_rows((const wchar_t *)l);
        if (w == UI_LIST_COUNTRIES)
            fill_strings(item(ID_COUNTRY), CB_RESETCONTENT, CB_ADDSTRING, CB_GETCURSEL, CB_GETLBTEXT, CB_SETCURSEL, (const wchar_t *)l);
        if (w == UI_LIST_BLOCKED) {
            fill_strings(item(ID_BLOCKED), LB_RESETCONTENT, LB_ADDSTRING, LB_GETCURSEL, LB_GETTEXT, LB_SETCURSEL, (const wchar_t *)l);
            blockedSelected = SendMessageW(item(ID_BLOCKED), LB_GETCURSEL, 0, 0) >= 0;
            enable_controls();
        }
        return 0;
    case WM_G_ENABLE:
        running = (int)w;
        canApprove = (int)l;
        enable_controls();
        return 0;
    case WM_G_FOLLOW:
        if (!SendMessageW(item(ID_FOLLOW), CB_GETDROPPEDSTATE, 0, 0))
            SendMessageW(item(ID_FOLLOW), CB_SETCURSEL, w, 0);
        return 0;
    case WM_G_ASK:
        return MessageBoxW(h, (const wchar_t *)l, TITLE,
                           w ? MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION : MB_OK | MB_ICONINFORMATION) == IDYES;
    case WM_G_MENU:
        return show_menu((const wchar_t *)l);
    case WM_G_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        InterlockedExchange(&ready, 0);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

int gui_focus_existing(void) {
    HWND other = FindWindowW(CLASS_NAME, NULL);
    if (!other) return 0;
    if (IsIconic(other)) ShowWindow(other, SW_RESTORE);
    SetForegroundWindow(other);
    return 1;
}

static HFONT make_font(int points, int weight) {
    return CreateFontW(-MulDiv(points, dpi, 72), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                       CLEARTYPE_QUALITY, 0, L"Segoe UI");
}

/* Creates the window and runs until it is closed. */
void gui_run(const wchar_t *version) {
    HINSTANCE inst = GetModuleHandleW(NULL);
    INITCOMMONCONTROLSEX cc = {sizeof cc, ICC_LISTVIEW_CLASSES | ICC_LINK_CLASS | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&cc);
    HDC screen = GetDC(NULL);
    dpi = GetDeviceCaps(screen, LOGPIXELSY);
    ReleaseDC(NULL, screen);

    font = make_font(9, FW_NORMAL);
    fontSmall = make_font(8, FW_NORMAL);
    fontTitle = make_font(18, FW_SEMIBOLD);
    fontDetail = make_font(10, FW_NORMAL);
    white = CreateSolidBrush(RGB(255, 255, 255));
    footer = CreateSolidBrush(RGB(247, 243, 239));
    mark = (HBITMAP)LoadImageW(inst, MAKEINTRESOURCEW(2), IMAGE_BITMAP, 0, 0, LR_CREATEDIBSECTION);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = proc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = white;
    wc.lpszClassName = CLASS_NAME;
    RegisterClassW(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT r = {0, 0, S(WIN_W), S(WIN_H)};
    AdjustWindowRect(&r, style, FALSE);
    int cx = r.right - r.left, cy = r.bottom - r.top;
    int x = (GetSystemMetrics(SM_CXSCREEN) - cx) / 2, y = (GetSystemMetrics(SM_CYSCREEN) - cy) / 2;
    wnd = CreateWindowExW(0, CLASS_NAME, TITLE, style, x > 0 ? x : 0, y > 0 ? y : 0, cx, cy, NULL, NULL, inst, NULL);
    if (!wnd) return;
    create_controls(version);
    enable_controls();
    ShowWindow(wnd, SW_SHOWNORMAL);
    SetForegroundWindow(wnd);
    InterlockedExchange(&ready, 1);
    emit(UI_READY, L"");

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (IsDialogMessageW(wnd, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* The functions below are called from other threads: SendMessage hands the work
   to the window's thread and waits for it. */
static LRESULT post(UINT msg, WPARAM w, LPARAM l) { return ready ? SendMessageW(wnd, msg, w, l) : 0; }

void gui_text(int field, const wchar_t *text) { post(WM_G_TEXT, field, (LPARAM)text); }
void gui_color(int color) { post(WM_G_COLOR, color, 0); }
void gui_list(int list, const wchar_t *lines) { post(WM_G_LIST, list, (LPARAM)lines); }
void gui_enable(int isRunning, int approvable) { post(WM_G_ENABLE, isRunning, approvable); }
void gui_follow(int index) { post(WM_G_FOLLOW, index, 0); }
int  gui_ask(const wchar_t *text, int yesNo) { return (int)post(WM_G_ASK, yesNo, (LPARAM)text); }
int  gui_menu(const wchar_t *lines) { return (int)post(WM_G_MENU, 0, (LPARAM)lines); }
void gui_close(void) { if (ready) PostMessageW(wnd, WM_G_CLOSE, 0, 0); }
