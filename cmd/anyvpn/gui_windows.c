/* The window. It only shows what the protection program reports and passes the
   user's clicks to Go; it decides nothing itself. */
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <objbase.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "native.h"

extern void goGUI(int action, wchar_t *arg);

#define CLASS_NAME L"AnyVPNMain"
#define TITLE L"AnyVPN Kill Switch"
#define WIN_W 1080
#define WIN_H 640
#define HEADER_H 84
#define FOOTER_Y 580

#define WM_G_TEXT      (WM_APP + 20)
#define WM_G_COLOR     (WM_APP + 21)
#define WM_G_LIST      (WM_APP + 22)
#define WM_G_ENABLE    (WM_APP + 23)
#define WM_G_ASK       (WM_APP + 25)
#define WM_G_MENU      (WM_APP + 26)
#define WM_G_CLOSE     (WM_APP + 27)
#define WM_G_AUTOSTART (WM_APP + 28)
#define WM_G_RANGE     (WM_APP + 29)
#define WM_G_BROWSE    (WM_APP + 30)
#define WM_G_NIC_LIST   (WM_APP + 31)
#define WM_G_NIC_STATUS (WM_APP + 32)
#define WM_G_NIC_BUSY   (WM_APP + 33)
#define WM_G_NIC_ASK    (WM_APP + 34)
#define WM_G_LOCATION   (WM_APP + 35)

#define NIC_CLASS L"AnyVPNAdapters"
#define NIC_W 800
#define NIC_H 466
#define NIC_MAX 128

enum {
    ID_APPROVE = 101, ID_BLOCK, ID_CHECK, ID_PROGRAMS, ID_POWER, ID_UPDATE,
    ID_BLOCKED, ID_COUNTRY, ID_ADD_COUNTRY, ID_DEL_COUNTRY,
    ID_ALWAYS, ID_ALWAYS_COUNTRY, ID_ADD_ALWAYS, ID_DEL_ALWAYS,
    ID_ROWS, ID_ROW_ALLOW, ID_ROW_BLOCK, ID_ROW_REMOVE, ID_RANGE_SIZE, ID_RANGE, ID_ADD_RANGE, ID_RANGE_HINT,
    ID_GUARD, ID_ADD_GUARD, ID_DEL_GUARD, ID_SITES, ID_SITE, ID_ADD_SITE, ID_DEL_SITE, ID_AUTOSTART,
    ID_HINT, ID_INFO, ID_WARNING, ID_FOOT_SITE, ID_FOOT_CONTACT, ID_FOOT_VERSION, ID_NICS, ID_LOCATION,
    ID_NIC_INTRO = 301, ID_NIC_LIST, ID_NIC_ENABLE, ID_NIC_DISABLE, ID_NIC_PREFER, ID_NIC_AUTO,
    ID_NIC_SETTINGS, ID_NIC_CLOSE, ID_NIC_STATUS, ID_NIC_HIDE, ID_NIC_SHOW_HIDDEN
};

static HWND wnd;
static volatile LONG ready;
static int dpi = 96;
static HFONT font, fontSmall, fontTitle, fontDetail;
static HBRUSH white, footer;
static HBITMAP mark;
static HICON bigIcons[4], smallIcons[4];
static int headerColor;
static wchar_t headline[160] = L"Starting", detail[600] = L"";
static int running, canApprove, protecting, rowsSelected, blockedSelected, alwaysSelected, guardSelected, siteSelected;
static int filling; /* the list is being rewritten: selection changes are not the user's */
static int locationOn; /* Windows location services are on: a pin and a note in the footer */

#define S(v) MulDiv((v), dpi, 96)

static HWND item(int id) { return GetDlgItem(wnd, id); }

static HWND child(HWND parent, const wchar_t *cls, const wchar_t *text, DWORD style, DWORD ex,
                  int x, int y, int w, int h, int id, HFONT f) {
    HWND c = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, S(x), S(y), S(w), S(h),
                             parent, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
    SendMessageW(c, WM_SETFONT, (WPARAM)f, TRUE);
    return c;
}

static HWND make(const wchar_t *cls, const wchar_t *text, DWORD style, DWORD ex,
                 int x, int y, int w, int h, int id, HFONT f) {
    return child(wnd, cls, text, style, ex, x, y, w, h, id, f);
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

static void group(const wchar_t *text, int x, int y, int w, int h) {
    make(L"BUTTON", text, BS_GROUPBOX, 0, x, y, w, h, 0, font);
}

static void listbox(int x, int y, int w, int h, int id) {
    make(L"LISTBOX", L"", WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, WS_EX_CLIENTEDGE,
         x, y, w, h, id, font);
}

static void combo(int x, int y, int w, int id, const wchar_t *cue) {
    make(L"COMBOBOX", L"", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0, x, y, w, 320, id, font);
    if (cue) SendMessageW(item(id), CB_SETCUEBANNER, 0, (LPARAM)cue);
}

static void column(HWND list, int i, const wchar_t *name, int width) {
    LVCOLUMNW c;
    memset(&c, 0, sizeof c);
    c.mask = LVCF_TEXT | LVCF_WIDTH;
    c.pszText = (wchar_t *)name;
    c.cx = S(width);
    SendMessageW(list, LVM_INSERTCOLUMNW, i, (LPARAM)&c);
}

/* Width in pixels of a text in a font. */
static int text_width(HFONT f, const wchar_t *text) {
    HDC dc = GetDC(wnd);
    HGDIOBJ old = SelectObject(dc, f);
    SIZE z = {0, 0};
    GetTextExtentPoint32W(dc, text, (int)wcslen(text), &z);
    SelectObject(dc, old);
    ReleaseDC(wnd, dc);
    return z.cx;
}

#define LOCATION_TEXT L"Location is on: this computer can be located"
#define CONTACT_TEXT L"Web Design \x00B7 SEO \x00B7 Digital Marketing  \x2014  Need a website or better Google rankings? "
#define CONTACT_LINK L"Talk to CloudTart."

/* The note about location services, bottom right, with a pin painted before it.
   Hidden until Windows reports them on. */
static RECT locationPin;
static void location_note(void) {
    const wchar_t *link = L"  \x00B7  <a>Settings</a>";
    wchar_t text[200];
    _snwprintf(text, 199, L"%ls%ls", LOCATION_TEXT, link);
    text[199] = 0;
    int w = text_width(fontSmall, LOCATION_TEXT L"  \x00B7  Settings") + S(6);
    int right = S(WIN_W - 14), x = right - w, y = S(612);
    HWND c = CreateWindowExW(0, WC_LINK, text, WS_CHILD | WS_TABSTOP, x, y, w, S(19), wnd,
                             (HMENU)(INT_PTR)ID_LOCATION, GetModuleHandleW(NULL), NULL);
    SendMessageW(c, WM_SETFONT, (WPARAM)fontSmall, TRUE);
    SetRect(&locationPin, x - S(16), y + S(1), x - S(4), y + S(17));
    /* the line of the contact link ends before the note */
    int contact = text_width(fontSmall, CONTACT_TEXT CONTACT_LINK) + S(8);
    int room = locationPin.left - S(12) - S(64);
    SetWindowPos(item(ID_FOOT_CONTACT), NULL, 0, 0, contact < room ? contact : room, S(19),
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);

    HWND tip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
                               CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, wnd, NULL,
                               GetModuleHandleW(NULL), NULL);
    if (tip) {
        TOOLINFOW ti;
        memset(&ti, 0, sizeof ti);
        ti.cbSize = sizeof ti;
        ti.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
        ti.hwnd = wnd;
        ti.uId = (UINT_PTR)c;
        ti.lpszText = L"The location services of Windows are on. Windows, and the apps it allows, can tell "
                      L"where this computer is from the Wi-Fi networks around it, also while a VPN hides "
                      L"your address. Turn them off in Settings if you do not need them.";
        SendMessageW(tip, TTM_SETMAXTIPWIDTH, 0, S(360));
        SendMessageW(tip, TTM_ADDTOOLW, 0, (LPARAM)&ti);
        SendMessageW(tip, TTM_SETDELAYTIME, TTDT_AUTOPOP, 20000);
    }
}

/* A map pin: a round head and a point below it. */
static void paint_pin(HDC dc, const RECT *r) {
    int w = r->right - r->left, h = r->bottom - r->top;
    HBRUSH b = CreateSolidBrush(RGB(176, 88, 0));
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(176, 88, 0));
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, pen);
    int d = w; /* the head is as wide as the pin */
    POINT tip[3] = {{r->left + w / 7, r->top + d * 5 / 8}, {r->right - w / 7, r->top + d * 5 / 8},
                    {r->left + w / 2, r->bottom - 1}};
    Polygon(dc, tip, 3);
    Ellipse(dc, r->left, r->top, r->right, r->top + d);
    HBRUSH hole = CreateSolidBrush(RGB(247, 243, 239));
    SelectObject(dc, hole);
    SelectObject(dc, GetStockObject(NULL_PEN));
    Ellipse(dc, r->left + w * 3 / 10, r->top + d * 3 / 10, r->right - w * 3 / 10 + 1, r->top + d * 7 / 10 + 1);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(hole);
    DeleteObject(b);
    DeleteObject(pen);
    (void)h;
}

static void create_controls(const wchar_t *version) {
    button(L"", WIN_W - 220, 27, 204, 30, ID_UPDATE);
    ShowWindow(item(ID_UPDATE), SW_HIDE);

    button(L"Approve address", 16, 96, 132, 30, ID_APPROVE);
    button(L"Block now", 154, 96, 100, 30, ID_BLOCK);
    button(L"Check now", 260, 96, 100, 30, ID_CHECK);
    button(L"VPN program \x25BE", 366, 96, 120, 30, ID_PROGRAMS);
    button(L"Network adapters\x2026", 498, 96, 150, 30, ID_NICS);
    button(L"Turn off", WIN_W - 130, 96, 114, 30, ID_POWER);

    /* countries */
    group(L"No Internet from these countries", 16, 138, 240, 170);
    listbox(26, 158, 220, 82, ID_BLOCKED);
    combo(26, 248, 150, ID_COUNTRY, L"Choose a country" L"\x2026");
    button(L"Block", 182, 247, 64, 26, ID_ADD_COUNTRY);
    button(L"Remove selected", 26, 277, 220, 26, ID_DEL_COUNTRY);

    group(L"Always allow these countries", 16, 316, 240, 170);
    listbox(26, 336, 220, 82, ID_ALWAYS);
    combo(26, 426, 150, ID_ALWAYS_COUNTRY, L"Choose a country" L"\x2026");
    button(L"Allow", 182, 425, 64, 26, ID_ADD_ALWAYS);
    button(L"Remove selected", 26, 455, 220, 26, ID_DEL_ALWAYS);

    /* addresses */
    group(L"Accepted addresses", 266, 138, 578, 348);
    HWND rows = make(WC_LISTVIEW, L"", WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS, WS_EX_CLIENTEDGE,
                     276, 158, 558, 206, ID_ROWS, font);
    SendMessageW(rows, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    column(rows, 0, L"Address", 112);
    column(rows, 1, L"Country", 82);
    column(rows, 2, L"Provider", 134);
    column(rows, 3, L"Status", 112);
    column(rows, 4, L"Last used", 96);
    button(L"Always allow", 276, 372, 108, 26, ID_ROW_ALLOW);
    button(L"Never allow", 390, 372, 108, 26, ID_ROW_BLOCK);
    button(L"Remove", 504, 372, 90, 26, ID_ROW_REMOVE);
    label(L"Ctrl or Shift selects several", 606, 378, 200, 16, ID_HINT, fontSmall);

    label(L"Range from the selected rows:", 276, 413, 170, 18, 0, font);
    make(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, 0, 448, 409, 386, 200, ID_RANGE_SIZE, font);
    SendMessageW(item(ID_RANGE_SIZE), CB_ADDSTRING, 0, (LPARAM)L"256 addresses around each (/24)");
    SendMessageW(item(ID_RANGE_SIZE), CB_ADDSTRING, 0, (LPARAM)L"65,536 addresses around each (/16)");
    SendMessageW(item(ID_RANGE_SIZE), CB_ADDSTRING, 0, (LPARAM)L"Just wide enough for all selected");
    SendMessageW(item(ID_RANGE_SIZE), CB_SETCURSEL, 0, 0);
    make(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 276, 440, 384, 24, ID_RANGE, font);
    SendMessageW(item(ID_RANGE), EM_SETCUEBANNER, TRUE, (LPARAM)L"Select rows above, or type e.g. 203.0.113.0/24");
    button(L"Always allow this range", 666, 439, 168, 26, ID_ADD_RANGE);
    label(L"", 276, 467, 558, 16, ID_RANGE_HINT, fontSmall);

    /* what works only while protected */
    group(L"Programs only while protected", 854, 138, 210, 170);
    listbox(864, 158, 190, 82, ID_GUARD);
    button(L"Add programs\x2026 \x25BE", 864, 247, 190, 26, ID_ADD_GUARD);
    button(L"Remove selected", 864, 277, 190, 26, ID_DEL_GUARD);

    group(L"Sites only while protected", 854, 316, 210, 170);
    listbox(864, 336, 190, 82, ID_SITES);
    make(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 864, 426, 126, 24, ID_SITE, font);
    SendMessageW(item(ID_SITE), EM_SETCUEBANNER, TRUE, (LPARAM)L"example.com");
    button(L"Add site", 996, 425, 58, 26, ID_ADD_SITE);
    button(L"Remove selected", 864, 455, 190, 26, ID_DEL_SITE);

    make(L"BUTTON", L"Start with Windows and protect the Internet from the beginning", WS_TABSTOP | BS_CHECKBOX, 0,
         18, 494, 520, 20, ID_AUTOSTART, font);
    label(L"", 18, 520, WIN_W - 36, 18, ID_INFO, fontSmall);
    label(L"", 18, 542, WIN_W - 36, 34, ID_WARNING, font);

    link(L"Made by CloudTart  \x00B7  <a>cloudtart.com</a>", 64, 590, 560, 19, ID_FOOT_SITE, font);
    link(CONTACT_TEXT L"<a>" CONTACT_LINK L"</a>", 64, 612, 700, 19, ID_FOOT_CONTACT, fontSmall);
    wchar_t v[160];
    _snwprintf(v, 159, L"v%ls  \x00B7  <a>Check for updates</a>", version);
    v[159] = 0;
    link(v, WIN_W - 170, 590, 156, 19, ID_FOOT_VERSION, fontSmall);
    location_note();
}

static void enable_controls(void) {
    EnableWindow(item(ID_APPROVE), protecting && canApprove);
    EnableWindow(item(ID_BLOCK), protecting);
    EnableWindow(item(ID_CHECK), protecting);
    EnableWindow(item(ID_PROGRAMS), running);
    EnableWindow(item(ID_COUNTRY), running);
    EnableWindow(item(ID_ADD_COUNTRY), running);
    EnableWindow(item(ID_DEL_COUNTRY), running && blockedSelected);
    EnableWindow(item(ID_ALWAYS_COUNTRY), running);
    EnableWindow(item(ID_ADD_ALWAYS), running);
    EnableWindow(item(ID_DEL_ALWAYS), running && alwaysSelected);
    EnableWindow(item(ID_ROW_ALLOW), running && rowsSelected);
    EnableWindow(item(ID_ROW_BLOCK), running && rowsSelected);
    EnableWindow(item(ID_ROW_REMOVE), running && rowsSelected);
    EnableWindow(item(ID_RANGE_SIZE), running);
    EnableWindow(item(ID_RANGE), running);
    EnableWindow(item(ID_ADD_RANGE), running);
    EnableWindow(item(ID_ADD_GUARD), running);
    EnableWindow(item(ID_DEL_GUARD), running && guardSelected);
    EnableWindow(item(ID_SITE), running);
    EnableWindow(item(ID_ADD_SITE), running);
    EnableWindow(item(ID_DEL_SITE), running && siteSelected);
    EnableWindow(item(ID_AUTOSTART), running);
}

static void emit(int action, const wchar_t *arg) { goGUI(action, (wchar_t *)arg); }

/* The first column of every selected row, one per line, after the lines already
   in out. Returns the number of rows. */
static int selected_rows(wchar_t *out, int cap) {
    HWND list = item(ID_ROWS);
    int n = 0, used = (int)wcslen(out), i = -1;
    while ((i = (int)SendMessageW(list, LVM_GETNEXTITEM, (WPARAM)i, LVNI_SELECTED)) >= 0) {
        wchar_t key[128] = L"";
        LVITEMW it;
        memset(&it, 0, sizeof it);
        it.pszText = key;
        it.cchTextMax = 128;
        SendMessageW(list, LVM_GETITEMTEXTW, i, (LPARAM)&it);
        int len = (int)wcslen(key);
        if (!len || used + len + 2 >= cap) continue;
        wcscpy(out + used, key);
        used += len;
        out[used++] = L'\n';
        out[used] = 0;
        n++;
    }
    return n;
}

#define ROWS_TEXT 16384

static void send_rows(int action, const wchar_t *first) {
    static wchar_t text[ROWS_TEXT];
    _snwprintf(text, ROWS_TEXT - 1, L"%ls", first);
    text[ROWS_TEXT - 1] = 0;
    if (selected_rows(text, ROWS_TEXT) > 0) emit(action, text);
}

/* Builds the range box from the selected rows. */
static void range_from_rows(void) {
    wchar_t head[16];
    _snwprintf(head, 15, L"%d\n", (int)SendMessageW(item(ID_RANGE_SIZE), CB_GETCURSEL, 0, 0));
    head[15] = 0;
    send_rows(UI_RANGE_FROM_ROWS, head);
}

static void rows_changed(void) {
    rowsSelected = SendMessageW(item(ID_ROWS), LVM_GETSELECTEDCOUNT, 0, 0) > 0;
    enable_controls();
}

/* lines of tab separated fields: address, country, provider, status, last used */
static void fill_rows(const wchar_t *text) {
    HWND list = item(ID_ROWS);
    static wchar_t keep[ROWS_TEXT];
    keep[0] = L'\n';
    keep[1] = 0;
    selected_rows(keep, ROWS_TEXT);
    int top = (int)SendMessageW(list, LVM_GETTOPINDEX, 0, 0);
    int page = (int)SendMessageW(list, LVM_GETCOUNTPERPAGE, 0, 0);
    filling = 1;
    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
    wchar_t *copy = _wcsdup(text);
    int row = 0;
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
            if (col == 0) {
                wchar_t key[132];
                _snwprintf(key, 131, L"\n%ls\n", field);
                key[131] = 0;
                if (wcsstr(keep, key)) {
                    LVITEMW s;
                    memset(&s, 0, sizeof s);
                    s.stateMask = s.state = LVIS_SELECTED;
                    SendMessageW(list, LVM_SETITEMSTATE, row, (LPARAM)&s);
                }
            }
            field = tab;
        }
        line = next;
    }
    free(copy);
    if (top > 0 && page > 0 && row > 0)
        SendMessageW(list, LVM_ENSUREVISIBLE, top + page - 1 < row ? top + page - 1 : row - 1, FALSE);
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(list, NULL, TRUE);
    filling = 0;
    rows_changed();
}

/* one entry per line, into a list box or combo box */
static void fill_strings(HWND list, UINT reset, UINT add, UINT getCur, UINT getText, UINT setCur, const wchar_t *text) {
    wchar_t keep[600] = L"";
    int i = (int)SendMessageW(list, getCur, 0, 0);
    if (i >= 0 && SendMessageW(list, getText == LB_GETTEXT ? LB_GETTEXTLEN : CB_GETLBTEXTLEN, i, 0) < 599)
        SendMessageW(list, getText, i, (LPARAM)keep);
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

static void fill_listbox(int id, int *selected, const wchar_t *text) {
    fill_strings(item(id), LB_RESETCONTENT, LB_ADDSTRING, LB_GETCURSEL, LB_GETTEXT, LB_SETCURSEL, text);
    *selected = SendMessageW(item(id), LB_GETCURSEL, 0, 0) >= 0;
    enable_controls();
}

static void set_text(int field, const wchar_t *text) {
    switch (field) {
    case UI_HEADLINE: wcsncpy(headline, text, 159); break;
    case UI_DETAIL: wcsncpy(detail, text, 599); break;
    case UI_INFO: SetWindowTextW(item(ID_INFO), text); return;
    case UI_WARNING: SetWindowTextW(item(ID_WARNING), text); return;
    case UI_POWER_BUTTON: SetWindowTextW(item(ID_POWER), text); return;
    case UI_SITE_BOX: SetWindowTextW(item(ID_SITE), text); return;
    case UI_UPDATE_BUTTON:
        SetWindowTextW(item(ID_UPDATE), text);
        ShowWindow(item(ID_UPDATE), *text ? SW_SHOW : SW_HIDE);
        break;
    default: return;
    }
    RECT r = {0, 0, S(WIN_W), S(HEADER_H)};
    InvalidateRect(wnd, &r, FALSE);
}

/* The title bar and task bar icon follow the state, like the tray icon. */
static void set_icons(int color) {
    SendMessageW(wnd, WM_SETICON, ICON_SMALL, (LPARAM)smallIcons[color & 3]);
    SendMessageW(wnd, WM_SETICON, ICON_BIG, (LPARAM)bigIcons[color & 3]);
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
    int right = IsWindowVisible(item(ID_UPDATE)) ? WIN_W - 232 : WIN_W - 16;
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
    if (locationOn) paint_pin(dc, &locationPin);
    SelectObject(dc, old);
    EndPaint(h, &ps);
}

static int show_menu(const wchar_t *text, int at) {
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
    GetWindowRect(item(at == UI_AT_GUARD ? ID_ADD_GUARD : ID_PROGRAMS), &r);
    int chosen = TrackPopupMenu(m, TPM_RETURNCMD | (at == UI_AT_GUARD ? TPM_RIGHTALIGN : TPM_LEFTALIGN) | TPM_TOPALIGN,
                                at == UI_AT_GUARD ? r.right : r.left, r.bottom, 0, wnd, NULL);
    DestroyMenu(m);
    return chosen;
}

struct browse { wchar_t *out; int cap; };

/* Lets the user choose one or more program files; out gets one path per line. */
static int browse_programs(struct browse *b) {
    static wchar_t files[32768];
    files[0] = 0;
    OPENFILENAMEW o;
    memset(&o, 0, sizeof o);
    o.lStructSize = sizeof o;
    o.hwndOwner = wnd;
    o.lpstrFilter = L"Programs (*.exe)\0*.exe\0";
    o.lpstrFile = files;
    o.nMaxFile = 32768;
    o.lpstrTitle = L"Choose the programs that may use the Internet only while protected";
    o.Flags = OFN_EXPLORER | OFN_ALLOWMULTISELECT | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST |
              OFN_HIDEREADONLY | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    b->out[0] = 0;
    if (!GetOpenFileNameW(&o)) return 0;
    /* one file: the whole path. Several: the folder, then the names. */
    wchar_t *name = files + wcslen(files) + 1;
    int used = 0, n = 0;
    if (!*name) {
        _snwprintf(b->out, b->cap - 1, L"%ls\n", files);
        b->out[b->cap - 1] = 0;
        return 1;
    }
    size_t dirLen = wcslen(files);
    const wchar_t *sep = dirLen && files[dirLen - 1] == L'\\' ? L"" : L"\\";
    for (; *name; name += wcslen(name) + 1) {
        int w = _snwprintf(b->out + used, b->cap - used - 1, L"%ls%ls%ls\n", files, sep, name);
        if (w < 0) break;
        used += w;
        n++;
    }
    b->out[used] = 0;
    return n;
}

/* ---- the network adapters ------------------------------------------------ */

static HWND nicWnd;
static wchar_t nicIds[NIC_MAX][48];
static int nicFlags[NIC_MAX];
static int nicCount, nicBusy, nicPreference, nicHidden;
static int nicFilling; /* the list is being rewritten: changes are not the user's */
static int nicUnhide;  /* what the hide button does for the selection */

static int nic_next(int after) {
    int i = (int)SendDlgItemMessageW(nicWnd, ID_NIC_LIST, LVM_GETNEXTITEM, (WPARAM)after, LVNI_SELECTED);
    return i >= 0 && i < nicCount ? i : -1;
}

/* The selected row, or -1 if none or several are selected. */
static int nic_selected(void) {
    int i = nic_next(-1);
    return i >= 0 && nic_next(i) < 0 ? i : -1;
}

static void nic_enable_controls(void) {
    if (!nicWnd) return;
    int i = nic_selected();
    int ok = i >= 0 && !nicBusy;
    int f = ok ? nicFlags[i] : 0;
    /* Hide, unless everything selected that could be changed is hidden already */
    int canHide = 0, canUnhide = 0;
    for (int r = nic_next(-1); r >= 0; r = nic_next(r)) {
        if (nicFlags[r] & UI_NIC_HIDDEN) canUnhide = 1;
        else if (!(nicFlags[r] & UI_NIC_KEEP)) canHide = 1;
    }
    nicUnhide = canUnhide && !canHide;
    SetDlgItemTextW(nicWnd, ID_NIC_HIDE, nicUnhide ? L"Unhide" : L"Hide");
    EnableWindow(GetDlgItem(nicWnd, ID_NIC_HIDE), canHide || canUnhide);
    wchar_t show[64];
    _snwprintf(show, 63, L"Show hidden adapters (%d)", nicHidden);
    show[63] = 0;
    SetDlgItemTextW(nicWnd, ID_NIC_SHOW_HIDDEN, show);
    EnableWindow(GetDlgItem(nicWnd, ID_NIC_ENABLE), ok && (f & UI_NIC_DISABLED));
    EnableWindow(GetDlgItem(nicWnd, ID_NIC_DISABLE), ok && !(f & UI_NIC_DISABLED) && (f & UI_NIC_PRESENT));
    EnableWindow(GetDlgItem(nicWnd, ID_NIC_PREFER),
                 ok && !(f & (UI_NIC_DISABLED | UI_NIC_TUNNEL | UI_NIC_PREFERRED)) && (f & UI_NIC_PRESENT));
    EnableWindow(GetDlgItem(nicWnd, ID_NIC_AUTO), !nicBusy && nicPreference);
}

/* lines of tab separated fields: id, flags, adapter, device, status, Internet */
static void nic_fill(const wchar_t *text) {
    if (!nicWnd) return;
    HWND list = GetDlgItem(nicWnd, ID_NIC_LIST);
    static wchar_t keep[NIC_MAX][48];
    int kept = 0;
    for (int r = nic_next(-1); r >= 0 && kept < NIC_MAX; r = nic_next(r)) wcscpy(keep[kept++], nicIds[r]);
    wchar_t focus[48] = L"";
    int at = (int)SendMessageW(list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_FOCUSED);
    if (at >= 0 && at < nicCount) wcscpy(focus, nicIds[at]);
    int top = (int)SendMessageW(list, LVM_GETTOPINDEX, 0, 0);
    int page = (int)SendMessageW(list, LVM_GETCOUNTPERPAGE, 0, 0);
    nicFilling = 1;
    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    SendMessageW(list, LVM_DELETEALLITEMS, 0, 0);
    nicCount = 0;
    wchar_t *copy = _wcsdup(text);
    int row = 0;
    for (wchar_t *line = copy; line && *line && row < NIC_MAX;) {
        wchar_t *next = wcschr(line, L'\n');
        if (next) *next++ = 0;
        wchar_t *field[6] = {line, L"", L"", L"", L"", L""};
        for (int i = 1; i < 6; i++) {
            wchar_t *tab = wcschr(field[i - 1], L'\t');
            if (!tab) break;
            *tab = 0;
            field[i] = tab + 1;
        }
        wcsncpy(nicIds[row], field[0], 47);
        nicIds[row][47] = 0;
        nicFlags[row] = _wtoi(field[1]);
        for (int col = 0; col < 5; col++) { /* the first column holds only the box */
            LVITEMW it;
            memset(&it, 0, sizeof it);
            it.mask = LVIF_TEXT;
            it.iItem = row;
            it.iSubItem = col;
            it.pszText = col == 0 ? L"" : field[col + 1];
            SendMessageW(list, col == 0 ? LVM_INSERTITEMW : LVM_SETITEMW, 0, (LPARAM)&it);
        }
        ListView_SetCheckState(list, row, (nicFlags[row] & UI_NIC_WATCHED) != 0);
        LVITEMW s;
        memset(&s, 0, sizeof s);
        for (int k = 0; k < kept; k++)
            if (wcscmp(keep[k], nicIds[row]) == 0) s.state |= LVIS_SELECTED;
        if (focus[0] && wcscmp(focus, nicIds[row]) == 0) s.state |= LVIS_FOCUSED;
        if (s.state) {
            s.stateMask = LVIS_SELECTED | LVIS_FOCUSED;
            SendMessageW(list, LVM_SETITEMSTATE, row, (LPARAM)&s);
        }
        row++;
        nicCount = row;
        line = next;
    }
    free(copy);
    if (top > 0 && page > 0 && row > 0)
        SendMessageW(list, LVM_ENSUREVISIBLE, top + page - 1 < row ? top + page - 1 : row - 1, FALSE);
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(list, NULL, TRUE);
    nicFilling = 0;
    nic_enable_controls();
}

/* Hides or shows the selected adapters: one id per line. */
static void nic_hide(void) {
    static wchar_t ids[NIC_MAX * 50];
    int used = 0;
    for (int r = nic_next(-1); r >= 0; r = nic_next(r)) {
        int f = nicFlags[r];
        if (nicUnhide ? !(f & UI_NIC_HIDDEN) : (f & (UI_NIC_HIDDEN | UI_NIC_KEEP))) continue;
        int len = (int)wcslen(nicIds[r]);
        wcscpy(ids + used, nicIds[r]);
        used += len;
        ids[used++] = L'\n';
    }
    ids[used] = 0;
    if (used) goGUI(nicUnhide ? UI_NIC_UNHIDE : UI_NIC_HIDE, ids);
}

/* A Notify box was ticked or cleared. */
static void nic_changed(const NMLISTVIEW *v) {
    UINT now = v->uNewState & LVIS_STATEIMAGEMASK, before = v->uOldState & LVIS_STATEIMAGEMASK;
    if (before && now && now != before && v->iItem >= 0 && v->iItem < nicCount) {
        int on = now == INDEXTOSTATEIMAGEMASK(2);
        nicFlags[v->iItem] = on ? nicFlags[v->iItem] | UI_NIC_WATCHED : nicFlags[v->iItem] & ~UI_NIC_WATCHED;
        wchar_t name[256] = L"";
        LVITEMW it;
        memset(&it, 0, sizeof it);
        it.iSubItem = 1;
        it.pszText = name;
        it.cchTextMax = 255;
        SendMessageW(v->hdr.hwndFrom, LVM_GETITEMTEXTW, v->iItem, (LPARAM)&it);
        wchar_t arg[340];
        _snwprintf(arg, 339, L"%d\t%d\t%ls\t%ls", on, nicFlags[v->iItem], nicIds[v->iItem], name);
        arg[339] = 0;
        goGUI(UI_NIC_WATCH, arg);
    }
    nic_enable_controls();
}

static void nic_command(int id) {
    int i = nic_selected();
    switch (id) {
    case ID_NIC_ENABLE: if (i >= 0) goGUI(UI_NIC_ENABLE, nicIds[i]); break;
    case ID_NIC_DISABLE: if (i >= 0) goGUI(UI_NIC_DISABLE, nicIds[i]); break;
    case ID_NIC_PREFER: if (i >= 0) goGUI(UI_NIC_PREFER, nicIds[i]); break;
    case ID_NIC_AUTO: goGUI(UI_NIC_AUTO, L""); break;
    case ID_NIC_SETTINGS: goGUI(UI_NIC_SETTINGS, L""); break;
    case ID_NIC_HIDE: nic_hide(); break;
    case ID_NIC_SHOW_HIDDEN:
        goGUI(UI_NIC_SHOW_HIDDEN, IsDlgButtonChecked(nicWnd, ID_NIC_SHOW_HIDDEN) == BST_CHECKED ? L"1" : L"0");
        break;
    case ID_NIC_CLOSE:
    case IDCANCEL: DestroyWindow(nicWnd); break;
    }
}

static LRESULT CALLBACK nic_proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
    case WM_COMMAND:
        nic_command(LOWORD(w));
        return 0;
    case WM_NOTIFY: {
        NMHDR *n = (NMHDR *)l;
        if (n->idFrom == ID_NIC_LIST && n->code == LVN_ITEMCHANGED && !nicFilling) nic_changed((const NMLISTVIEW *)l);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, GetDlgCtrlID((HWND)l) == ID_NIC_STATUS ? RGB(95, 99, 104) : RGB(25, 25, 25));
        SetBkColor(dc, RGB(255, 255, 255));
        return (LRESULT)white;
    }
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        nicWnd = NULL;
        nicCount = 0;
        goGUI(UI_NICS_CLOSED, L"");
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

static void nic_open(void) {
    if (nicWnd) {
        ShowWindow(nicWnd, SW_RESTORE);
        SetForegroundWindow(nicWnd);
        return;
    }
    HINSTANCE inst = GetModuleHandleW(NULL);
    static int registered;
    if (!registered) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = nic_proc;
        wc.hInstance = inst;
        wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
        wc.hCursor = LoadCursor(NULL, IDC_ARROW);
        wc.hbrBackground = white;
        wc.lpszClassName = NIC_CLASS;
        RegisterClassW(&wc);
        registered = 1;
    }
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    RECT r = {0, 0, S(NIC_W), S(NIC_H)};
    AdjustWindowRect(&r, style, FALSE);
    int cx = r.right - r.left, cy = r.bottom - r.top;
    RECT over;
    GetWindowRect(wnd, &over);
    int x = over.left + (over.right - over.left - cx) / 2, y = over.top + (over.bottom - over.top - cy) / 2;
    nicWnd = CreateWindowExW(0, NIC_CLASS, L"Network adapters", style, x > 0 ? x : 0, y > 0 ? y : 0, cx, cy,
                             wnd, NULL, inst, NULL);
    if (!nicWnd) return;
    nicBusy = nicPreference = nicCount = nicHidden = 0;
    child(nicWnd, L"STATIC",
          L"Choose where your Internet comes from, and turn adapters on or off. This is the list of Windows Settings. "
          L"Tick Notify to be told while that adapter is not disabled. Hide the ones you never use.",
          SS_NOPREFIX, 0, 14, 10, NIC_W - 28, 36, ID_NIC_INTRO, font);
    HWND list = child(nicWnd, WC_LISTVIEW, L"", WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS,
                      WS_EX_CLIENTEDGE, 14, 52, NIC_W - 28, 292, ID_NIC_LIST, font);
    SendMessageW(list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_CHECKBOXES);
    column(list, 0, L"Notify", 52);
    column(list, 1, L"Adapter", 190);
    column(list, 2, L"Device", 225);
    column(list, 3, L"Status", 100);
    column(list, 4, L"Internet", 184);
    child(nicWnd, L"BUTTON", L"Enable", WS_TABSTOP, 0, 14, 354, 80, 30, ID_NIC_ENABLE, font);
    child(nicWnd, L"BUTTON", L"Disable", WS_TABSTOP, 0, 100, 354, 80, 30, ID_NIC_DISABLE, font);
    child(nicWnd, L"BUTTON", L"Use for Internet", WS_TABSTOP, 0, 190, 354, 124, 30, ID_NIC_PREFER, font);
    child(nicWnd, L"BUTTON", L"Automatic order", WS_TABSTOP, 0, 320, 354, 120, 30, ID_NIC_AUTO, font);
    child(nicWnd, L"BUTTON", L"Hide", WS_TABSTOP, 0, 450, 354, 80, 30, ID_NIC_HIDE, font);
    child(nicWnd, L"BUTTON", L"Windows settings", WS_TABSTOP, 0, 560, 354, 130, 30, ID_NIC_SETTINGS, font);
    child(nicWnd, L"BUTTON", L"Close", WS_TABSTOP, 0, NIC_W - 94, 354, 80, 30, ID_NIC_CLOSE, font);
    child(nicWnd, L"BUTTON", L"Show hidden adapters (0)", WS_TABSTOP | BS_AUTOCHECKBOX, 0, 16, 392, 300, 20,
          ID_NIC_SHOW_HIDDEN, font);
    child(nicWnd, L"STATIC", L"", SS_NOPREFIX, 0, 14, 420, NIC_W - 28, 36, ID_NIC_STATUS, font);
    nic_enable_controls();
    ShowWindow(nicWnd, SW_SHOWNORMAL);
    SetForegroundWindow(nicWnd);
    SetFocus(list);
    goGUI(UI_NICS_OPENED, L"");
}

static void command(int id, int code); /* the Enter key calls it again */
static void command(int id, int code) {
    wchar_t text[700] = L"";
    switch (id) {
    case ID_APPROVE: emit(UI_APPROVE, L""); break;
    case ID_BLOCK: emit(UI_BLOCK, L""); break;
    case ID_CHECK: emit(UI_CHECK, L""); break;
    case ID_PROGRAMS: emit(UI_PROGRAMS, L""); break;
    case ID_POWER: emit(UI_POWER, L""); break;
    case ID_UPDATE: emit(UI_UPDATE, L""); break;
    case ID_NICS: nic_open(); break;
    case ID_ADD_GUARD: emit(UI_ADD_GUARD, L""); break;
    case ID_AUTOSTART:
        emit(UI_AUTOSTART, SendMessageW(item(ID_AUTOSTART), BM_GETCHECK, 0, 0) == BST_CHECKED ? L"off" : L"on");
        break;
    case ID_RANGE_SIZE:
        if (code == CBN_SELCHANGE) range_from_rows();
        break;
    case ID_BLOCKED:
    case ID_ALWAYS:
    case ID_GUARD:
    case ID_SITES:
        if (code == LBN_SELCHANGE) {
            int sel = (int)SendMessageW(item(id), LB_GETCURSEL, 0, 0);
            if (id == ID_BLOCKED) blockedSelected = sel >= 0;
            if (id == ID_ALWAYS) alwaysSelected = sel >= 0;
            if (id == ID_SITES) siteSelected = sel >= 0;
            if (id == ID_GUARD) {
                guardSelected = sel >= 0;
                _snwprintf(text, 16, L"%d", sel);
                if (sel >= 0) emit(UI_GUARD_PICKED, text); /* show the full path */
            }
            enable_controls();
        }
        break;
    case ID_ADD_COUNTRY:
    case ID_ADD_ALWAYS: {
        HWND c = item(id == ID_ADD_COUNTRY ? ID_COUNTRY : ID_ALWAYS_COUNTRY);
        int i = (int)SendMessageW(c, CB_GETCURSEL, 0, 0);
        if (i >= 0 && SendMessageW(c, CB_GETLBTEXTLEN, i, 0) < 699) {
            SendMessageW(c, CB_GETLBTEXT, i, (LPARAM)text);
            emit(id == ID_ADD_COUNTRY ? UI_ADD_COUNTRY : UI_ADD_ALWAYS, text);
        }
        break;
    }
    case ID_DEL_COUNTRY:
    case ID_DEL_ALWAYS: {
        HWND c = item(id == ID_DEL_COUNTRY ? ID_BLOCKED : ID_ALWAYS);
        int i = (int)SendMessageW(c, LB_GETCURSEL, 0, 0);
        if (i >= 0 && SendMessageW(c, LB_GETTEXTLEN, i, 0) < 699) {
            SendMessageW(c, LB_GETTEXT, i, (LPARAM)text);
            emit(id == ID_DEL_COUNTRY ? UI_DEL_COUNTRY : UI_DEL_ALWAYS, text);
        }
        break;
    }
    case ID_DEL_GUARD: {
        int i = (int)SendMessageW(item(ID_GUARD), LB_GETCURSEL, 0, 0);
        if (i >= 0) {
            _snwprintf(text, 16, L"%d", i);
            emit(UI_DEL_GUARD, text);
        }
        break;
    }
    case ID_ADD_SITE:
        /* the box is emptied only once the site was added */
        GetWindowTextW(item(ID_SITE), text, 699);
        if (text[0]) emit(UI_ADD_SITE, text);
        break;
    case IDOK: /* the Enter key */
        if (GetFocus() == item(ID_SITE) && running) command(ID_ADD_SITE, 0);
        break;
    case ID_DEL_SITE: {
        int i = (int)SendMessageW(item(ID_SITES), LB_GETCURSEL, 0, 0);
        if (i >= 0 && SendMessageW(item(ID_SITES), LB_GETTEXTLEN, i, 0) < 699) {
            SendMessageW(item(ID_SITES), LB_GETTEXT, i, (LPARAM)text);
            emit(UI_DEL_SITE, text);
        }
        break;
    }
    case ID_ROW_ALLOW: send_rows(UI_ROW_ALLOW, L""); break;
    case ID_ROW_BLOCK: send_rows(UI_ROW_BLOCK, L""); break;
    case ID_ROW_REMOVE: send_rows(UI_ROW_REMOVE, L""); break;
    case ID_ADD_RANGE:
        GetWindowTextW(item(ID_RANGE), text, 699);
        if (text[0]) {
            emit(UI_ADD_RANGE, text);
            SetWindowTextW(item(ID_RANGE), L"");
            SetWindowTextW(item(ID_RANGE_HINT), L"");
        }
        break;
    }
}

/* The button of the network adapters stands out with a blue border. */
static LRESULT accent_button(const NMCUSTOMDRAW *d) {
    if (d->dwDrawStage != CDDS_PREPAINT) return CDRF_DODEFAULT;
    HDC dc = d->hdc;
    RECT r = d->rc;
    FillRect(dc, &r, white);
    HPEN pen = CreatePen(PS_INSIDEFRAME, S(2), RGB(0, 103, 192));
    HBRUSH face = CreateSolidBrush(d->uItemState & CDIS_SELECTED ? RGB(204, 228, 247)
                                   : d->uItemState & CDIS_HOT ? RGB(229, 241, 251) : RGB(255, 255, 255));
    HGDIOBJ oldPen = SelectObject(dc, pen), oldBrush = SelectObject(dc, face), oldFont = SelectObject(dc, font);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, S(8), S(8));
    wchar_t text[64] = L"";
    GetWindowTextW(d->hdr.hwndFrom, text, 63);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(0, 84, 153));
    DrawTextW(dc, text, -1, &r, DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_NOPREFIX);
    if ((d->uItemState & (CDIS_FOCUS | CDIS_SHOWKEYBOARDCUES)) == (CDIS_FOCUS | CDIS_SHOWKEYBOARDCUES)) {
        InflateRect(&r, -S(4), -S(4));
        SetTextColor(dc, RGB(0, 0, 0));
        DrawFocusRect(dc, &r);
    }
    SelectObject(dc, oldPen);
    SelectObject(dc, oldBrush);
    SelectObject(dc, oldFont);
    DeleteObject(pen);
    DeleteObject(face);
    return CDRF_SKIPDEFAULT;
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
        if (n->idFrom == ID_NICS && n->code == NM_CUSTOMDRAW) return accent_button((const NMCUSTOMDRAW *)l);
        if (n->idFrom == ID_ROWS && n->code == LVN_ITEMCHANGED) {
            NMLISTVIEW *v = (NMLISTVIEW *)l;
            if (!filling && ((v->uNewState ^ v->uOldState) & LVIS_SELECTED)) {
                rows_changed();
                range_from_rows();
            }
        } else if (n->code == NM_CLICK || n->code == NM_RETURN) {
            if (n->idFrom == ID_FOOT_SITE) emit(UI_SITE, L"");
            if (n->idFrom == ID_FOOT_CONTACT) emit(UI_CONTACT, L"");
            if (n->idFrom == ID_FOOT_VERSION) emit(UI_CHECK_UPDATE, L"");
            if (n->idFrom == ID_LOCATION) emit(UI_LOCATION_SETTINGS, L"");
        }
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        int id = GetDlgCtrlID((HWND)l);
        int onFooter = id == ID_FOOT_SITE || id == ID_FOOT_CONTACT || id == ID_FOOT_VERSION || id == ID_LOCATION;
        int quiet = id == ID_INFO || id == ID_HINT || id == ID_RANGE_HINT;
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, quiet ? RGB(110, 110, 110) : id == ID_WARNING || id == ID_LOCATION ? RGB(176, 88, 0)
                         : onFooter ? RGB(88, 70, 60) : RGB(25, 25, 25));
        SetBkColor(dc, onFooter ? RGB(247, 243, 239) : RGB(255, 255, 255));
        return (LRESULT)(onFooter ? footer : white);
    }
    case WM_G_TEXT: set_text((int)w, (const wchar_t *)l); return 0;
    case WM_G_COLOR: {
        headerColor = (int)w;
        set_icons(headerColor);
        RECT r = {0, 0, S(WIN_W), S(HEADER_H)};
        InvalidateRect(h, &r, FALSE);
        return 0;
    }
    case WM_G_LIST:
        if (w == UI_LIST_ROWS) fill_rows((const wchar_t *)l);
        if (w == UI_LIST_COUNTRIES) {
            fill_strings(item(ID_COUNTRY), CB_RESETCONTENT, CB_ADDSTRING, CB_GETCURSEL, CB_GETLBTEXT, CB_SETCURSEL, (const wchar_t *)l);
            fill_strings(item(ID_ALWAYS_COUNTRY), CB_RESETCONTENT, CB_ADDSTRING, CB_GETCURSEL, CB_GETLBTEXT, CB_SETCURSEL, (const wchar_t *)l);
        }
        if (w == UI_LIST_BLOCKED) fill_listbox(ID_BLOCKED, &blockedSelected, (const wchar_t *)l);
        if (w == UI_LIST_ALWAYS) fill_listbox(ID_ALWAYS, &alwaysSelected, (const wchar_t *)l);
        if (w == UI_LIST_GUARD) fill_listbox(ID_GUARD, &guardSelected, (const wchar_t *)l);
        if (w == UI_LIST_SITES) fill_listbox(ID_SITES, &siteSelected, (const wchar_t *)l);
        return 0;
    case WM_G_ENABLE:
        running = (w & 1) != 0;
        protecting = (w & 2) != 0;
        canApprove = (int)l;
        enable_controls();
        return 0;
    case WM_G_AUTOSTART:
        SendMessageW(item(ID_AUTOSTART), BM_SETCHECK, w ? BST_CHECKED : BST_UNCHECKED, 0);
        return 0;
    case WM_G_RANGE:
        if (w) SetWindowTextW(item(ID_RANGE), (const wchar_t *)w);
        SetWindowTextW(item(ID_RANGE_HINT), (const wchar_t *)l);
        return 0;
    case WM_G_ASK: {
        UINT style = w == UI_ASK_TELL ? MB_OK | MB_ICONINFORMATION
                   : w == UI_ASK_CAREFUL ? MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION
                   : w == UI_ASK_AGREE ? MB_YESNO | MB_ICONQUESTION
                   : MB_YESNOCANCEL | MB_ICONQUESTION;
        int r = MessageBoxW(h, (const wchar_t *)l, TITLE, style);
        return r == IDYES ? 1 : r == IDNO && w == UI_ASK_CHOOSE ? 2 : 0;
    }
    case WM_G_MENU:
        return show_menu((const wchar_t *)l, (int)w);
    case WM_G_BROWSE:
        return browse_programs((struct browse *)l);
    case WM_G_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_G_NIC_LIST:
        nicPreference = LOWORD(w);
        nicHidden = HIWORD(w);
        nic_fill((const wchar_t *)l);
        return 0;
    case WM_G_LOCATION:
        if (locationOn != (int)w) {
            locationOn = (int)w;
            ShowWindow(item(ID_LOCATION), locationOn ? SW_SHOWNA : SW_HIDE);
            InvalidateRect(h, &locationPin, TRUE);
        }
        return 0;
    case WM_G_NIC_STATUS:
        if (nicWnd) SetDlgItemTextW(nicWnd, ID_NIC_STATUS, (const wchar_t *)l);
        return 0;
    case WM_G_NIC_BUSY:
        nicBusy = (int)w;
        nic_enable_controls();
        return 0;
    case WM_G_NIC_ASK: {
        if (!nicWnd) return 0; /* closed meanwhile: nothing is changed */
        UINT style = w == UI_ASK_TELL ? MB_OK | MB_ICONINFORMATION
                   : w == UI_ASK_CAREFUL ? MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING
                   : MB_YESNO | MB_ICONQUESTION;
        return MessageBoxW(nicWnd, (const wchar_t *)l, L"Network adapters", style) == IDYES;
    }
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

/* 1 if the window is open, in any process. With flash its task bar button
   flashes, unless the window is in front already. */
int gui_window_open(int flash) {
    HWND w = FindWindowW(CLASS_NAME, NULL);
    if (!w) return 0;
    if (flash && GetForegroundWindow() != w) {
        FLASHWINFO f;
        memset(&f, 0, sizeof f);
        f.cbSize = sizeof f;
        f.hwnd = w;
        f.dwFlags = FLASHW_TRAY | FLASHW_TIMERNOFG;
        FlashWindowEx(&f);
    }
    return 1;
}

static HFONT make_font(int points, int weight) {
    return CreateFontW(-MulDiv(points, dpi, 72), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                       CLEARTYPE_QUALITY, 0, L"Segoe UI");
}

/* Creates the window and runs until it is closed. */
void gui_run(const wchar_t *version) {
    HINSTANCE inst = GetModuleHandleW(NULL);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); /* for the file chooser */
    INITCOMMONCONTROLSEX cc = {sizeof cc, ICC_LISTVIEW_CLASSES | ICC_LINK_CLASS | ICC_STANDARD_CLASSES | ICC_BAR_CLASSES};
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
    for (int i = 0; i < 4; i++) {
        bigIcons[i] = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(11 + i), IMAGE_ICON,
                                        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), 0);
        smallIcons[i] = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(11 + i), IMAGE_ICON,
                                          GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    }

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
    set_icons(headerColor);
    create_controls(version);
    enable_controls();
    ShowWindow(wnd, SW_SHOWNORMAL);
    SetForegroundWindow(wnd);
    InterlockedExchange(&ready, 1);
    emit(UI_READY, L"");

    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) {
        if (nicWnd && IsDialogMessageW(nicWnd, &m)) continue;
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
void gui_enable(int isRunning, int approvable, int isProtecting) {
    post(WM_G_ENABLE, (isRunning ? 1 : 0) | (isProtecting ? 2 : 0), approvable);
}
void gui_autostart(int on) { post(WM_G_AUTOSTART, on, 0); }
void gui_range(const wchar_t *range, const wchar_t *hint) { post(WM_G_RANGE, (WPARAM)range, (LPARAM)hint); }
int  gui_ask(const wchar_t *text, int kind) { return (int)post(WM_G_ASK, kind, (LPARAM)text); }
int  gui_menu(const wchar_t *lines, int at) { return (int)post(WM_G_MENU, at, (LPARAM)lines); }
int  gui_browse(wchar_t *paths, int cap) {
    struct browse b = {paths, cap};
    paths[0] = 0;
    return (int)post(WM_G_BROWSE, 0, (LPARAM)&b);
}
void gui_close(void) { if (ready) PostMessageW(wnd, WM_G_CLOSE, 0, 0); }
void gui_location(int on) { post(WM_G_LOCATION, on ? 1 : 0, 0); }
void gui_nic_list(int havePreference, int hidden, const wchar_t *lines) {
    post(WM_G_NIC_LIST, MAKEWPARAM(havePreference, hidden), (LPARAM)lines);
}
void gui_nic_status(const wchar_t *text) { post(WM_G_NIC_STATUS, 0, (LPARAM)text); }
void gui_nic_busy(int busy) { post(WM_G_NIC_BUSY, busy, 0); }
int  gui_nic_ask(const wchar_t *text, int kind) { return (int)post(WM_G_NIC_ASK, kind, (LPARAM)text); }
