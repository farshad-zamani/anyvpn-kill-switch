#ifndef ANYVPN_NATIVE_H
#define ANYVPN_NATIVE_H
#include <stdint.h>
#include <wchar.h>

/* wfp_windows.c : Windows Filtering Platform */
int      wf_leftover(void);
uint32_t wf_init(const wchar_t *selfPath);
uint32_t wf_set_base(const wchar_t **apps, int napps, int allowLan, int *badApps);
uint32_t wf_open(int ipv6, const uint64_t *luids, int nluids);
uint32_t wf_close(void);
void     wf_fail_closed(void);
int      wf_verify(void);
uint32_t wf_remove_all(void);
void     wf_kill_tcp(const wchar_t **apps, int napps, int allowLan);
uint32_t wf_guard_set(const wchar_t **apps, int napps, int *added, int *bad);
uint32_t wf_guard_permit(const wchar_t **apps, int napps);
int      wf_guard_verify(int napps);
int      wf_guard_present(void);
void     wf_kill_apps(const wchar_t **apps, int napps, int proxyPort);
void     wf_kill_remote(const uint32_t *ips, int n);
uint32_t wf_site_cut(const uint32_t *v4, int n4, const uint8_t *v6, int n6,
                     const wchar_t **exempt, int nexempt, const wchar_t **quic, int nquic);

/* net_windows.c */
void net_watch_start(void);
int  net_wait(int ms);
int  net_fingerprint(char *buf, int cap);
int  net_best_luids(uint64_t *out, int cap);
int  net_best_luid(int v6, uint64_t *out);
int  net_enabled_adapters(char *out, int cap);
void net_proxy(char *buf, int cap);
void net_programs(char *buf, int cap);
int  net_adapter(uint64_t luid, uint32_t *ifType, int *hardware, char *name, int cap);
void net_bypassers(char *buf, int cap);
void net_dns_servers(char *buf, int cap);
int  net_site_visits(uint32_t *ips, uint16_t *ports, int cap);

/* sys_windows.c */
int      sys_single_instance(void);
int      sys_pipe_listen(void);
int      sys_pipe_next(char *buf, int cap);
void     sys_pipe_reply(const char *data, int len);
int      sys_pipe_call(const char *req, int reqLen, char *resp, int cap);
uint32_t sys_spawn(wchar_t *cmdline, int newConsole);
void     sys_console_init(void);
int      sys_msgbox(const wchar_t *text, const wchar_t *title, int yesNo);
uint32_t sys_thread_id(void);
void     sys_msgbox_dismiss(uint32_t thread);
int      sys_user_away(uint32_t idleMs);
void     sys_wait_process(uint32_t pid, uint32_t ms);
void     sys_open(const wchar_t *url);
void     sys_open_adapter_settings(void);
int      sys_location_on(void);
void     sys_open_location_settings(void);
void     sys_console(int newWindow);
void     sys_running(const wchar_t **apps, int napps, char *running);
void     sys_paths_of(const wchar_t **names, int nnames, char *paths, int cap);
int      sys_others(const wchar_t *name, char *paths, int cap, int end);
void     sys_end_pipe_server(void);
int      sys_choose_program(const wchar_t *title, const wchar_t *dir, wchar_t *out, int cap);
void     sys_state_get(const wchar_t *name, char *out, int cap);
void     sys_state_set(const wchar_t *name, const wchar_t *value);
void     sys_proxy_override_get(char *out, int cap, int *configured);
int      sys_proxy_override_set(const wchar_t *value);
int      sys_policy_get(const wchar_t *key, const wchar_t *name, char *out, int cap);
int      sys_policy_set(const wchar_t *key, const wchar_t *name, const wchar_t *text, uint32_t number);
int      sys_policy_delete(const wchar_t *key, const wchar_t *name);
void     sys_set_installed_version(const wchar_t *key, const wchar_t *dir, const wchar_t *version);

/* tray_windows.c */
enum { TRAY_PANEL = 1, TRAY_APPROVE, TRAY_CHECK, TRAY_BLOCK, TRAY_STOP, TRAY_SUSPEND, TRAY_RESUME,
       TRAY_WINDOW, TRAY_UPDATES, TRAY_SITE, TRAY_START, TRAY_EXIT, TRAY_AUTOSTART, TRAY_ENDING, TRAY_NOT_ENDING };
enum { TRAY_OFF = 1, TRAY_WITH_WINDOWS = 2 }; /* flags of tray_set */
int  tray_run(void);
void tray_set(int state, int flags, const wchar_t *status);
void tray_balloon(const wchar_t *title, const wchar_t *text, int warning);
void tray_quit(void);

/* gui_windows.c : the window. Every gui_ function may be called from any thread. */
enum { UI_READY = 1, UI_APPROVE, UI_BLOCK, UI_CHECK, UI_POWER, UI_ADD_COUNTRY, UI_DEL_COUNTRY,
       UI_ROW_ALLOW, UI_ROW_BLOCK, UI_ROW_REMOVE, UI_ADD_RANGE, UI_PROGRAMS, UI_UPDATE, UI_CHECK_UPDATE,
       UI_SITE, UI_CONTACT, UI_ADD_ALWAYS, UI_DEL_ALWAYS, UI_ADD_GUARD, UI_DEL_GUARD, UI_GUARD_PICKED,
       UI_AUTOSTART, UI_RANGE_FROM_ROWS, UI_ADD_SITE, UI_DEL_SITE,
       UI_NICS_OPENED, UI_NICS_CLOSED, UI_NIC_ENABLE, UI_NIC_DISABLE, UI_NIC_PREFER, UI_NIC_AUTO, UI_NIC_SETTINGS,
       UI_NIC_HIDE, UI_NIC_UNHIDE, UI_NIC_WATCH, UI_NIC_SHOW_HIDDEN, UI_LOCATION_SETTINGS };
enum { UI_HEADLINE = 1, UI_DETAIL, UI_INFO, UI_WARNING, UI_UPDATE_BUTTON, UI_POWER_BUTTON, UI_VERSION, UI_SITE_BOX };
/* kinds of questions: a notice; yes/no with No preselected; yes/no with Yes
   preselected; yes/no/cancel (answer 1 yes, 2 no, 0 cancel) */
enum { UI_ASK_TELL = 0, UI_ASK_CAREFUL, UI_ASK_AGREE, UI_ASK_CHOOSE };
enum { UI_LIST_COUNTRIES = 1, UI_LIST_BLOCKED, UI_LIST_ROWS, UI_LIST_ALWAYS, UI_LIST_GUARD, UI_LIST_SITES };
enum { UI_AT_VPN = 0, UI_AT_GUARD = 1 }; /* where a menu opens */
int  gui_focus_existing(void);
int  gui_window_open(int flash);
void gui_run(const wchar_t *version);
void gui_text(int field, const wchar_t *text);
void gui_color(int color);
void gui_list(int list, const wchar_t *lines);
void gui_enable(int running, int canApprove, int protecting);
void gui_autostart(int on);
void gui_range(const wchar_t *range, const wchar_t *hint);
int  gui_ask(const wchar_t *text, int kind);
int  gui_menu(const wchar_t *lines, int at);
int  gui_browse(wchar_t *paths, int cap);
void gui_close(void);
void gui_location(int on); /* Windows location services are on */
/* the window of the network adapters */
enum { UI_NIC_DISABLED = 1, UI_NIC_TUNNEL = 2, UI_NIC_PREFERRED = 4, UI_NIC_PRESENT = 8, /* of a row */
       UI_NIC_KEEP = 16, UI_NIC_HIDDEN = 32, UI_NIC_WATCHED = 64 };
void gui_nic_list(int havePreference, int hidden, const wchar_t *lines);
void gui_nic_status(const wchar_t *text);
void gui_nic_busy(int busy);
int  gui_nic_ask(const wchar_t *text, int kind);
#endif
