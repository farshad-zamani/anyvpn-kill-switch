<p align="center">
  <img src="docs/icon.png" width="96" alt="AnyVPN Kill Switch icon: a shield with a power switch between Internet signal waves">
</p>

<h1 align="center">AnyVPN Kill Switch: free VPN kill switch for Windows, Linux and macOS</h1>

<p align="center">
  <a href="https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest"><img src="https://img.shields.io/github/v/release/farshad-zamani/anyvpn-kill-switch?label=latest%20version" alt="Latest version"></a>
  <a href="https://github.com/farshad-zamani/anyvpn-kill-switch/releases"><img src="https://img.shields.io/github/downloads/farshad-zamani/anyvpn-kill-switch/total?label=downloads" alt="Total downloads"></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4" alt="Windows 10 and 11">
  <img src="https://img.shields.io/badge/Linux-deb%20%7C%20rpm%20%7C%20tar.gz-FCC624" alt="Linux packages">
  <img src="https://img.shields.io/badge/macOS-13%2B-000000" alt="macOS 13 or later">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

**AnyVPN Kill Switch blocks your Internet the moment your VPN drops or your IP
address changes**, and opens it again when your accepted address is back. It
works with **any VPN or proxy**, wherever it runs, on **Windows, Linux and
macOS**, and can keep chosen **websites** (and on Windows, **apps**) offline
unless you are protected. IP leak protection with blocking by country, free and
open source.

## Download

| System | File |
|---|---|
| **Windows 10 and 11** (64-bit) | [**Setup program**](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch-Setup.exe) · [portable](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch.exe) |
| **Debian, Ubuntu, Linux Mint** | [.deb for PCs (amd64)](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/anyvpn-kill-switch_amd64.deb) · [.deb for ARM (arm64)](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/anyvpn-kill-switch_arm64.deb) |
| **Fedora, RHEL, openSUSE** | [.rpm x86_64](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/anyvpn-kill-switch.x86_64.rpm) · [.rpm aarch64](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/anyvpn-kill-switch.aarch64.rpm) |
| **Other Linux with systemd** | [.tar.gz amd64](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/anyvpn-kill-switch-linux-amd64.tar.gz) · [.tar.gz arm64](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/anyvpn-kill-switch-linux-arm64.tar.gz) |
| **macOS 13 or later** (Apple silicon and Intel) | [Installer package (.pkg)](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch-macos.pkg) |

[All releases](../../releases) · checksums of every file are in `SHA256SUMS.txt`.
[How to install](#install).

![AnyVPN Kill Switch on Windows 11: protected state with country rules, accepted IP addresses, protected programs and protected websites](docs/anyvpn-vpn-kill-switch-windows.png)

Made by [CloudTart](https://cloudtart.com).

## Why you need a kill switch that watches your IP address

Many VPN and proxy clients have no kill switch, and none of them can help when
the VPN runs somewhere else, for example on a router or phone that shares its
Internet with the computer: the system sees no change at all when that VPN
drops, and your real IP address is exposed. AnyVPN Kill Switch watches the
address the Internet sees you with, so it protects you with **any VPN**,
wherever it runs.

You accept an address once. While your public address matches, the status is
**Protected** and the Internet is open. The moment it does not, the Internet is
blocked. [A new address is never accepted on its own](#which-addresses-are-accepted).

## Features

- **Internet kill switch for any VPN or proxy.** OpenVPN, WireGuard, proxy
  clients, a VPN on the router or a shared phone connection. Blocking is done by
  the system's own firewall: the Windows Filtering Platform, **nftables** on
  Linux, the **pf** packet filter on macOS.
- **[Reconnects automatically](#reconnecting-by-itself)** when the accepted IP
  address returns, with no click needed.
- **Block the Internet by country**, or **always allow** the countries you trust.
- **Accepted IP address list** with country and provider. **Create an IP range
  from the rows you select**; nothing to type.
- **[Block websites unless protected](#websites-open-only-while-protected).**
  One domain covers all of its subdomains.
- **[Block apps unless protected](#programs-online-only-while-protected)**
  (Windows).
- **[Choose where your Internet comes from](#network-adapters)**, turn network
  adapters on or off, hide the unused ones and be warned while a chosen one is
  not disabled (Windows).
- **[Protect from system start](#protect-from-system-start).**
- **Rotating VPN addresses.** Make a range from the addresses you accepted, or
  always allow the country of your VPN.
- **Fast leak detection**, also of changes your computer cannot see (tripwire
  connections and a UDP check), not only periodic IP checks.
- **Fails closed.** If the program crashes or is killed, the Internet stays
  blocked (on Linux and macOS it closes within a few seconds).
- No account, no ads, no telemetry.

![AnyVPN Kill Switch blocking the Internet after the VPN IP address changed](docs/internet-blocked-when-vpn-disconnects.png)

![AnyVPN Kill Switch window on Linux and macOS, opened in the browser: protected state, country rules, accepted addresses, VPN servers and protected websites](docs/anyvpn-vpn-kill-switch-linux-macos.png)

### What differs between the systems

| | Windows | Linux | macOS |
|---|---|---|---|
| Firewall | Windows Filtering Platform | nftables | pf |
| Window | its own window and a tray icon | in your browser, and the `anyvpn` command | in your browser, and the `anyvpn` command |
| VPN on this computer, while blocked | you choose its **program** | its **server** stays reachable ([found automatically](#your-vpn-on-linux-and-macos) or added) | its **server** stays reachable (found or added) |
| Websites only while protected | yes | yes | yes (turn off the browser's secure DNS) |
| Programs only while protected | yes | no | no |
| Network adapter management | yes | no | no |
| Protect from system start | at sign-in | before the network starts | a few seconds after start-up |
| Updates | signed one-click update | tells you; install the new package | tells you; install the new package |
| Messages | tray | desktop notifications | notifications |

### Tray icon (Windows)

The icon in the tray, the title bar and the task bar shows the state at a glance.

![Tray icon states: green protected, red blocked, yellow checking, grey off](docs/tray-icon-states.png)

## What's new in 1.4.5

- **Location services**: a pin at the bottom right of the window shows when
  the system's location services are on, with a link to turn them off.

## What's new in 1.4.4

- **A VPN's own firewall** (macOS): with the firewall of your VPN program
  switched on, the Internet no longer stays closed.
- **Messages** (Linux, macOS): the window has a test button and says what to
  allow in the system settings when no message appears.

## What's new in 1.4.3

- **Sites your VPN reaches directly now open** (Linux, macOS): with a VPN that
  keeps some networks outside its tunnel, for example one country, those
  networks were closed by the adapter lock. They open while you are protected
  and close with everything else when you are blocked.
- **Adapter lock in the window** (Linux, macOS): choose Automatic, Always on or
  Off.

## What's new in 1.4.2

- **No pause for a VPN that merely stalls.** When the Internet goes only
  through a VPN tunnel on this computer, and that tunnel is the same one that
  carried the last confirmed address, a check that gets *no answer* is no longer
  treated as danger: nothing can leave past the VPN server, so a silent tunnel is
  an outage, not a leak. The Internet stays open for up to a minute
  ([`max_unverified_tunnel`](#settings)) while the checks keep asking, and open
  connections, also those of protected programs, survive the stall instead of
  being cut. An answer with a wrong address still blocks at once, and any change
  of adapters, addresses or routes still pauses at once. With the VPN on another
  device, or no VPN tunnel here, nothing changes. All three systems.
- **Fixed** (Windows): "Your VPN on this PC cannot reconnect while blocked" was
  shown for VPNs that work inside Windows (such as OpenVPN with Data Channel
  Offload) even after their program had been allowed. It is now shown only while
  the program is not allowed.

## What's new in 1.4.1

- **Quiet notifications** (Windows): of several messages in a row only the
  newest is shown, and the one before it is taken off the screen. While you are
  away or the computer is locked nothing is shown; when you return you get only
  the latest message, not every one that came up meanwhile.
- **No question while the window is open** (Windows): "The Internet is blocked.
  Open the window?" is not asked then; the task bar button flashes instead. A
  question whose reason has passed closes by itself, and after **No** it is not
  asked again for 10 minutes.
- **Fewer needless pauses:** when the last confirmation of your address is
  getting old, the program checks more often and asks two services at once, so
  that one slow answer on a slow VPN or phone connection no longer closes the
  Internet for a few seconds. A check may also take up to 6 seconds instead of
  4, so a connection busy with a large upload is no longer taken for a lost
  one. All three systems.
- The **Accept** list (only this address / same country / same country +
  provider) is gone from the window: **Always allow these countries** and ranges
  made from your accepted addresses do the same, visibly. A `follow` setting you
  made before keeps working and is shown in the window.

## What's new in 1.4.0

- **[Network adapters](#network-adapters)** (Windows): the adapter list of Windows
  Settings inside the program, with enable, disable and the choice of the
  connection your Internet comes from. Hide the adapters you never use, and tick
  **Notify** to be warned while an adapter is not disabled.
- **Fixed: a new address could be accepted without you.** Turning protection on
  or starting the program again locked whatever address was in use, for example
  another VPN location. Now it waits for an address you accepted before, or for
  **Approve address**. All three systems.
- **Fixed:** a removed address also takes its country and provider out of what is
  remembered, also when it is removed while protection is off.

## What's new in 1.3.0

- **Linux and macOS**, with the same protection, rules, protected websites and a
  window in your browser.
- Linux packages for Debian/Ubuntu (`.deb`), Fedora/RHEL (`.rpm`) and others
  (`.tar.gz`), on PCs and ARM; a universal installer for macOS.

## What's new in 1.2

- Setup program for Windows; programs and websites that work only while
  protected, with all subdomains and also in open browsers; always allowed
  countries; start with Windows; IP ranges from selected rows; reconnects by
  itself; new icons.

## Install

### Windows

1. Download [`AnyVPNKillSwitch-Setup.exe`](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch-Setup.exe)
   and run it. To update later, run the newer setup program: settings are kept.
2. Connect your VPN.
3. Open **AnyVPN Kill Switch**. The first time, your current address is locked:
   **Protected**.
4. VPN program running on this PC? Press **VPN program** and choose it, so it can
   reconnect while the Internet is blocked.
5. Optional: add countries, protected programs and websites, and turn on **Start
   with Windows**.

A portable [`AnyVPNKillSwitch.exe`](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch.exe)
is also attached to every release; put it in its own folder, preferably under
`C:\Program Files`. When the setup program finds a running portable copy, it
brings its settings along. Closing the window does not stop protection; the
program stays in the system tray.

The files are not code signed, so Windows SmartScreen or an antivirus may warn
about them. If you run another firewall or security suite, allow
`AnyVPNKillSwitch.exe` to connect, or its checks will fail.

### Linux

Needs systemd, nftables and iproute2 (present on current desktops).

```sh
# Debian, Ubuntu, Linux Mint
sudo apt install ./anyvpn-kill-switch_amd64.deb
# Fedora, RHEL
sudo dnf install ./anyvpn-kill-switch.x86_64.rpm
# any other distribution
tar xzf anyvpn-kill-switch-linux-amd64.tar.gz && cd anyvpn-kill-switch-*-linux-amd64 && sudo ./install.sh
```

The service starts at once, with protection **off**. Then:

```sh
sudo anyvpn on        # connect your VPN first
anyvpn ui             # the window in your browser (also in the application menu)
sudo anyvpn status
```

Optional but useful: `curl` (for the self test), `wireguard-tools` (so that
WireGuard servers are found), `libnotify` (desktop messages).

### macOS

1. Download [`AnyVPNKillSwitch-macos.pkg`](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch-macos.pkg).
2. The package is not signed with an Apple certificate. Install it from Terminal:
   `sudo installer -pkg ~/Downloads/AnyVPNKillSwitch-macos.pkg -target /`
   (or open it, and allow it under System Settings → Privacy & Security).
3. Connect your VPN, then `sudo anyvpn on`, or open **AnyVPN Kill Switch** in
   Applications for the window.

### Check that blocking works

Windows: open the text panel (tray menu) and type `test`. Linux and macOS:
`sudo anyvpn test`. The result should be `PASSED`.

## The window

| Part | What you do there |
|---|---|
| Header | State and current address, country and provider; turn protection on or off |
| Approve address | Review the current address and reconnect |
| Block now | Cut the Internet until you approve |
| VPN program (Windows) | Choose programs that stay online while blocked |
| VPN servers (Linux, macOS) | Servers that stay reachable while blocked |
| Network adapters (Windows) | Enable, disable or prefer a network connection |
| No Internet from these countries | Add or remove blocked countries |
| Always allow these countries | Addresses there need no approval |
| Accepted addresses | Always allow, never allow or remove addresses; make a range |
| Programs only while protected (Windows) | Programs that get no Internet without protection |
| Sites only while protected | Websites that do not open without protection |
| Adapter lock (Linux, macOS) | Keep traffic inside the VPN tunnel: automatic, always on or off |
| Start with Windows / from the beginning | Protect from system start |

**An IP range without typing:** select one or more rows (Shift for several),
choose how wide it should be, and press **Always allow this range**.

On Linux and macOS the window is a page on this computer only. `anyvpn ui` (or
the application icon) asks for administrator rights and opens it with a link
that works once.

## Network adapters

![Network adapters window of AnyVPN Kill Switch: Windows network connections with status, the Internet source, VPN tunnel, notify check boxes and hidden adapters](docs/anyvpn-network-adapters-windows.png)

*Windows.* The **Network adapters** button shows the same adapters as Windows
Settings > Network & internet > Advanced network settings, with their status and
where your Internet comes from now (**In use**). A VPN on this computer is shown
as **VPN tunnel**.

- **Enable / Disable** do what the buttons in Windows Settings do. You are asked
  first if you would disable the connection in use, your VPN adapter or your only
  network card.
- **Use for Internet** makes Windows prefer that connection (by setting its
  interface metric to 10), also after a restart. Your VPN keeps running over it;
  if the change would send traffic around the VPN, it is undone.
- **Automatic order** gives the preferred adapter its earlier priority back.
  Uninstalling does the same. Adapters you disabled stay disabled, as in Windows.
- **Notify** (the box in front of an adapter): while that adapter is not
  disabled, you are told, in a Windows notification and in the window. The
  message comes when the box is ticked, when the program starts, when the adapter
  is enabled again and when it connects later. Use it for a connection that
  should stay off. It works while the kill switch is in the tray, also with
  protection off.
- **Hide** takes the selected adapters (Ctrl or Shift for several) out of the
  list, for example old virtual adapters. Nothing changes in Windows. **Show
  hidden adapters** lists them again, with **Unhide**. The adapter that carries
  your Internet or your VPN is always shown.

Changing the connection usually changes your public address, so the kill switch
blocks until it is accepted. To join a Wi-Fi network, use Windows itself
(**Windows settings** button).

## Which addresses are accepted

- the address in use **the very first time** protection is turned on;
- an address you accept with **Approve address**;
- addresses covered by your own choices: ranges and countries you always allow
  (and the `follow` setting, if you set it).

Nothing else opens the Internet. Turning protection on again, or starting the
computer, waits for one of these; with another address (another VPN location,
for example) the Internet stays blocked until you approve it. **Remove** takes an
address out of the list and out of what is remembered.

## Reconnecting by itself

When the address changes, the Internet is blocked. As soon as an accepted address
is seen again and stays for a few seconds, it opens by itself (`auto_resume`). A
connection that keeps failing has to stay good for a whole minute first.

Many VPNs give a new IPv6 address on every connection. If your accepted IPv4
address is back but IPv6 differs or is missing, the Internet opens with **IPv6
kept blocked** until the accepted IPv6 address returns.

A block you made with **Block now** never ends by itself.

## Your VPN on Linux and macOS

While the Internet is blocked, your VPN must still reach its server to
reconnect. Its server addresses stay reachable:

- **found automatically** from WireGuard (`wg`), from the route VPN programs add
  to their server (OpenVPN, OpenConnect and many others), from IPsec (Linux) and
  from the built-in VPN of macOS; recently used servers are remembered;
- or **added by you**: `sudo anyvpn vpn add vpn.example.com` (an address or a
  name, also in the window). Names are looked up by the kill switch itself.

Add your server if your VPN app cannot reconnect while blocked, for example a
VPN that runs as a macOS app extension, a proxy client, or a provider where you
often switch servers.

When the Internet goes through a VPN tunnel and its server is known, traffic may
use only that tunnel, so a drop is blocked at once (`lock_adapter`). Networks
that your VPN routes around its tunnel (split tunnelling) stay reachable, as
long as you are protected. A VPN program that sends some traffic around the
tunnel by itself, such as a proxy client with "direct" rules, cannot be told
apart: set the adapter lock to **Off** for it.

## Protect from system start

**Windows:** the option creates a task in the Windows Task Scheduler that starts
the program, with its Administrator rights, when you sign in. Windows starts such
tasks shortly after sign-in, not before it.

**Linux and macOS:** turn on the box in the window, or `sudo anyvpn autostart on`.
On Linux the kill switch is in place before the network comes up; on macOS a few
seconds after start-up.

In every case the Internet then stays closed until an address you accepted before
(or one in an always allowed country or range) is seen, and opens by itself.

## Programs online only while protected

*Windows.* Add programs under **Programs only while protected** (from the running
programs or by choosing `.exe` files), for example a trading app, a messenger or a
torrent client that must never see your real IP address. A listed program has
Internet only while protection is on and shows **Protected**. In every other case
it is blocked, and the app tells you why when it sees the program running:

- protection is off (grey), paused or blocked;
- the kill switch is closed, was ended or crashed;
- Windows was restarted.

The blocks are *persistent* Windows firewall filters: they stay until you remove
the program from the list, uninstall, or run `AnyVPNKillSwitch unlock`. Do not
add your VPN or proxy program here: it could then never connect. A program listed
here cannot also be in the **VPN program** list.

**Updated or moved programs.** Many programs install each new version into a new
folder. While the kill switch runs, it finds such a new version and protects it
too. If a protected program cannot be found at all, you are told and asked to
choose its new location, and the list marks it **not found**. While the kill
switch is not running, a new version is not noticed: turn on **Start with
Windows**.

What this does not cover: name lookups are made by Windows itself, and helper
programs or services of a program have their own files, so add them too.

## Websites open only while protected

Type the website under **Sites only while protected** and press **Enter** or
**Add site** (Linux and macOS also: `sudo anyvpn site add example.com`). Write it
any way you like: `google.com`, `www.google.com`, a full link such as
`https://www.google.com/search?q=x`, just `google`, several sites at once, or an
international domain. **One entry is enough for the whole site: the domain and
every subdomain** (`www.example.com`, `app.example.com`,
`anything.example.com`) open only while protection is on and shows
**Protected**. Otherwise, also while the program is closed, they do not open, and
you are told why when something on this computer asks for one.

How it works, without a browser extension:

| | Windows | Linux | macOS |
|---|---|---|---|
| The addresses of the site (IPv4 and IPv6) are blocked, so connections a browser already has, also over QUIC, end | Windows firewall | nftables | pf |
| The domain and its usual names point to this computer | hosts file | hosts file | hosts file |
| Every other subdomain | name resolution rule | systemd-resolved, or the DNS queries are redirected | files in `/etc/resolver` |
| Browsers' own encrypted DNS is turned off (they may say they are managed) | Chrome, Edge, Brave, Chromium, Firefox | Chrome, Chromium, Edge, Brave, Firefox | turn it off yourself |

For the first two minutes browsers (on Linux and macOS: everything) also lose UDP
port 443 (QUIC), and for ten minutes addresses shared with many other sites
(large content networks) are included; your VPN is never affected. Restart a
browser once after adding the first site. `browser_dns = false` leaves browser
settings alone. Everything is undone while protected, by removing the site from
the list, and by uninstalling (Windows also `AnyVPNKillSwitch unlock`).

Good to know:

- A browser extension or program with its own VPN or proxy resolves names at the
  other end and is not covered. Tor Browser is not covered.
- A page that is already open stays on screen, and a page your browser saved
  may still be shown, but nothing new is loaded from the site.
- While a site is blocked, other sites served from the same addresses (for
  example other Google services when you protect `google.com`) may not load.
- If a web server on this computer uses ports 80 and 443, a blocked site shows
  that server's page or a certificate warning. It still does not open.
- Websites are given by name; a bare IP address cannot be protected.
- Programs use some well known sites in the background, so while such a site is
  blocked you may see its notice without visiting it (at most once in 5 minutes).
- On Windows, a security program that protects the hosts file may prevent the
  block; the window shows a warning then.
- On Linux without systemd-resolved, subdomains that are not in the hosts file
  are only covered while the service runs.

## How a change is noticed

| Detector | What it catches | How fast |
|---|---|---|
| Adapter lock | A VPN tunnel on this computer disappears | Immediate: the firewall rule no longer matches |
| System notifications | Adapter, address, route, proxy or sleep changes | Immediate |
| Tripwire | Changes *upstream* that your system never sees: connections kept open break when the exit changes | A reset is seen as it arrives |
| Silence | The path stops answering altogether (not counted inside an unchanged VPN tunnel on this computer) | 3 seconds |
| UDP check (STUN) | A new exit address; UDP leaving through a different address than TCP | Every second, one round trip |
| Full check (HTTPS) | The authoritative address and country | Every 2 to 4 seconds; more often, two at once, when the last answer is getting old |

When a detector is only suspicious, the Internet is closed first, the address is
verified, and it reopens if nothing changed. In testing on a connection with
about 130 ms latency that pause lasted 0.4 to 0.9 seconds.

**Paused while checking** means the address could not be confirmed for
`max_unverified` seconds (10). This is what catches a leak that nothing else
shows: if the VPN on your phone or router drops, your computer notices no change,
and on a filtered connection the checks may simply get no answer while other
traffic already leaves through your real address. So no answer for that long
closes the Internet until a check answers with an accepted address.

When the VPN runs on this computer it is different: everything is routed into
its tunnel, and traffic in a tunnel can only reach the Internet through the VPN
server. As long as that is still so, unchanged since the last confirmed answer,
the program waits up to `max_unverified_tunnel` seconds (60) before pausing. On an
unreliable connection, especially with the VPN in TCP mode, where one lost packet
can stall the whole tunnel for many seconds, this keeps a short stall from
turning into a longer interruption.

A change made outside your computer cannot be seen without traffic, so no
program on the computer can promise zero exposure for it. If the device that runs
the VPN has its own "block connections without VPN" setting, turn it on as well
and check that your way of sharing the connection still works with it.

## Commands

### Linux and macOS

All need administrator rights, for example `sudo anyvpn status`.

| Command | Meaning |
|---|---|
| `status` | State, addresses, health of every detector |
| `on` / `off` | Turn protection on / off |
| `approve` / `block` / `check` | As in the window |
| `test` | Prove that another program really is blocked |
| `autostart on\|off` | Protect from system start |
| `follow ip\|country\|network` | What counts as an accepted address |
| `country block\|unblock\|allow\|unallow <code>` | Two letter codes such as `DE`, `US`, `CN` |
| `range trust\|block <cidr\|current>`, `range remove <cidr>` | Ranges |
| `lookup <ip>` | Country and provider of an address |
| `vpn list \| add <server> \| remove <n>` | VPN servers reachable while blocked |
| `site list \| add <domain> \| remove <domain or n>` | Websites open only while protected |
| `adapter auto\|always\|off` | Lock traffic to the VPN adapter |
| `notify` | Send a test message (Linux, macOS) |
| `location` | Whether the system's location services are on (Linux, macOS) |
| `ui` | Open the window |
| `log`, `update`, `cleanup`, `version` | Log, update check, remove every rule |

### Windows text panel

The tray menu opens a text panel with the same functions: `status`, `start`,
`stop`, `approve`, `block`, `check`, `test`, `follow`, `country`, `range`,
`lookup`, `allow pick|list|add|remove` (programs online while blocked), `guard
pick|list|add|remove` (programs online only while protected), `site`, `adapter`,
`autostart`, `update [install]`, `restart`, `shutdown`. From an Administrator
terminal: `AnyVPNKillSwitch start | status | block | stop | shutdown | unlock |
version`.

## If the Internet stays blocked

- **Linux, macOS:** `sudo anyvpn off`. It also works when the service is not
  running. `sudo anyvpn cleanup` (with the service stopped) removes everything,
  including website blocks.
- **Windows**, in an Administrator terminal:
  `"C:\Program Files\AnyVPN Kill Switch\AnyVPNKillSwitch.exe" unlock`

On Linux and macOS, stopping the service (`systemctl stop anyvpn`) keeps the
computer closed on purpose; turn protection off first if you want it open.
Restarting the computer clears the kill switch rules (on Windows use *Restart*,
not *Shut down*).

## Updates and uninstall

While protected, the program asks GitHub twice a day whether a newer version was
released.

- **Windows:** it tells you in the tray and the window. **Update** installs it
  only if the file carries the maintainer's Ed25519 signature. Running a newer
  setup program does the same. Uninstall in Settings → Apps.
- **Linux:** install the newer package the same way as the first. Uninstall with
  `sudo apt remove anyvpn-kill-switch`, `sudo dnf remove anyvpn-kill-switch`, or
  `sudo ./uninstall.sh` from the archive.
- **macOS:** install the newer package. Uninstall with
  `sudo /usr/local/share/anyvpn/uninstall.sh`.

An update keeps the Internet closed until the new version has verified your
address. Uninstalling removes every rule, website block and browser policy.
Turn the check off with `update_check = false`.

## Settings

`anyvpn.ini` is documented inside: next to the program on Windows, in
`/etc/anyvpn/` on Linux and macOS. The window and the commands save their changes
there; after editing it by hand, restart protection (Windows: off and on again;
Linux: `sudo systemctl restart anyvpn`; macOS: `sudo launchctl kickstart -k
system/com.cloudtart.anyvpn`).

| Key | Default | Meaning |
|---|---|---|
| `follow` | `ip` | `ip`; `country` (any address in the same country) or `network` (same country and provider network); not in the window |
| `ipv4_prefix` | `32` | How much of an IPv4 address must match |
| `block_country` | none | Countries that never get Internet |
| `allow_country` | none | Countries that are always accepted |
| `trust_range` / `block_range` | none | Ranges always / never accepted |
| `auto_resume` | `true` | Reconnect when an accepted address is back |
| `interval` | `2` | Seconds between full checks |
| `max_unverified` | `10` | Pause if the address is not confirmed for this long |
| `max_unverified_tunnel` | `60` | Used instead while the Internet goes only through the same VPN tunnel on this computer; `0` = never |
| `tripwire` | `true` | Keep sentinel connections open |
| `tripwire_beat` | `1000` | Milliseconds between heartbeats per connection |
| `max_silence` | `3` | Pause if no detector hears anything for this long |
| `udp_check` | `true` | Use the STUN check |
| `lock_adapter` | `auto` | `auto`, `always`, `off` |
| `allow_lan` | `false` | Allow the local network while blocked |
| `update_check` | `true` | Look for new versions |
| `allow` | none | Windows: VPN programs, online even while blocked |
| `guard` | none | Windows: programs online only while protected |
| `site` | none | Domains (with subdomains) open only while protected |
| `browser_dns` | `true` | Turn off the browsers' own DNS while sites are listed |
| `vpn_server` | none | Linux, macOS: servers reachable while blocked |
| `autostart` | `false` | Linux, macOS: protect from system start |
| `ui_port` | `47800` | Linux, macOS: port of the window |

Blocked countries and blocked ranges always win over everything else. When any
are configured, the Internet is kept closed at start until the address is known.
Never add the country of your real connection to the always allowed countries.

While an adapter lock is on, virtual machines can use the Internet only through
the VPN tunnel on Linux and macOS; on Windows their traffic, also that of WSL 2,
is blocked.

## Data use

Measured on one connection, payload only (TCP/IP headers add to it), for
24 hours of running at the default settings:

| Part | About |
|---|---|
| Tripwire (2 connections) | 115 MB |
| Full checks (every 4 s while the UDP check answers) | 100 MB (twice that otherwise) |
| UDP check | 10 MB |

On a metered connection, `tripwire_beat = 3000`, `interval = 5` and
`max_unverified = 25` bring it to roughly 90 MB.

## Limits

- Changes upstream of the computer are detected through traffic, as described
  above. Between the change and the detection, traffic can leave through the new
  path.
- A VPN whose server is given as a domain name may fail to reconnect while
  blocked because DNS is closed. On Linux and macOS add that name as a VPN
  server.
- Proxy-type clients: proxies set in the system (Windows, macOS, GNOME on Linux)
  are checked; proxies configured only inside a program, and PAC scripts, are
  not. On Windows do not allow a proxy program, or the browser leaks through it.
- Some networks send UDP through a pool of changing addresses. If the program
  blocks with a changed `udp` address while the TCP address stayed the same,
  always allow a range of those addresses, or set `udp_check = false`.
- **Windows:** VPNs that work inside the kernel (the official WireGuard client,
  the built-in Windows VPN) cannot be allowed as a VPN program; turn protection
  off, reconnect, and turn it on again. OpenVPN with Data Channel Offload was
  seen to reconnect while blocked once its client's program was allowed. Between
  start-up and sign-in the Internet is not watched; protected programs and
  websites stay blocked meanwhile.
- **Linux:** other firewalls keep working beside it; nothing they allow gets past
  the kill switch.
- **macOS:** the kill switch uses the standard `/etc/pf.conf`; if you replaced it,
  restore its `com.apple/*` anchor. The firewall of a VPN program keeps working
  beside it: what that firewall blocks stays blocked. Messages come from
  “Script Editor”: allow it in System Settings > Notifications (the window has a
  test button). Between start-up and the start of the service
  the Internet is not watched. Programs cannot be allowed or blocked one by one:
  the packet filter does not know them.
- Country and provider data is approximate, like all IP location data.

## Frequently asked questions

### How do I block the Internet when my VPN disconnects?

Install AnyVPN Kill Switch, connect your VPN and turn protection on. The first
time, it locks the current address. When the VPN drops, the address changes and
the Internet is blocked until the accepted address is back.

### Is there a kill switch for Linux that works with any VPN?

Yes: install the package, connect your VPN and run `sudo anyvpn on`. It uses
nftables and works with WireGuard, OpenVPN, OpenConnect, IPsec and proxy clients,
whether the VPN runs on this computer or elsewhere.

### Does it work on macOS?

Yes, on macOS 13 and later, Apple silicon and Intel, using the built-in packet
filter.

### Can I stop one app from using the Internet unless the VPN is connected?

On Windows: add it under **Programs only while protected**. It is offline unless
the address you accepted (your VPN) is in use and verified.

### Can I block websites unless the VPN is on?

Yes, on all three systems: add the domain under **Sites only while protected**.
One entry covers all subdomains.

### Why is my new VPN server or location blocked?

Because you have not accepted that address yet. Press **Approve address** (Linux
and macOS also: `sudo anyvpn approve`). To accept the other servers of your
provider too, select their rows under **Accepted addresses** and press **Always
allow this range**, or add the country under **Always allow these countries**.

### Why does it pause although my Internet works?

It pauses when no address check gets an answer for 10 seconds (see
[How a change is noticed](#how-a-change-is-noticed)). That usually means the
connection really stopped for that long, often unnoticed while reading. A VPN
in TCP mode on a mobile or lossy connection is prone to such stalls; its UDP
mode or WireGuard usually is not. With the VPN running on this computer the
program waits up to a minute instead, because the tunnel lets nothing out past
the VPN server.

### Why do some sites not open while I am protected?

On Linux and macOS the adapter lock lets traffic leave only through the VPN
tunnel. If your VPN is meant to reach some sites directly (for example the sites
of your own country) and they do not open, the program that does this is going
around the tunnel in a way that cannot be told from a leak. Set **Adapter lock**
to **Off** in the window (or `sudo anyvpn adapter off`); the other protections
stay on.

### Will it reconnect by itself?

Yes. When your accepted IP address, or an address in an always allowed country or
range, is back, the Internet opens without a click. A new address waits for you.

### Is it free? Does it collect data?

It is free and open source (MIT). It has no account, no ads and no telemetry; see
[Privacy](#privacy).

## Privacy

There is no server of its own and no telemetry. To learn your address the
program contacts public services: Cloudflare (`1.1.1.1`, `cloudflare.com`),
ipify, icanhazip, Amazon `checkip`, ifconfig.me, Google (`gstatic.com`,
`google.com`) and public STUN servers, and it resolves their names through your
DNS servers (asked directly, so that your protected sites cannot get in the way;
`1.1.1.1` and `8.8.8.8` only if none of yours answers). These services see your
public address, including while other programs are blocked. The update check
contacts `api.github.com`, only while protected. All of this can be changed or
turned off in `anyvpn.ini`. Country lookups are done offline. The accepted
addresses stay on your computer (Windows: next to the program; Linux:
`/var/lib/anyvpn`; macOS: `/var/db/anyvpn`). Links to cloudtart.com in the program
carry a tag saying they were opened from the app.

## Build from source

Needs [Go](https://go.dev/dl/) 1.24+. The Windows program also needs a MinGW-w64 `gcc` with `windres` (for example
[w64devkit](https://github.com/skeeto/w64devkit)), and the setup program
[Inno Setup](https://jrsoftware.org/isinfo.php) 6.3+. The version is in the file
`VERSION`.

```
.\build.ps1                                   # Windows program
.\build.ps1 -Installer                        # and the setup program
packaging/linux/build.sh 1.3.0 amd64 dist     # .deb, .rpm (with rpmbuild), .tar.gz
packaging/macos/build.sh 1.3.0 dist           # .pkg, on a Mac
go test ./internal/...                        # tests, no administrator rights needed
sh test/linux/run.sh <linux binary>           # the kill switch on a real kernel (Docker)
go run ./tools/icongen                        # redraw the icons
```

| Folder | Contents |
|---|---|
| `cmd/anyvpn` | Windows program: firewall filters, window, tray, panel |
| `cmd/anyvpn-unix` | Linux and macOS program: service, commands, firewall |
| `internal/daemon`, `internal/webui` | Linux and macOS protection service and window |
| `internal/nft`, `internal/pf`, `internal/unixnet` | nftables and pf rules, system tools |
| `installer`, `packaging` | Setup program and packages |
| `internal/engine` | The state machine that opens and closes the gate |
| `internal/detect` | Address checks, STUN, tripwire |
| `internal/policy`, `internal/config`, `internal/history` | Which addresses are accepted |
| `internal/guard`, `internal/sites`, `internal/autostart` | Protected programs and websites, start with Windows |
| `internal/netadapters` | Network adapter list and changes (Windows) |
| `internal/update`, `tools/release`, `release.ps1` | Signed releases and updates |
| `internal/geo`, `tools/geogen` | Offline location data |
| `test` | End-to-end tests, run by GitHub on every change |

Publishing a version (maintainer): set `VERSION`, then `.\release.ps1 -Notes "..."`;
the Linux and macOS packages are the ones GitHub built and tested. Installed
Windows copies only accept releases signed with the maintainer's key. If you fork
the project, make your own key with `go run ./tools/release keygen -key <file>`
and change `internal/update/key.go` and the repository name in
`internal/update/update.go`. Give your setup program its own `AppId`.

Update the location data:

```
go run ./tools/geogen -country dbip-country-lite-YYYY-MM.csv.gz -asn dbip-asn-lite-YYYY-MM.csv.gz -date YYYY-MM
```

## Made by CloudTart

AnyVPN Kill Switch is made by **[CloudTart](https://cloudtart.com)**:
web design, SEO and digital marketing.

Need a website or better Google rankings?
[Talk to CloudTart](https://cloudtart.com/contact/).

## License and credits

Code and application icons: [MIT](LICENSE). The CloudTart name and logo
(`cmd/anyvpn/brand.bmp`) belong to CloudTart and are not covered by that license.

IP to Country Lite and IP to ASN Lite data by [DB-IP](https://db-ip.com),
licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Provided without warranty. Verify with `test` that blocking works on your system
before you rely on it.
