<img src="docs/icon.png" width="72" align="right" alt="">

# AnyVPN Kill Switch

**A free Windows kill switch for any VPN or proxy.** It keeps your PC online only
while your public IP address, network or country is one you accepted, and blocks
the Internet the moment that changes. IP leak protection for Windows 10 and 11,
with blocking by country.

**[Download the latest version](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest)**
 · [All releases](../../releases)

Made by [CloudTart](https://cloudtart.com).

![AnyVPN Kill Switch window: protection status, countries, accepted addresses and protected programs](docs/screenshot.png)

## Why

Many VPN and proxy clients have no kill switch, and none of them can help when
the VPN runs somewhere else, for example on a phone or router that shares its
Internet with the PC: Windows sees no change at all when it drops. AnyVPN Kill
Switch watches the address the Internet sees you with, so it works with **any
VPN**, wherever it runs.

## Features

- **VPN kill switch for any client.** Blocking is done by the Windows Filtering
  Platform, in the kernel.
- **Reconnects by itself** when the address you accepted is back.
- **Block Internet by country**, and **always allow** other countries.
- **Programs and sites that work only while protected.** Choose programs that
  never get Internet, and domains that open in no browser, unless protection is
  on, even when this app is closed.
- **Starts with Windows** and protects from the beginning.
- **Handles rotating VPN addresses.** Accept only the exact address, any address
  in the same country, or the same country *and* network provider.
- **Accepted address list** with country and provider. Build a range from the
  rows you select; nothing to type.
- **Fast detection** of changes your PC cannot see (tripwire connections, UDP
  check), not only periodic IP checks.
- **Fails closed.** If the program crashes or is killed, the Internet stays
  blocked.
- **Setup program** that also updates, and signed one-click updates.
- No account, no telemetry.

## Install

1. Download `AnyVPNKillSwitch-Setup.exe` from the
   [latest release](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest)
   (version 1.2.0 and later) and run it. To update later, run the newer setup
   program: settings are kept.
2. Connect your VPN.
3. Open **AnyVPN Kill Switch**. Your current address is locked: **Protected**.
4. VPN program running on this PC? Press **VPN program** and choose it, so it can
   reconnect while the Internet is blocked.
5. Optional: add countries, protected programs and sites, and turn on **Start
   with Windows**.

A portable `AnyVPNKillSwitch.exe` is also attached to every release; put it in
its own folder, preferably under `C:\Program Files`. When the setup program finds
a running portable copy, it brings its settings along.

Closing the window does not stop protection; the program stays in the system tray.

To check that blocking works on your system, open the text panel (tray menu) and
type `test`. The result should be `PASSED`.

The files are not code signed, so SmartScreen or an antivirus may warn about
them. If you run another firewall or security suite, allow `AnyVPNKillSwitch.exe`
to connect, or its checks will fail.

The icon in the tray, the title bar and the task bar shows the state:
**green** protected, **red** blocked, **grey** not protecting, **yellow** paused
while checking.

## The window

| Part | What you do there |
|---|---|
| Header | State and current address, country and provider; update button |
| Approve address | Review the current address and reconnect |
| Block now | Cut the Internet until you approve |
| VPN program | Choose programs that stay online while blocked |
| Accept | Only this address / same country / same country + provider |
| Turn off / on | Turn protection off (the program stays in the tray) or on |
| No Internet from these countries | Add or remove blocked countries |
| Always allow these countries | Addresses there need no approval |
| Accepted addresses | Always allow, never allow or remove addresses; make a range |
| Programs only while protected | Programs that get no Internet without protection |
| Sites only while protected | Domains that do not open without protection |
| Start with Windows | Protect from the moment you sign in |

**A range without typing:** select one or more rows (Ctrl or Shift for several),
choose how wide it should be, and press **Always allow this range**.

## Reconnecting by itself

When the address changes, the Internet is blocked. As soon as an accepted address
is seen again and stays for a few seconds, it opens by itself (`auto_resume`). A
connection that keeps failing has to stay good for a whole minute first.

Many VPNs give a new IPv6 address on every connection. If your accepted IPv4
address is back but IPv6 differs or is missing, the Internet opens with **IPv6
kept blocked** until the accepted IPv6 address returns.

A block you made with **Block now** never ends by itself.

## Start with Windows

The option creates a task in the Windows Task Scheduler that starts the program,
with its Administrator rights, when you sign in. It then keeps the Internet
closed until it sees an address you accepted before (or one in an always allowed
country or range), and opens by itself. If your VPN runs on this PC, allow its
program so that it can connect while closed.

Windows starts such tasks shortly after sign-in, not before it.

## Programs online only while protected

Add programs under **Programs only while protected** (from the running programs
or by choosing `.exe` files). A listed program has Internet only while protection is
on and shows **Protected**. In every other case it is blocked, and the app tells
you why when it sees the program running:

- protection is off (grey), paused or blocked;
- the program is closed, was ended or crashed;
- Windows was restarted.

The blocks are *persistent* Windows firewall filters: they stay until you remove
the program from the list, uninstall, or run `AnyVPNKillSwitch unlock`. If a
program updates itself into a new folder, add it again. Do not add your VPN or
proxy program here: it could then never connect. A program listed here cannot
also be in the **VPN program** list.

What this does not cover: name lookups are made by Windows itself, and helper
programs or services of a program have their own files, so add them too.

## Sites open only while protected

Add a domain under **Sites only while protected** (a pasted address such as
`https://www.example.com/page` works too). The domain and its subdomains open
only while protection is on and shows **Protected**. Otherwise, also while the
program is closed, they do not open, and the app tells you why when something on
this PC asks for one.

How: while blocked, the program

- points the domain and its usual names (`www`, `app`, `api`, `login` and so on)
  to this computer in the Windows hosts file, which browsers read even when they
  use their own encrypted DNS;
- adds a Windows name resolution rule for every other subdomain;
- adds the domain to the exceptions of the Windows system proxy, so that a proxy
  cannot fetch it.

Everything is undone while protected, by removing the site from the list, by
uninstalling, and by `AnyVPNKillSwitch unlock`.

Good to know:

- A browser with its own encrypted DNS provider may still resolve an unusual
  subdomain. Add that subdomain as a site of its own.
- A browser extension or program with its own proxy settings resolves names at
  the proxy and is not covered.
- A page that is already open may keep its connection until you close it.
- If a web server on this PC (IIS, Apache) uses ports 80 and 443, a blocked site
  shows that server's page or a certificate warning. It still does not open.
- A domain the address checks need (for example `google.com`) cannot be added;
  add a more specific name such as `mail.google.com`.
- A security program that protects the hosts file may prevent the block; the
  window shows a warning then.
- After a power cut while protected, sites are blocked again when the program
  starts, so turn on **Start with Windows**.

## How a change is noticed

| Detector | What it catches | How fast |
|---|---|---|
| Adapter lock | A VPN tunnel on this PC disappears | Immediate: the kernel filter no longer matches |
| Windows notifications | Adapter, address, route, proxy or sleep changes | Immediate |
| Tripwire | Changes *upstream* that Windows never sees: connections kept open break when the exit changes | A reset is seen as it arrives |
| Silence | The path stops answering altogether | 3 seconds |
| UDP check (STUN) | A new exit address; UDP leaving through a different address than TCP | Every second, one round trip |
| Full check (HTTPS) | The authoritative address and country | Every 2 to 4 seconds |

When a detector is only suspicious, the Internet is closed first, the address is
verified, and it reopens if nothing changed. In testing on a connection with
about 130 ms latency that pause lasted 0.4 to 0.9 seconds.

A change made outside your computer cannot be seen without traffic, so no
program on the PC can promise zero exposure for it. If the device that runs the
VPN has its own "block connections without VPN" setting, turn it on as well and
check that your way of sharing the connection still works with it.

## Text panel and commands

The tray menu opens a text panel with the same functions and more:

| Command | Meaning |
|---|---|
| `status` | State, addresses, health of every detector |
| `start` / `stop` | Turn protection on / off (stays in the tray) |
| `approve` / `block` / `check` | As in the window |
| `test` | Prove that another program really is blocked |
| `follow ip\|country\|network` | What counts as an accepted address |
| `country block\|unblock\|allow\|unallow <code>` | Two letter codes such as `DE`, `US`, `CN` |
| `range trust\|block <cidr\|current>` | For example `range trust 203.0.113.0/24` |
| `range remove <cidr>` | Forget a range |
| `lookup <ip>` | Country and provider of an address |
| `allow pick \| list \| add <path> \| remove <n>` | Programs that stay online while blocked |
| `guard pick \| list \| add <path> \| remove <n>` | Programs online only while protected |
| `site list \| add <domain> \| remove <domain or n>` | Sites open only while protected |
| `adapter auto\|always\|off` | Lock traffic to the current network adapter |
| `autostart on\|off` | Start with Windows |
| `update [install]`, `restart` | Check for and install a new version |
| `shutdown` | Turn protection off and close the program |

From an Administrator terminal:
`AnyVPNKillSwitch start | status | block | stop | shutdown | unlock | version`

## If the Internet stays blocked

```
AnyVPNKillSwitch unlock
```

It removes every filter of the program, also those of protected programs, and
the blocks of protected sites. The kill switch filters are also cleared by
restarting Windows (use *Restart*, not *Shut down*); the others are not.

## Updates

While protected, the program asks GitHub twice a day whether a newer version was
released and tells you in the tray and the window. **Update** downloads it and
installs it only if the file carries the maintainer's Ed25519 signature. After
installing, protection restarts with the Internet closed until your accepted
address is verified again. Turn the check off with `update_check = false`.

Running a newer setup program does the same: it stops the running copy with the
Internet closed and starts the new one. Uninstalling removes every filter and the
startup task.

## Settings

`anyvpn.ini` is created next to the program and is documented inside. The window
and the panel save their changes there; after editing it by hand, turn
protection off and on again.

| Key | Default | Meaning |
|---|---|---|
| `follow` | `ip` | `ip`, `country`, `network` |
| `ipv4_prefix` | `32` | How much of an IPv4 address must match |
| `block_country` | none | Countries that never get Internet |
| `allow_country` | none | Countries that are always accepted |
| `trust_range` / `block_range` | none | Ranges always / never accepted |
| `auto_resume` | `true` | Reconnect when an accepted address is back |
| `interval` | `2` | Seconds between full checks |
| `max_unverified` | `10` | Pause if the address is not confirmed for this long |
| `tripwire` | `true` | Keep sentinel connections open |
| `tripwire_beat` | `1000` | Milliseconds between heartbeats per connection |
| `max_silence` | `3` | Pause if no detector hears anything for this long |
| `udp_check` | `true` | Use the STUN check |
| `lock_adapter` | `auto` | `auto`, `always`, `off` |
| `allow_lan` | `false` | Allow the local network while blocked |
| `update_check` | `true` | Look for new versions |
| `allow` | none | VPN programs: online even while blocked |
| `guard` | none | Programs online only while protected |
| `site` | none | Domains open only while protected |

Blocked countries and blocked ranges always win over everything else. When any
are configured, the Internet is kept closed at start until the address is known.
Never add the country of your real connection to the always allowed countries.

With `lock_adapter = auto`, if the Internet goes through a VPN tunnel on this PC
and you allowed its program, traffic may use only that tunnel. While an adapter
lock is on, traffic forwarded for virtual machines and WSL 2 is blocked.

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

- Changes upstream of the PC are detected through traffic, as described above.
  Between the change and the detection, traffic can leave through the new path.
- VPNs that work inside the Windows kernel (for example the official WireGuard
  client, OpenVPN with Data Channel Offload, or the built-in Windows VPN) cannot
  be allowed as a VPN program. They cannot reconnect while the Internet is
  blocked; turn protection off, reconnect, and turn it on again.
- A VPN whose server is given as a domain name may fail to reconnect while
  blocked because DNS is closed.
- Proxy-type clients (Windows system proxy): do not allow them, or the browser
  leaks through them. Proxies configured only inside a browser, and PAC scripts,
  are not checked.
- Some networks send UDP through a pool of changing addresses. If the program
  blocks with a changed `udp` address while the TCP address stayed the same,
  accept the same country and provider, or set `udp_check = false`.
- Between Windows startup and the moment the program starts after sign-in, the
  Internet is not watched. Protected programs and sites stay blocked during that
  time.
- Country and provider data is approximate, like all IP location data.

## Privacy

There is no server of its own and no telemetry. To learn your address the
program contacts public services: Cloudflare (`1.1.1.1`, `cloudflare.com`),
ipify, icanhazip, Amazon `checkip`, ifconfig.me, Google (`gstatic.com`,
`google.com`) and public STUN servers, and it resolves their names through your
DNS servers. These services see your public address, including while other
programs are blocked. The update check contacts `api.github.com`, only while
protected. All of this can be changed or turned off in `anyvpn.ini`. Country
lookups are done offline. The accepted addresses stay on your PC in
`anyvpn-history.json` and `anyvpn-state.json`. Links to cloudtart.com in the
program carry a tag saying they were opened from the app.

## Build from source

Needs [Go](https://go.dev/dl/) 1.24+ and a MinGW-w64 `gcc` with `windres`
(for example [w64devkit](https://github.com/skeeto/w64devkit)). The setup program
also needs [Inno Setup](https://jrsoftware.org/isinfo.php) 6.3+.

```
.\build.ps1                 # the program
.\build.ps1 -Installer      # the program and the setup program
./build.sh                  # Linux cross build of the program
go test ./internal/...      # tests, no Administrator rights needed
go run ./tools/icongen      # redraw the icons
```

| Folder | Contents |
|---|---|
| `cmd/anyvpn` | Windows program: firewall filters, window, tray, panel |
| `installer` | Setup program (Inno Setup) |
| `internal/engine` | The state machine that opens and closes the gate |
| `internal/detect` | Address checks, STUN, tripwire |
| `internal/policy`, `internal/config`, `internal/history` | Which addresses are accepted |
| `internal/guard`, `internal/sites`, `internal/autostart` | Protected programs and sites, start with Windows |
| `internal/update`, `tools/release`, `release.ps1` | Signed releases and updates |
| `internal/geo`, `tools/geogen` | Offline location data |
| `tools/icongen` | Draws the icons |

Publishing a version (maintainer): `.\release.ps1 -Version 1.2.0 -Notes "..."`.
Installed copies only accept releases signed with the maintainer's key. If you
fork the project, make your own key with `go run ./tools/release keygen -key <file>`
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
