# AnyVPN Kill Switch

**A free Windows kill switch for any VPN or proxy.** It keeps your PC online only
while your public IP address, network or country is one you accepted, and blocks
the Internet the moment that changes. IP leak protection for Windows 10 and 11,
with blocking by country.

**[Download for Windows (AnyVPNKillSwitch.exe)](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch.exe)**
 · [All releases](../../releases)

Made by [CloudTart](https://cloudtart.com).

![AnyVPN Kill Switch window: protection status, blocked countries and accepted IP addresses](docs/screenshot.png)

## Why

Many VPN and proxy clients have no kill switch, and none of them can help when
the VPN runs somewhere else, for example on a phone or router that shares its
Internet with the PC: Windows sees no change at all when it drops. AnyVPN Kill
Switch watches the address the Internet sees you with, so it works with **any
VPN**, wherever it runs.

## Features

- **VPN kill switch for any client.** Blocking is done by the Windows Filtering
  Platform, in the kernel.
- **Block Internet by country.** An address in a listed country gets no Internet
  and cannot be approved.
- **Handles rotating VPN addresses.** Accept only the exact address, any address
  in the same country, or the same country *and* network provider.
- **Accepted address list.** See every address used with its country and
  provider; always allow, never allow or remove it.
- **Fast detection** of changes your PC cannot see (tripwire connections, UDP
  check), not only periodic IP checks.
- **Fails closed.** If the program crashes or is killed, the Internet stays
  blocked.
- **Signed one-click updates.**
- No account, no telemetry, one portable executable.

## Download and start

1. Download [`AnyVPNKillSwitch.exe`](https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest/download/AnyVPNKillSwitch.exe)
   and put it in its own folder, preferably under `C:\Program Files`.
2. Connect your VPN.
3. Run it and accept the Windows prompt. The window opens and your current
   address is locked: **Protected**.
4. VPN program running on this PC? Press **VPN program** and choose it, so it can
   reconnect while the Internet is blocked.
5. Optional: add the countries you must never appear from, and set **Accept** to
   *Same country + provider* if your VPN changes addresses often.

Closing the window does not stop protection; the program stays in the system tray.

To check that blocking works on your system, open the text panel (tray menu) and
type `test`. The result should be `PASSED`.

The executable is not code signed, so SmartScreen or an antivirus may warn about
it. If you run another firewall or security suite, allow `AnyVPNKillSwitch.exe`
to connect, or its checks will fail.

Tray icon: **grey** not protected yet, **green** protected, **yellow** paused
while checking, **red** blocked.

## The window

| Part | What you do there |
|---|---|
| Header | State and current address, country and provider; update button |
| Approve address | Review the current address and reconnect |
| Block now | Cut the Internet until you approve |
| VPN program | Choose programs that stay online while blocked |
| Accept | Only this address / same country / same country + provider |
| No Internet from these countries | Add or remove blocked countries |
| Accepted addresses | Always allow, never allow or remove an address; add a range |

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
| `approve` / `block` / `check` | As in the window |
| `test` | Prove that another program really is blocked |
| `follow ip\|country\|network` | What counts as an accepted address |
| `country block\|unblock <code>` | Two letter codes such as `DE`, `US`, `CN` |
| `range trust\|block <cidr\|current>` | For example `range trust 203.0.113.0/24` |
| `range remove <cidr>` | Forget a range |
| `lookup <ip>` | Country and provider of an address |
| `allow pick \| list \| add <path> \| remove <n>` | Programs that stay online while blocked |
| `adapter auto\|always\|off` | Lock traffic to the current network adapter |
| `update [install]`, `restart` | Check for and install a new version |
| `stop` | Turn protection off and remove every filter |

From an Administrator terminal:
`AnyVPNKillSwitch start | status | block | stop | unlock | version`

## If the Internet stays blocked

```
AnyVPNKillSwitch unlock
```

Or restart Windows (use *Restart*, not *Shut down*).

## Updates

While protected, the program asks GitHub twice a day whether a newer version was
released and tells you in the tray and the window. **Update** downloads it and
installs it only if the file carries the maintainer's Ed25519 signature. After
installing, protection restarts with the Internet closed until you approve your
address. Turn the check off with `update_check = false`.

## Settings

`anyvpn.ini` is created next to the program and is documented inside. The window
and the panel save their changes there; after editing it by hand, turn
protection off and on again.

| Key | Default | Meaning |
|---|---|---|
| `follow` | `ip` | `ip`, `country`, `network` |
| `ipv4_prefix` | `32` | How much of an IPv4 address must match |
| `block_country` | none | Countries that never get Internet |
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

Blocked countries and blocked ranges always win over everything else. When any
are configured, the Internet is kept closed at start until the address is known.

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
- It does not start with Windows. After a reboot, run it again.
- Country and provider data is approximate, like all IP location data.

## Privacy

There is no server of its own and no telemetry. To learn your address the
program contacts public services: Cloudflare (`1.1.1.1`, `cloudflare.com`),
ipify, icanhazip, Amazon `checkip`, ifconfig.me, Google (`gstatic.com`,
`google.com`) and public STUN servers, and it resolves their names through your
DNS servers. These services see your public address, including while other
programs are blocked. The update check contacts `api.github.com`, only while
protected. All of this can be changed or turned off in `anyvpn.ini`. Country
lookups are done offline. The list of accepted addresses stays on your PC in
`anyvpn-history.json`. Links to cloudtart.com in the program carry a tag saying
they were opened from the app.

## Build from source

Needs [Go](https://go.dev/dl/) 1.24+ and a MinGW-w64 `gcc` with `windres`
(for example [w64devkit](https://github.com/skeeto/w64devkit)).

```
.\build.ps1                 # Windows
./build.sh                  # Linux cross build
go test ./internal/...      # tests, no Administrator rights needed
```

| Folder | Contents |
|---|---|
| `cmd/anyvpn` | Windows program: firewall filters, window, tray, panel |
| `internal/engine` | The state machine that opens and closes the gate |
| `internal/detect` | Address checks, STUN, tripwire |
| `internal/policy`, `internal/config`, `internal/history` | Which addresses are accepted |
| `internal/update`, `tools/release`, `release.ps1` | Signed releases and updates |
| `internal/geo`, `tools/geogen` | Offline location data |

Publishing a version (maintainer): `.\release.ps1 -Version 1.2.0 -Notes "..."`.
Installed copies only accept releases signed with the maintainer's key. If you
fork the project, make your own key with `go run ./tools/release keygen -key <file>`
and change `internal/update/key.go` and the repository name in
`internal/update/update.go`.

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

Code: [MIT](LICENSE). The CloudTart name and logo (`cmd/anyvpn/app.ico`,
`cmd/anyvpn/brand.bmp`) belong to CloudTart and are not covered by that license.

IP to Country Lite and IP to ASN Lite data by [DB-IP](https://db-ip.com),
licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Provided without warranty. Verify with `test` that blocking works on your system
before you rely on it.
