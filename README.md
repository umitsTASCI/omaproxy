# OmaProxy

OmaProxy is an [Omarchy](https://omarchy.org) bar widget and dashboard for connecting
to VLESS, VMess, Trojan, Shadowsocks, Hysteria2, SOCKS5 and HTTP(S) proxy servers
through [sing-box](https://sing-box.sagernet.org).

It works like a small desktop VPN client:

- **Full tunnel (TUN)** routes **all** internet traffic — DNS included — through the
  proxy, with LAN and private ranges left reachable directly.
- **System proxy** opens a local HTTP/SOCKS5 proxy and points the desktop's proxy
  settings and proxy environment variables at it.
- **Local only** opens the same local mixed proxy on `127.0.0.1:<port>` and leaves
  system routing alone, for apps you point at the port yourself.

The popup is a sidebar dashboard: **Dashboard**, **Servers**, **Chain**, **Import**,
**Tools**, **Settings** and **Logs**.

![OmaProxy dashboard](preview.png)

## Features

- **Large dashboard**: connection hero with route, local mixed proxy hint and mode
  switch, metric tiles (exit IP, uptime/health, active connections/totals, last speed
  test), a live download/upload traffic graph from the Clash API stream, quick
  actions and engine setup when needed.
- **Servers tab**: search, group filter, sorting (favorites first, name, protocol,
  latency), pin favorites, duplicate, copy share link, edit, delete with inline
  confirmation, per-row latency badge with tooltip (min latency, jitter, loss) and a
  *Test all server latencies* button.
- **Four TCP probes**: every latency test runs 4 probes and records minimum latency,
  jitter and packet loss; the tools tab shows a summary of how many servers were
  tested.
- **Two-hop chain tab**: pick entry and exit servers, inspect the active route,
  swap hops, or paste a clipboard link as the second hop.
- **Import tab**: share links (`vless://`, `vmess://`, `trojan://`, `ss://`,
  `hysteria2://`, `hy2://`, `socks5://`, `http://`, `https://`), subscriptions (plain
  or base64, up to 2 MB) and a full **backup & restore** flow. Export every profile
  and setting as one text blob, copy it, or paste a backup back in merge or replace
  mode.
- **Tools tab**: speed test (10 MB download through the active tunnel: throughput,
  first byte, downloaded size, elapsed time), live connections table with host,
  network, totals and chain, connection health check, exit IP refresh, ping all
  servers and a secret-redacted diagnostics snapshot with copy.
- **Settings tab**: tunnel mode (TUN, system proxy, local only), local port, DNS
  server, DNS strategy (prefer IPv4/IPv6, IPv4/IPv6 only), TUN MTU, split routing
  (bypass domains, IPs/CIDRs, process names), blocked domains, connect on startup,
  auto reconnect, auto failover, auto IP rotation and engine summary. Changing
  network or routing settings while connected restarts the tunnel with the new
  values.
- **Logs tab**: recent `sing-box` engine output with refresh and copy.
- **Profile groups** and full manual profile editor: protocol, address/port,
  UUID/password, VLESS flow, VMess security and alter ID, Shadowsocks method,
  transport (`tcp`, `ws`, `grpc`, `http`, `httpupgrade`) with path/host/service name,
  TLS on/off, **SNI**, skip certificate verification, ALPN, **uTLS fingerprint** and
  **Reality** public key / short ID, plus a group label.
- **Exit IP card**: while connected the dashboard shows the live exit IP, location,
  ISP and flag, refreshed on demand and every 25 seconds while open. The bar tooltip
  includes the exit IP too.
- **Health checks**: a periodic probe through the tunnel updates the Healthy /
  Unhealthy badge. With *Auto failover* enabled, a failed check switches to the next
  server automatically.
- **Auto IP rotation**: optionally change the exit IP on a timer (off, 5, 15, 30, 60
  or 120 minutes) while connected.
- **Paste & connect / Paste & chain**: read a share link from the clipboard, add it
  (or reuse an identical saved profile) and connect or chain it immediately.
- **Connect health check**: after `sing-box` starts, the plugin probes the local
  mixed port with a real HTTP request. If no traffic gets through, the engine is
  stopped and the error box shows the reason (`tls_failed` for certificate/SNI
  mismatches, `no_internet` otherwise) with the engine log tail instead of a false
  “Connected”.
- In-app setup for the two one-time steps: installing `sing-box` and granting the
  TUN permission.
- English and Turkish UI; follows the Omarchy theme, light/dark tokens, font and
  animations.

## Requirements

- Omarchy with the Quattro shell plugin system.
- [`sing-box`](https://archlinux.org/packages/extra/x86_64/sing-box/) from Arch
  `extra` (installed with the popup button or `omarchy pkg add sing-box`).
- `python3` (standard library only) and `glib2` (`gsettings`), both part of a normal
  Omarchy install.
- For **TUN mode only**, `libcap` (`getcap`/`setcap`) and `polkit` (`pkexec`), plus a
  one-time permission grant on the `sing-box` binary. Proxy mode needs no privilege
  at all.
- Optional: Hyprland's `hyprctl` for live proxy environment updates. Other desktops
  still get `systemd --user` / D-Bus activation environment updates and the
  `environment.d` file.

## Install

From the Omarchy plugin marketplace, or with the Omarchy CLI:

```bash
omarchy plugin add https://github.com/umitsTASCI/omaproxy --enable
```

For a manual checkout:

```bash
git clone https://github.com/umitsTASCI/omaproxy \
  ~/.config/omarchy/plugins/io.github.umitstasci.omaproxy
omarchy plugin validate ~/.config/omarchy/plugins/io.github.umitstasci.omaproxy
omarchy bar put io.github.umitstasci.omaproxy --section right
```

## First-time setup

Open the popup by clicking the shield in the bar.

1. **Install sing-box.** If it is missing, the popup shows an **Install sing-box**
   button. It runs `pkexec pacman -S --needed --noconfirm -- sing-box` after your
   desktop asks for your password. You can also run `omarchy pkg add sing-box`
   yourself.
2. **Grant TUN permission (TUN mode only).** TUN mode creates a network interface and
   installs routes, which needs `CAP_NET_ADMIN`. Press **Grant TUN permission** in the
   popup, or run once:

   ```bash
   sudo setcap cap_net_admin+ep "$(command -v sing-box)"
   ```

   The popup asks for your password through Omarchy's polkit agent and only grants
   the capability to a root-owned `sing-box` binary.

   Arch package updates replace the `sing-box` binary and remove its capabilities.
   After an update the popup shows the setup banner again; press **Grant TUN
   permission** once more.

Proxy mode needs neither of these steps.

## Usage

- **Left-click** the shield to open the popup. **Right-click** connects or
  disconnects using the current profile.
- **Add a server.** Paste a share link into the field at the bottom and press
  **Add**, or use **Manual** for the full form. **Paste & connect** reads the
  clipboard and connects through that link in system-proxy mode in one step.
- **Connect.** Pick a server row and press **Connect**. Clicking another server row
  or the other mode while connected reconnects through the new choice.
- **Instant IP change.** The **Change IP** (*IP değiştir*) button switches to the
  next saved server with a different exit endpoint and reconnects immediately,
  even if the tunnel was stopped. Duplicate profiles that share the same server
  and port (for example the same node imported twice or with a different SNI)
  are skipped because they cannot change the exit IP. After connecting, OmaProxy
  checks the exit IP; if it is unchanged it tries the next distinct endpoint,
  and if none changes the address it restores the previous route and reports
  *IP did not change*. When every alternative fails it restores the previous
  connection and reports that too, so a failed rotation never strands you
  without a working tunnel. With a chain active it rotates the exit hop and
  keeps the first hop fixed. With a single endpoint it restarts the same route
  once for a fresh session.
- **Search and favorites.** The search box filters by server name, address or
  protocol. The star on a row pins it to the top of the list.
- **Latency.** The speedometer icon on each row measures TCP connect time to the
  server's address and port. The speedometer button next to the *Servers* heading
  tests every server in sequence. It does not test authentication or the proxy
  handshake.
- **Exit IP and health.** While connected, the overview card shows exit IP, location,
  ISP, uptime and health. The refresh icon re-reads the exit IP; the heartbeat button
  runs a health check immediately. A check also runs automatically every 45 seconds.
- **Share link.** The copy-link icon on a server row exports that profile as a share
  link to the clipboard.
- **Edit / delete.** Pencil opens the editor; the trash icon asks for an inline
  confirmation. Deleting the connected profile disconnects first.
- **Settings.** *Connect on startup* tries to bring the tunnel up when the widget
  loads. *Auto reconnect* brings the tunnel back if the engine exits unexpectedly.
  *Auto failover* rotates to the next server if the periodic health check fails.
  *Auto IP rotation* changes the exit IP on a timer while connected.
  *Local proxy port* (default `2080`, range 1024–65535) is the loopback HTTP/SOCKS5
  listener in every mode. Network, DNS, MTU and split-routing changes are saved and,
  when connected, restart the tunnel with the new configuration.
- **Split routing.** Bypass domains (wildcards like `*.local.example` are accepted),
  bypass IP/CIDR ranges and bypass process names go direct; blocked domains are
  rejected while the tunnel is up.
- **Backup & restore.** Export writes a single base64 text blob of every profile and
  setting. Import merges new profiles (deduplicating by connection settings) or
  replaces everything and disconnects first.

### Two-hop chain (optional)

The **Chain (two hops)** card appears as soon as one server is saved. Pick a
second server, paste a link with **Paste & chain**, or connect through a local
proxy. Traffic then goes through the selected server (1st hop), through
the chained server (2nd hop, the exit), and out to the internet. Both TUN and
system-proxy modes support chaining. For example, to route the internet through
a LAN proxy at `192.168.49.1:8282`, paste
`vless://…@192.168.49.1:8282` with **Paste & connect`, or add it as the exit hop
with **Paste & chain**.

- **Off — single server** disables the chain; the selected server is used alone.
- The selected server row is tagged **1st hop** and the chained server row is
  tagged **2nd hop · exit**.
- Selecting the exit server row while it is chained swaps the two hops.
- Changing the chain while connected reconnects through the new route; changing
  it while disconnected saves it for the next connection.
- The two hops must be different profiles and may use different protocols.
- Deleting the first hop stops the engine if it was running and promotes the
  exit server to a standalone profile. Deleting the exit only removes the chain
  link and leaves the first hop as the active server.
- Speed is limited by the slower of the two hops, and their latencies add up.
  There is no artificial bandwidth limit in the plugin.

### Modes

**Full tunnel (TUN)**

- Creates the `omaproxy0` TUN interface, sets routes with `auto_route` and
  `strict_route`, and hijacks DNS.
- Bypasses private/LAN ranges: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `169.254.0.0/16`, `127.0.0.0/8`, `fc00::/7`, `fe80::/10`, `::1/128`.
- Keeps the local HTTP/SOCKS5 listener on `127.0.0.1:<port>` for apps that prefer an
  explicit proxy.
- Uses a 9000-byte MTU and sing-box's `system` network stack for low per-packet
  overhead and high throughput.
- Runs `sing-box` as your user with only the granted capability; the widget itself
  never runs as root.
- Do not run two TUN clients at once; routes and DNS will conflict.

**Local only**

- Runs `sing-box` with the same mixed (HTTP + SOCKS5) inbound on `127.0.0.1:<port>`
  and leaves desktop proxy settings, environment files and routes untouched.
- Useful when a single app or browser should use the tunnel through `127.0.0.1:<port>`.

**System proxy**

- Runs `sing-box` with a mixed (HTTP + SOCKS5) inbound on `127.0.0.1:<port>`.
- In proxy mode protocol sniffing is skipped because HTTP/SOCKS5 clients already
  send the destination, keeping per-connection work minimal.
- Sets `org.gnome.system.proxy` to manual for HTTP/HTTPS/SOCKS/FTP (GTK apps and
  browsers that follow the desktop proxy).
- Sets `http_proxy`, `https_proxy`, `all_proxy` (and uppercase variants) plus
  `no_proxy=localhost,127.0.0.1,::1` through Hyprland (`hl.env`), `systemctl --user
  set-environment`, `dbus-update-activation-environment`, and writes
  `~/.config/environment.d/90-omarchy-omaproxy.conf` for future logins.
- On disconnect (or if the engine dies) all of the above is reverted and the file is
  removed.
- Apps that were already running may need a restart to pick up new environment
  variables, and apps that ignore both the desktop proxy and proxy variables must be
  pointed at `127.0.0.1:<port>` manually — or use TUN mode.

## Supported profiles and limits

- Protocols: VLESS (including Reality and `xtls-rprx-vision` flow), VMess, Trojan,
  Shadowsocks, Hysteria2, SOCKS5 (optional username/password, default port 1080) and
  HTTP/HTTPS proxy (optional username/password, TLS for `https://` links).
- Transports: `tcp`, `ws`, `grpc`, `http` (H2), `httpupgrade`.
- TLS: SNI, ALPN, uTLS fingerprints (`chrome`, `firefox`, `edge`, `safari`, `360`,
  `qq`, `ios`, `android`, `random`, `randomized`), Reality public key + short ID,
  optional insecure mode.
- Not supported: Shadowsocks SIP003 plugins, Hysteria2 obfuscation (Salamander),
  xhttp/splithttp, kcp, quic transports. Links using them are rejected with an error.
- `xtls-rprx-vision` flow requires TCP transport and TLS/Reality; the editor and
  backend enforce this.
- Chains are limited to two hops. Both hops must use a supported protocol and
  profile; any protocol mix works, and the exit is dialled through the first hop
  using sing-box `detour`. Every hop must pass its own handshake, so wrong
  credentials or TLS settings on either hop break connectivity.

## Where data lives

| What | Path | Notes |
| --- | --- | --- |
| Profiles and settings | `~/.config/omarchy-omaproxy/config.json` | mode `0600`; contains server credentials in plain text, like any client configuration |
| Runtime state | `~/.local/state/omarchy-omaproxy/state.json` | PID, mode, active and chain profile IDs, error, boot id |
| Generated engine config | `~/.local/state/omarchy-omaproxy/sing-box.json` | removed on disconnect and on failed starts |
| Engine log | `~/.local/state/omarchy-omaproxy/sing-box.log` | mode `0600`, truncated on each start; shown in the Logs tab and error details |
| Proxy env for future logins | `~/.config/environment.d/90-omarchy-omaproxy.conf` | exists only while a proxy-mode session is active |

OmaProxy has no telemetry. It makes network requests only for features you use:

- **Subscription import** fetches the `http(s)://` URL you paste (bounded to 2 MB).
- **Exit IP card** queries `ip-api.com`, falling back to `ipwho.is` and
  `api.ipify.org`, **through the active tunnel**, and displays the result.
- **Health check** sends a small HTTP request through the tunnel to detect dead
  connections.
- **Latency test** performs TCP connects to the selected server (4 probes per test).
- **Speed test** downloads a 10 MB file from `speed.cloudflare.com` through the
  active local proxy port and reports throughput, first-byte latency and elapsed time.
- **Live connections and traffic** read the engine's local Clash API
  (`127.0.0.1`, random free port recorded in runtime state) while connected.
- **Diagnostics** only reads local engine, runtime, settings and log data; share
  links, credentials and proxy passwords are not included.

The generated DNS configuration uses the configured DNS server (default Cloudflare
`1.1.1.1`; plain DNS direct outside TUN; DNS-over-HTTPS via the proxy in TUN mode)
with the configured DNS strategy.

## Security notes

- The backend (`scripts/omaproxy`, Python standard library) never invokes a shell:
  every external command is an argv list. The QML side launches it with
  `/usr/bin/python3 -E -s` and passes user input as separate arguments.
- Privilege escalation is limited to two fixed commands launched only from explicit
  buttons: `pkexec pacman -S --needed --noconfirm -- sing-box` and
  `pkexec setcap cap_net_admin+ep <sing-box>`. The capability helper refuses to touch
  a binary that is not a root-owned, non-group/world-writable regular file.
- Share links and profile fields are validated and bounded; subscription downloads
  are size-limited and only `http`/`https` URLs are accepted; exit-IP responses are
  validated as real IP addresses; the generated sing-box configuration is checked
  with `sing-box check` before launch.
- A lock file prevents two actions from racing; state is written atomically; the
  engine is stopped and verified by PID/cmdline, and dead processes are detected
  (including across reboots via the kernel boot ID).
- Dynamic display text uses `Text.PlainText`; text passed to the bar tooltip sink is
  stripped of markup and control characters.
- The plugin never edits `shell.json` or other Omarchy configuration.

## Troubleshooting

- **`TUN permission is missing`** — press **Grant TUN permission** (or run the
  `setcap` command above). If `sing-box` was updated, grant it again.
- **`Another VPN or TUN tunnel is already active`** — another client (NetMod,
  Throne, WireGuard, another VPN) currently owns a TUN interface and its routes.
  Disconnect it first, or switch OmaProxy to **System proxy** / **Local only** so it
  does not compete for the default route.
- **`sing-box is not installed`** — install it from the popup or with
  `omarchy pkg add sing-box`.
- **`tls_failed` / `no_internet` after connecting** — the engine started but the
  health probe through the local proxy could not reach the internet, so the engine
  was stopped. `tls_failed` means a certificate/SNI mismatch: fix the server name
  (SNI) or enable *Skip certificate verification* in Edit. When a profile uses a
  custom disguise SNI that differs from the server address (for example
  `m.youtube.com`) and the server certificate names another host, OmaProxy retries
  once with certificate verification skipped for that profile and saves the setting,
  matching clients such as NetMod and Throne. `no_internet` usually means wrong
  credentials, a dead upstream or a missing route. The error box shows the engine
  log tail.
- **Tunnel starts then stops (`engine_exited` / `start_failed`)** — open the popup;
  the last lines of `~/.local/state/omarchy-omaproxy/sing-box.log` are shown in the
  error box. Common causes: wrong UUID/password/SNI, server unreachable, or another
  process using the local port.
- **Proxy mode connects but an app still uses the real connection** — restart the
  app, point it at `127.0.0.1:<port>`, or use TUN mode. TUN captures every app that
  uses the normal routing table.
- **Reality fails** — check the public key, short ID, SNI and fingerprint; Reality
  needs a TLS/Reality profile and TCP transport (Vision flow optional).
- **Chained connection fails** — set the chain to *Off* and test each server on its
  own first. Wrong credentials, expired TLS settings or an unreachable hop breaks
  the whole chain; check the engine log tail in the error box. Also check that the
  two hops are different profiles.
- **Exit IP or location shows a dash** — the tunnel may still be starting, or the
  IP lookup endpoints are unreachable through the server. Press the refresh icon
  next to *Exit IP* to retry.
- **Subscription import fails** — check that the URL starts with `http://` or
  `https://`, is reachable, and returns share links (plain or base64). A failed
  download leaves the saved profiles untouched.
- **Port already in use** — change *Local proxy port* under Settings. Throne also
  listens on `127.0.0.1:2080` by default, so close it or pick another port for
  OmaProxy.
- **TUN connects but apps have no internet** — OmaProxy uses the gVisor TUN stack
  because the system stack left local TCP connections stuck on some kernels. Make
  sure another VPN's TUN interface (Throne, NetMod, WireGuard) is disconnected;
  OmaProxy reports *Another VPN or TUN tunnel is already active* instead of
  stealing its routes.

## Removal

1. Disconnect in the popup so the engine stops and proxy/environment changes are
   reverted (the `environment.d` file is removed automatically).
2. Remove the plugin:

   ```bash
   omarchy plugin disable io.github.umitstasci.omaproxy
   omarchy plugin remove io.github.umitstasci.omaproxy --yes
   ```

3. Optionally delete saved profiles and state, and remove the capability:

   ```bash
   rm -rf ~/.config/omarchy-omaproxy ~/.local/state/omarchy-omaproxy
   sudo setcap -r "$(command -v sing-box)" 2>/dev/null || true
   ```

## Development

```bash
python3 -m unittest discover -s tests -v   # backend parser/generator tests
node tests/test_model.mjs                   # Model.js + i18n catalog tests
omarchy plugin validate .
```

Files:

- `BarWidget.qml` — bar mark, dashboard shell, popup navigation, process and timer
  orchestration.
- `PageDashboard.qml`, `PageServers.qml`, `PageChain.qml`, `PageImport.qml`,
  `PageTools.qml`, `PageSettings.qml`, `PageLogs.qml` — dashboard pages.
- `SectionCard.qml`, `MetricCard.qml`, `NavItem.qml`, `TrafficChart.qml`,
  `Badge.qml` — dashboard building blocks.
- `ProfileForm.qml` — manual server editor; `BoundDropdown.qml`, `FormLabel.qml`,
  `FormSwitch.qml`, `ErrorBanner.qml` — form building blocks.
- `scripts/omaproxy` — profile storage, share-link parsing, sing-box config
  generation, process/system-proxy handling, setup helpers.
- `Model.js` — payload normalization, error mapping, tooltip sanitizing, constants.
- `i18n/en.json`, `i18n/tr.json` — UI strings.

## License

MIT — see [LICENSE](LICENSE).
