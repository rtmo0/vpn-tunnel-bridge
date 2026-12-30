# Bridge

[![Support on Boosty](https://img.shields.io/badge/Boosty-support-F15F2C?logo=boosty&logoColor=white)](https://boosty.to/rtm00)
[![Latest release](https://img.shields.io/github/v/release/rtmo0/vpn-tunnel-bridge)](https://github.com/rtmo0/vpn-tunnel-bridge/releases/latest)
![macOS 14+](https://img.shields.io/badge/macOS-14%2B-black?logo=apple)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

![AmneziaWG](https://img.shields.io/badge/AmneziaWG-1.0%20%7C%201.5%20%7C%202.0-2E7D32)
![WireGuard](https://img.shields.io/badge/WireGuard-88171A?logo=wireguard&logoColor=white)
![OpenVPN](https://img.shields.io/badge/OpenVPN-2.7-EA7E20?logo=openvpn&logoColor=white)
![OpenConnect](https://img.shields.io/badge/OpenConnect-AnyConnect%20%7C%20Fortinet%20%7C%20GlobalProtect-1565C0)
![VLESS](https://img.shields.io/badge/VLESS-REALITY%20%7C%20Vision%20%7C%20XHTTP-6A1B9A)
![Trojan](https://img.shields.io/badge/Trojan-TLS%20%7C%20REALITY-37474F)
![Hysteria 2](https://img.shields.io/badge/Hysteria%202-salamander%20%7C%20port%20hopping-0277BD)
![Routing profiles](https://img.shields.io/badge/routing-geosite%20%7C%20geoip-00897B)

**Tunnel Bridge** is a free, open-source VPN client for macOS that lives in the menu bar. It connects **AmneziaWG**, **WireGuard**, **OpenVPN**, **OpenConnect** (Cisco AnyConnect, Fortinet, GlobalProtect, Pulse / Ivanti, F5, Array), **VLESS**, **Trojan** and **Hysteria 2** tunnels from ordinary `.conf` and `.ovpn` files, OpenConnect servers or share links, and it can keep several of them up at once.

Bridge started as a replacement for clients that silently drop newer AmneziaWG settings. It passes every parameter of AmneziaWG 1.0, 1.5 and 2.0 to the backend, and it refuses a config with a key it doesn't understand instead of quietly ignoring it.

It needs no Network Extension, no Apple Developer account and no App Store. A small helper does what macOS reserves for administrators (tunnel interfaces, routes, DNS, firewall), much like Tunnelblick or Shimo do. The VPN backends themselves, which talk to the servers, run without administrator rights. VLESS, Trojan and Hysteria 2 tunnels can also run as a local proxy, with no helper at all.

<p align="center">
  <img src="docs/images/ui-menu.jpg" alt="Bridge menu with two connected tunnels" width="300">
  &nbsp;
  <img src="docs/images/ui-manage.jpg" alt="Manage Tunnels window" width="520">
</p>

The interface is in English, Russian and German, following the system language. The [screen-by-screen design](docs/design/index.html) shows every window, menu and dialog.

## What it can do

| | Feature |
| :-: | --- |
| ✅ | Lives in the menu bar, no Dock icon. The **VPN** icon shows the state: outlined when off, dots while connecting, filled when connected, the number of connected tunnels when there are several, or **!** when something needs you |
| ✅ | Each tunnel shows its protocol's logo (WireGuard, OpenVPN, Cisco, Fortinet, GlobalProtect, F5…) in the menu and the Manage window |
| ✅ | **AmneziaWG** with every parameter: `Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4` (including ranges), `I1`–`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, timing options |
| ✅ | **WireGuard** configs as they are |
| ✅ | **OpenVPN 2.7**: username and password, certificates, passphrase-protected keys, one-time codes (static challenge), DNS pushed by the server |
| ✅ | **OpenConnect 9.21**: Cisco AnyConnect / ocserv, Fortinet, GlobalProtect, Pulse / Ivanti, F5, Array. Login forms with groups, one-time codes and client certificates; SSO (SAML / OIDC) in a built-in browser window or the default browser; split routes and split DNS pushed by the server |
| ✅ | **VLESS** (Xray-core) from `vless://` links or subscriptions: REALITY, XTLS Vision, XHTTP, WebSocket, gRPC, HTTPUpgrade, TLS with pinned certificates. IPv6 goes through the tunnel when the server has it |
| ✅ | **Trojan** from `trojan://` links, with the same transports and TLS/REALITY options |
| ✅ | **Hysteria 2** from `hysteria2://` / `hy2://` links: salamander obfuscation, port hopping (`host:443,20000-30000`), pinned certificates, Brutal bandwidth (`upmbps`) |
| ✅ | Several tunnels at the same time |
| ✅ | Manage Tunnels window: live status, config summary, settings that apply as you change them, a config editor that checks as you type, rename, remove |
| ✅ | Settings window: open at login, automatic updates, helper status, logs, routing profiles |
| ✅ | A notification when a tunnel drops in the background |
| ✅ | English, Russian and German |
| ✅ | Split tunnelling: all traffic, only listed networks, or everything except listed networks |
| ✅ | Routing profiles for VLESS / Trojan / Hysteria 2 (`routing.json` or `happ://routing/…`, e.g. RoscomVPN): per-site proxy, direct or block with geosite/geoip lists, and DNS split between a domestic and a remote resolver |
| ✅ | Keep the local network (printers, NAS, AirPlay) off the VPN |
| ✅ | DNS from the config, your own servers, or no change; split DNS for chosen domains |
| ✅ | Kill switch: nothing leaves the Mac outside the tunnel, even if it drops |
| ✅ | IPv6 leak protection for IPv4-only tunnels |
| ✅ | Follows network changes (Wi-Fi to Ethernet, another network) and reconnects OpenVPN |
| ✅ | OpenVPN passwords in the macOS Keychain |
| ✅ | Command-line client `bridge` |
| ✅ | Updates itself from GitHub releases |

## Install on a Mac

### Requirements

- macOS 14 Sonoma or later.
- An administrator account on the Mac (needed once, to install the network helper).
- **Apple Silicon** (M1 or later) for all protocols. On **Intel** Macs, everything except OpenVPN and OpenConnect works; OpenVPN is currently built for Apple Silicon only.

### 1. Download and install

1. Open the [latest release](https://github.com/rtmo0/vpn-tunnel-bridge/releases/latest) and download **`Bridge-<version>.dmg`** under **Assets**.
2. Open the disk image. It contains **Bridge**, a link to **Applications**, **Install Bridge.command** and a **Read Me**.
3. Open **Terminal** (Applications → Utilities), type `bash ` (with a space), drag **Install Bridge.command** from the disk image into the Terminal window and press Return. For example:

   ```bash
   bash "/Volumes/Bridge 0.10.0/Install Bridge.command"
   ```

   The script copies Bridge into Applications, removes the “downloaded from the internet” flag so macOS opens it without a warning, and starts it.

Optional: check the download. The release also contains `Bridge-<version>.dmg.sha256`:

```bash
cd ~/Downloads
shasum -a 256 Bridge-*.dmg    # must match the text inside the .sha256 file
```

`Bridge.zip` in the release is for the built-in updater of earlier versions.

### 2. Or install by hand

Bridge isn't notarized by Apple: that needs a paid developer account, and Bridge is a free project. Without the installer script, drag **Bridge** into **Applications**; the first time you open it, macOS shows a warning such as *“Bridge” can’t be opened* or *Apple could not verify “Bridge”*. This happens once.

**On macOS 15 Sequoia and later:**

1. Double-click **Bridge** in Applications. When the warning appears, click **Done** (not *Move to Trash*).
2. Open **System Settings → Privacy & Security**.
3. Scroll down to the message about Bridge and click **Open Anyway**.
4. Confirm with **Open Anyway** and your password or Touch ID.

**On macOS 14 Sonoma:** in Applications, **right-click** (or Control-click) **Bridge → Open**, then click **Open** in the dialog.

**Or use Terminal** (works on any version). This removes the “downloaded from the internet” flag from the app:

```bash
xattr -dr com.apple.quarantine /Applications/Bridge.app
open /Applications/Bridge.app
```

### 3. Install the network helper

1. A **VPN** icon appears in the menu bar, at the top right of the screen. Bridge has no Dock icon and no window by default.
2. Click the VPN icon and choose **Install Network Helper…**. (Clicking a tunnel offers the same.)
3. Enter your Mac password when asked.

The helper is a background service (`/Library/PrivilegedHelperTools/com.rtmo0.bridge.helper`). It creates the tunnels, sets routes and DNS, and keeps tunnels running even when the app is closed. Bridge asks to update it after every app update. This also takes one password prompt, and it briefly disconnects your tunnels.

### 4. Add your tunnels

1. Click the VPN icon and choose **Add Tunnel…** (first run) or **Manage Tunnels…**, then click **+** at the bottom of the list.
2. Pick the kind of VPN you have (double-click the card or click **Continue**), then:
   - **AmneziaWG, WireGuard, OpenVPN**: drop the `.conf` / `.ovpn` files in, or choose them. For OpenVPN, certificates and keys the `.ovpn` points to are copied into Bridge (you can delete the originals), and a login file (`auth-user-pass file.txt`) goes into the Keychain.
   - **VLESS, Trojan, Hysteria 2**: paste one or more `vless://`, `trojan://` or `hysteria2://` links or a subscription. Bridge lists the tunnels it will add and the lines it skips.
   - **Cisco AnyConnect, Fortinet, GlobalProtect, Ivanti, Juniper, F5, Array**: enter the server address and, optionally, username and group.
3. To connect, click the tunnel's name in the menu. A check mark and a green dot mean it's connected; the line underneath shows uptime, speed and address.

OpenVPN servers that need a login ask for a username and password the first time. Tick **Remember in Keychain** and you won't be asked again.

### 5. Optional: start at login

Menu → **Settings…** → **General** → **Open Bridge at login**.

### Coming from Shimo, AmneziaVPN or the WireGuard app

- Export your tunnels as `.conf` / `.ovpn` files from the old app and import them into Bridge.
- **Don't run two VPN apps that both send all traffic through themselves at the same time.** The tunnels fight over the default route, and sites stop opening. Disconnect the old app first, or quit it.

## Using Bridge

### The menu

| Item | What it does |
| --- | --- |
| **Status** | Connected tunnel(s), connecting, not connected, or what needs setting up |
| **Unblock Internet** · **Install / Update Helper…** · **Update to Bridge x.y…** | Coloured items, shown only when something needs you. The menu bar icon shows **!** for a blocked kill switch or an outdated helper |
| Tunnel names | Click to connect or disconnect. ✓ and a green dot = connected; animated dots and an orange dot = connecting |
| **Disconnect All** | Shown while anything is connected |
| **Manage Tunnels…** | The window with details and settings of each tunnel |
| **Settings…** (⌘,) | App-wide settings |

### Manage Tunnels

Select a tunnel on the left. On the right:

- **Status** (while connected): uptime, speed, total traffic, addresses, last handshake (WireGuard) or last check (VLESS, Trojan, Hysteria 2).
- **Configuration**: what the config says. AmneziaWG parameters are listed under a disclosure triangle. **Edit…** opens the config in an editor that checks it as you type.
- **Sign-in** (OpenVPN and OpenConnect): the saved username; type a password to save it in the Keychain, or **Forget Password…**.
- **Routing**:
  - *As in configuration*: AllowedIPs, or the routes the OpenVPN server pushes.
  - *All traffic*: everything through the VPN.
  - *Only these networks* (split tunnelling): only listed networks use the VPN.
  - *All traffic except these networks*: listed networks go direct. Domains work here too (`gosuslugi.ru`): see [Direct sites](#direct-sites).
  - *Keep local networks off the VPN*: 10/8, 172.16/12, 192.168/16 stay on your LAN.
  - *Kill switch*: see below (the ⓘ button explains it).
- **DNS**:
  - *From configuration*, *Custom* servers, or *Don't change system DNS*.
  - *Only for domains* (split DNS): the VPN's DNS answers only these domains, e.g. `corp.example`. Everything else uses your normal DNS. Use it for corporate VPNs whose internal names only resolve inside the network.

Settings apply as you change them; text fields are saved when you leave them. A value Bridge can't use is marked under its field and isn't saved. If the tunnel is connected, a banner offers **Reconnect** so the change takes effect. The config file itself is never changed by these settings.

The **+** button at the bottom of the list adds a tunnel of any kind (file, links or server); **−** removes the selected one. Next to the app version, the page icon opens the logs. You can also drop `.conf` / `.ovpn` files onto the window.

### Settings

Menu → **Settings…** (⌘,):

- **General**: open Bridge at login, speed under connected tunnels in the menu, automatic update checks and **Check Now**, the helper's state and **Reinstall…**, the tunnels folder and the logs.
- **Direct Sites**: sites that go direct while any tunnel takes all traffic (see below).
- **Routing Profiles**: import, update and remove routing profiles (see below).
- **Advanced**: version, source code and licenses.

### Direct sites

Some sites refuse foreign addresses or are simply faster without the VPN. List them in **Settings → Direct Sites** (for every tunnel that takes all traffic) or as domains in a tunnel's *All traffic except these networks* list (for that tunnel).

- DNS for these domains and **all their subdomains** goes to a small DNS proxy in the helper (127.0.0.1:53535). It asks your Wi-Fi or Ethernet DNS server directly through that interface, and routes every address in the answer around the VPN before the answer reaches the app. So `api.example.com` goes direct as soon as anything looks it up. The domain and its `www.` host are also looked up every 5 minutes and when the network changes; addresses stay routed for 6 hours after they were last seen.
- The tunnel's details show each site and how many of its addresses go direct.
- It is **best effort**: routes know addresses, not names. A site may also load from addresses its name doesn't return (CDNs, DNS over HTTPS in the browser), and another site on a shared address goes direct too. Sites often load from other domains too (a site on `kinopoisk.ru` also uses `yandex.net` and `yastatic.net`): add those as well.
- IPv6 addresses go direct only if the tunnel and the network both have IPv6. Otherwise the proxy answers these domains with IPv4 only, so apps don't try IPv6 through the VPN.
- Off while the tunnel's kill switch is on. VLESS, Trojan and Hysteria 2 tunnels can use routing profiles instead, which decide by name.

### Kill switch

With **Kill switch** on, while that tunnel is connected, the Mac can reach only the tunnel, the VPN server, DHCP and the local network. If the tunnel drops unexpectedly, traffic **stays blocked** so nothing leaks, and a notification tells you. To get the internet back, reconnect the tunnel or choose **Unblock Internet** in the menu. Disconnecting the tunnel yourself lifts the block.

### VLESS, Trojan and Hysteria 2

These run through the bundled Xray-core.

- A share link carries no DNS, so Bridge uses 1.1.1.1 and 1.0.0.1 through the tunnel. Choose others under **DNS → Custom**.
- *Connected* means Bridge fetched a real HTTP answer through the server; it checks every 30 seconds and shows the delay. A wrong key or user ID shows as *Server not responding* (details in the tunnel's log).
- After connecting, Bridge checks whether the server reaches IPv6. If it does, IPv6 goes through the tunnel too; if not, IPv6 stays blocked so it can't leak around the tunnel.
- Links that turn certificate checks off (`allowInsecure=1`, `insecure=1`) are refused: pin a self-signed certificate with `pcs=<sha256>` (Hysteria: `pinSHA256=`) instead. Unknown link parameters are refused too, never ignored.

### OpenConnect (Cisco AnyConnect, Fortinet, GlobalProtect…)

- Add a server with **+** in Manage Tunnels: pick its type, then enter the server address (`vpn.example.com` or `vpn.example.com/group`), and optionally username and group. Or import a `.openconnect` profile file.
- When you connect, Bridge logs in as you: it shows the server's own forms (group, username, password, one-time code), and opens a sign-in window for SSO (SAML / OIDC, e.g. Okta or Microsoft Entra). Only the resulting session goes to the helper.
- Tick **Remember in Keychain** and the username and password are filled in next time; one-time codes are always asked.
- A server with a self-signed certificate asks once; **Always trust** saves its fingerprint in the profile (`ServerCert = pin-sha256:…`).
- The server's routes and DNS are used as pushed (split include / exclude, split DNS for its domains). The Routing and DNS settings override them like for other tunnels.

A `.openconnect` profile:

```ini
Protocol = anyconnect        # fortinet, gp, nc, pulse, f5, array
Server = vpn.example.com/engineering
Username = alice
Group = Employees
ServerCert = pin-sha256:…    # optional
# Certificate = me.pem / Key = me.key are embedded on import, like .ovpn files
```

### Routing profiles

A routing profile decides per site and network what goes through the tunnel, what goes direct and what is blocked. Bridge reads the format Happ uses (`routing.json`, or a `happ://routing/add/…` link), for example [RoscomVPN](https://github.com/hydraponique/roscomvpn-routing): Russian sites and networks direct, everything else through the VPN, ads and trackers blocked.

- Manage Tunnels → a VLESS, Trojan or Hysteria 2 tunnel → **Routing → Routing profile** picks one. **Manage Profiles…** opens **Settings → Routing Profiles**, where you import a profile from a file or the clipboard, download its geo files again (**Update Geo Files**), or remove it.
- With a profile, DNS is answered inside the tunnel by the profile's servers: domains that go direct are resolved by the domestic server, the rest by the remote one through the VPN.
- Direct traffic leaves through Wi-Fi or Ethernet, so a profile with direct rules can't be combined with the kill switch. When the network changes, Bridge restarts such tunnels.
- Command line: `bridge profile import routing.json`, `bridge profile use <tunnel> RoscomVPN`, `bridge profile update RoscomVPN`.

### Network changes and IPv6

- When you switch Wi-Fi networks or plug in Ethernet, Bridge moves the routes to VPN servers to the new connection. OpenVPN tunnels reconnect by themselves.
- If a tunnel takes all traffic but has no IPv6 address, Bridge blocks outgoing IPv6, so IPv6-enabled sites can't bypass the VPN.

## Updates

Bridge checks GitHub releases at launch and every six hours (turn this off in **Settings → General**, or click **Check Now** there). When **Update to Bridge x.y…** appears in the menu, click it: Bridge downloads the release, checks its SHA-256 checksum and code signature, replaces itself and restarts; your tunnels stay connected. Afterwards, choose **Update Helper…** once (or click a tunnel, which offers it). Updating the helper restarts it, which disconnects the tunnels for a moment: connect them again afterwards.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| macOS won't open Bridge | Run **Install Bridge.command** from the disk image, or see [step 2 of Install](#2-or-install-by-hand) |
| “Set up Bridge to connect” or “The helper needs an update” | Click the VPN icon → **Install Network Helper…** / **Update Helper…** |
| Connected, but sites don't open | Another VPN app is also connected: disconnect it. Corporate VPN: internal names may need **DNS → Only for domains** |
| Internal names don't resolve | Manage Tunnels → DNS: set the VPN's DNS server under *Custom* and the company domains under *Only for domains* |
| No internet after a tunnel dropped | The kill switch is on: menu → **Unblock Internet** |
| Something else | Logs: **Settings → General → Open Logs**, or `/var/log/bridge/helper.log` and `/var/log/bridge/<tunnel>.log` |

When reporting a bug, attach the relevant lines from these logs. They never contain keys or passwords.

## Uninstall

1. Click the VPN icon → **Disconnect All**, then **Quit Bridge**.
2. Remove the helper:
   ```bash
   sudo /Applications/Bridge.app/Contents/Resources/install-helper.sh --uninstall
   ```
3. Move **Bridge** from Applications to the Trash.
4. Optional: delete your saved tunnels in `~/Library/Application Support/Bridge`. In **Keychain Access**, delete the items named *Bridge: …*.

## Command line

Installing the helper also puts `bridge` in `/usr/local/bin`:

```bash
bridge import my-server.conf      # add to the library
bridge import 'vless://…'         # add a VLESS / Trojan / Hysteria 2 link (or a file / subscription)
bridge add-openconnect vpn.example.com --protocol anyconnect --user alice
bridge login my-server            # OpenConnect: check the login without connecting
bridge list                       # saved tunnels and their state
bridge up my-server               # connect
bridge status                     # handshake, traffic, interface
bridge diagnose my-server example.com  # routes, system DNS and a TCP connection to the chosen host on 443
bridge down my-server             # disconnect (or: bridge down --all)
bridge check file.ovpn            # validate without connecting
```

## How it works

```
Bridge.app / bridge CLI (your user)
        │  JSON over /var/run/bridge/helper.sock (admin users only)
        ▼
bridge-helper (root, launchd): utun interfaces, addresses, routes, DNS, firewall
  ├─ amneziawg-go           as _bridge; gets the utun and its UAPI socket from the helper
  │                         as descriptors; Bridge sets addresses, split default route
  │                         (0/1 + 128/1) and the pinned server route
  ├─ openvpn                opens the utun as root, then continues as _bridge (persist-tun);
  │                         driven via its management socket; Bridge answers password prompts,
  │                         adds its routes (route-noexec) and DNS from route-up and the PUSH_REPLY
  ├─ openconnect            opens the utun, then continues as _bridge (--setuid); started with
  │                         the session cookie from the app's login (bridge-openconnect-auth,
  │                         as the user); Bridge is its vpnc-script
  ├─ xray run               VLESS / Trojan / Hysteria 2, as _bridge; gets the utun from the helper
  │                         and its configuration (written by Bridge from the link) on stdin
  ├─ DNS                    System Configuration dynamic store
  └─ pf anchor com.apple/bridge   kill switch and IPv6 leak protection

Bridge.app, local proxy mode (your user, no helper)
  └─ xray run               SOCKS5 + HTTP proxy on 127.0.0.1:<port>
```

- DNS settings are temporary keys of the helper's session: if the helper dies, macOS removes them automatically. When a VPN's DNS has to apply system-wide, the original values are saved and restored.
- Routes, backend PIDs and firewall state are recorded in `/var/run/bridge`. A restarted helper cleans up whatever a crashed one left behind, and never leaves the Mac without internet.

## Security

- Privilege separation: the backends, which parse what remote servers send, run as the unprivileged `_bridge` account (created by the installer). A bug in OpenVPN, OpenConnect, amneziawg-go or Xray gives an attacker that account, not root. Only interface, route, firewall and DNS changes stay in the root helper.
- Only root and members of the `admin` group can control tunnels (checked with `getpeereid`). Backends may only report hook events, and only for their own tunnel (checked by the sending process, not by what it claims).
- **Settings → General → Ask for my password before tunnel changes**: other programs running as you can then no longer connect, disconnect or change tunnels without a macOS password prompt. The helper only checks the authorization the app obtained; it never shows a dialog itself.
- The helper refuses to run backends that aren't owned by root or are writable by others.
- Share links are parsed by Bridge, and Bridge writes the Xray configuration itself: no user-supplied JSON reaches the root process.
- Scripts from config files never run. `PreUp`/`PostUp`/… in WireGuard configs are stripped. OpenVPN options pass through an allowlist of client options (also inside `<connection>` blocks); anything else, such as `up`, `plugin` or `tls-verify`, is dropped with a note. OpenVPN configs must be self-contained (no file references, no `config` includes, no proxy credential files) when they reach the helper.
- Keys and passwords never appear in logs. OpenVPN passwords live in the Keychain.

## Build from source

Requirements: macOS 14+, Xcode command-line tools (Swift 6), Homebrew.

```bash
git clone https://github.com/rtmo0/vpn-tunnel-bridge.git
cd vpn-tunnel-bridge
brew install go openssl@3 lz4 lzo pkgconf
scripts/build-openvpn.sh   # OpenVPN with static OpenSSL, LZ4 and LZO (optional)
scripts/build-xray.sh      # Xray-core for VLESS, Trojan and Hysteria 2 (optional)
scripts/build-openconnect.sh  # OpenConnect + its login helper, static OpenSSL and LZ4 (optional)
scripts/build.sh           # amneziawg-go, CLI, helper → build/Bridge.app
open build/Bridge.app
scripts/make-dmg.sh        # optional: build/Bridge-<version>.dmg with the installer script
```

Run `swift test` locally before tagging. Pushing a tag such as `v0.9.1` makes GitHub Actions build and publish a release with the DMG and the updater's ZIP, which existing installs pick up as an update. Release notes come from `docs/releases/<tag>.md` when it exists.

### Project layout

| Path | Contents |
| --- | --- |
| `Sources/BridgeCore` | Config parsers (wg-quick, OpenVPN, share links), settings, UAPI, helper protocol |
| `Sources/BridgeClient` | Tunnel library, Keychain, connect flow with password prompts |
| `Sources/BridgeApp` | Menu bar app, Manage Tunnels and Settings windows, sign-in dialogs, updater |
| `Resources/*.lproj` | English, Russian and German strings |
| `docs/design` | Screen-by-screen UI design (HTML) |
| `Sources/bridge-helper` | Privileged daemon: backends, routes, DNS, firewall, network monitor |
| `Sources/bridge` | Command-line client |
| `scripts/` | Build, backends, DMG packaging, icon, helper installer |
| `.github/workflows/release.yml` | Release builds |

## Support

Bridge is free and open source. If it keeps you connected, you can support development on [Boosty](https://boosty.to/rtm00). Bug reports and pull requests help a lot too.

## License

MIT, see [LICENSE](LICENSE). Copyright © 2026 Andrey Samarin.

Bundled backends keep their own licenses: [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) (MIT), [OpenVPN](https://github.com/OpenVPN/openvpn) (GPL-2.0), [OpenConnect](https://www.infradead.org/openconnect/) (LGPL-2.1) and [Xray-core](https://github.com/XTLS/Xray-core) (MPL-2.0), each built from unmodified upstream source.

Product names and logos (WireGuard, OpenVPN, Cisco, Fortinet, Palo Alto Networks, F5, Juniper and others) are trademarks of their respective owners. Bridge shows them only to identify the services it can connect to and is not affiliated with or endorsed by them. Logo artwork comes from [Simple Icons](https://simpleicons.org) (CC0).
