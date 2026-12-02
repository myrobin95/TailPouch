# TailPouch · A pocket-sized Tailscale client

<img src="assets/tailpouch.png" alt="TailPouch logo" width="80">

[中文](README.md) | English

TailPouch is an independent, Tailscale-compatible **single-executable client for Windows x64**. It provides access to Remote Desktop, private web applications, and TCP services. The default forwarding mode runs from a regular Windows account without installing a service or virtual network adapter.

Each computer joins the selected network as an independent node. TailPouch supports single-use enrollment keys for self-hosted Headscale and implements the browser authorization flow for hosted Tailscale. Once authorized, it saves its node identity and can reconnect on the next launch.

## Features

- **Single EXE distribution.** The local Release build is about **1.57 MiB**, or about **821 KiB** as a ZIP containing only the executable. It uses C++, Win32, and statically linked native libraries.
- **Two connection modes.** Click the tray icon to open the connection panel, then choose hosted Tailscale or self-hosted Headscale. Each mode keeps its own node identity and service rules.
- **Configurable startup.** Windows sign-in startup and automatic connection can be configured independently.
- **Targeted TCP forwarding.** Forward a local loopback port to a remote node or publish a local loopback service to authorized peers. The Remote Desktop shortcut launches Windows' built-in `mstsc.exe`.
- **Direct and relayed connections.** Supports WireGuard over UDP and DERP relay. A userspace network stack runs inside the process and exposes configured TCP endpoints to applications.
- **Persistent identity.** Windows DPAPI protects private keys under the current user account. Replacing the executable preserves the node identity.

Driverless IPv4 TCP forwarding is the default. On Windows x64, system networking can also give applications direct access to tailnet IPv4 addresses.

## Quick start

1. Build the shipping executable from source, then run `TailPouch.exe`. Upgrading users can exit the previous client from the tray first. TailPouch reads the existing node identity, connection settings, and service rules.
2. Choose a connection mode.
   - **Self-hosted Headscale.** Enter the HTTPS origin and paste a single-use enrollment key on first registration. An authorized node can leave the key field blank.
   - **Hosted Tailscale.** Select browser sign-in and complete first-time authorization in your system browser. You can reopen the authorization page from the connection panel or tray. The flow has been exercised in an isolated environment. Sign-in to the hosted service with a real account remains to be verified.
3. For driverless access, open **Port mappings** and add the rules you need before connecting. For access by tailnet IP, enable system networking as described below.

Once you start a connection, the primary button becomes Disconnect. Wait for the connection to stop before changing the login mode, server address, or enrollment key.

After enabling startup, you can also manage TailPouch under Settings → Apps → Startup in Windows 10 and 11. If authorization is required after Windows sign-in, open the connection panel from the tray. If you move the executable, clear the startup option and select it again to register the new path. [Windows startup settings](https://support.microsoft.com/en-us/windows/experience/startup-boot/configure-startup-applications-in-windows)

Configured connections start automatically by default. In System settings, you can turn this off or set the window close button to ask, exit the app, or minimize to the tray. The close dialog can also remember your choice.

For unattended first registration with Headscale, an administrator can build in the server address and provision a Generic Credential under the target Windows user. Use `PortableHeadscale/enrollment/<canonical Headscale HTTPS origin>` as the credential name. The single-use key is cleared after successful enrollment.

Allow WebSocket upgrades on Headscale's `/ts2021` path at the reverse proxy. DERP use requires a `/derp` WebSocket endpoint with a verifiable certificate. The Windows 7 SP1 compatibility build needs TLS 1.2 and a system trust store that can verify the server certificates. [Microsoft's WinHTTP TLS guidance](https://support.microsoft.com/en-gb/servicing/os/windows-server/2019/07/update-to-enable-tls-1-1-and-tls-1-2-as-default-secure-protocols-in-winhttp-in-windows)

## System networking

1. On both computers, exit the running TailPouch instance from the tray. Right-click the new EXE and select Run as administrator.
2. Select System networking and connect both nodes to the same Headscale or Tailscale network.
3. When both panels report an active system connection, enter the remote node's tailnet IP, such as `100.64.0.2`, in Remote Desktop. The tailnet policy and the remote Windows Remote Desktop permissions must allow the connection.

System networking installs `/32` routes for authenticated peer IPv4 addresses in `100.64.0.0/10`. It carries TCP, UDP, and ICMP Echo over those routes. Windows keeps its existing default gateway, DNS, and other interfaces. Disconnecting or exiting cleans up the temporary adapter and routes owned by the connection.

The signed Wintun library is embedded in the EXE and uses the Windows driver store. If Windows starts TailPouch with standard permissions at sign-in, the panel indicates that system networking requires administrator rights. Driverless mode continues to use the forwarding rules below.

### Running alongside Clash Verge / Mihomo

In a two-PC field test, both machines had the correct peer routes, but Remote Desktop timed out. The local DERP TLS handshake failed on the Mihomo path. Closing Clash Verge restored Remote Desktop. An assigned tailnet address confirms enrollment. Reaching a peer also requires a working direct UDP path or DERP relay.

Use `Find-NetRoute -RemoteIPAddress <peer-tailnet-IPv4>` to check which interface Windows selects. If it selects TailPouch, check proxy rules and DNS for the relay host. One configuration to test is `PROCESS-NAME,TailPouch.exe,DIRECT` ahead of the catch-all rule, with real DNS answers for the relay hosts under the active DNS filter mode. End-to-end RDP with these exclusions still needs verification. [Mihomo routing rules](https://wiki.metacubex.one/en/config/rules/) · [DNS filters](https://wiki.metacubex.one/en/config/dns/)

## TCP port mappings

Disconnect, select your Tailscale or Headscale profile, and uncheck system networking. Click **Port mappings** (端口映射) in the connection panel. Add, edit, or delete rules, then save and reconnect to apply them.

| Rule | Example | How to connect |
| --- | --- | --- |
| TCP forward | Local entry `18080` → `100.64.0.10:8080` | Open `http://127.0.0.1:18080` on this PC |
| Remote Desktop | Local entry `13389` → `100.64.0.10:3389` | Open Remote Desktop from the tray or enter `127.0.0.1:13389` in the Windows client |
| Publish local service | Tailnet entry `18888` → local port `8888` | Authorized peers connect to your tailnet IP on port `18888` |

The local TCP and Remote Desktop listeners bind only to `127.0.0.1`. If the destination PC also uses driverless mode, add a publish rule on that PC, such as tailnet port `3389` to local port `3389`, and allow the connection in your network's access policy.

TailPouch saves Tailscale and Headscale mappings separately and loads existing rules. Scripts can continue to use the [example format](services.example.conf) with `services.conf` (Headscale) and `services-tailscale.conf` (hosted Tailscale) in `%LOCALAPPDATA%\PortableHeadscale`.

## Comparison

| Project | Workflow | Windows x64 size | Good fit |
| --- | --- | --- | --- |
| **TailPouch** | Win32 tray, a TCP forwarding editor, policy-controlled service publishing, and optional system networking | About **1.57 MiB EXE** or **821 KiB ZIP** in a local build | Field maintenance, Remote Desktop, and access through tailnet IPv4 addresses |
| **Official Tailscale** | Installed Windows client with system networking | Installer | System routes, system DNS, and the full client feature set. [Official installation guide](https://tailscale.com/docs/install/windows) |
| **OpenMinis/tsproxy v0.1.0** | Command-line SOCKS5/HTTP proxy built on `tsnet`, with Headscale support | **8.43 MB ZIP** as listed on GitHub | Proxy-aware applications, scripts, and automation. [Features](https://raw.githubusercontent.com/OpenMinis/tsproxy/v0.1.0/README.md) · [Release assets](https://github.com/OpenMinis/tsproxy/releases/expanded_assets/v0.1.0) |
| **CodeXTF2/PortableTailscale 1.0** | Local SOCKS5 proxy, with an optional FreeRDP workflow and separate RDP launcher | **21 MB** for the main EXE and **4.17 MB** for the launcher as listed on GitHub | A general local SOCKS5 endpoint or a FreeRDP example. [Project documentation](https://github.com/CodeXTF2/PortableTailscale) · [Release assets](https://github.com/CodeXTF2/PortableTailscale/releases/expanded_assets/1.0) |

TailPouch keeps the download and setup small for targeted access. Applications connect to fixed local ports, and Remote Desktop uses the built-in Windows client. Sizes distinguish the raw EXE from the ZIP, and the projects cover different sets of features.

## Build and project layout

Use Visual Studio 2022 with the MSVC x64 toolchain, a Windows SDK, and CMake 3.25 or newer. The first configuration downloads a pinned curl source archive and verifies its SHA-256 digest. Run these commands from the repository root.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure

cmake -S . -B build/shipping -G "Visual Studio 17 2022" -A x64 -DBUILD_TESTING=OFF
cmake --build build/shipping --config Release --parallel
```

The shipping build produces `build/shipping/Release/TailPouch.exe`. Add `-DHEADSCALE_DEFAULT_SERVER=https://headscale.example.com` to the shipping configuration command to preconfigure a Headscale origin.

```text
.
├─ CMakeLists.txt          Build targets, dependencies, and embedded license resources
├─ src/
│  ├─ main.cpp             Win32 tray, connection settings, and authorization UI
│  ├─ port_mappings.*      Driverless TCP port mapping editor
│  ├─ control.*            TS2021/Noise sessions, enrollment, and network maps
│  ├─ transport.*          WinHTTP and native WebSocket transport
│  ├─ legacy_websocket.*   WebSocket compatibility via libcurl and Schannel
│  ├─ tunnel.*             WireGuard path selection, userspace TCP, and forwarding
│  ├─ system_tunnel.*      Wintun, interface addressing and peer routes
│  ├─ ipv4_packet.*        IPv4 packet validation and outbound reply tracking
│  ├─ relay.*              DERP sessions and relayed packets
│  └─ state.*              Node keys, DPAPI, local settings, and Windows startup
├─ assets/                 Application icon and README images
├─ third_party/            Vendored MicroLink, lwIP, and cJSON sources and licenses
├─ services.example.conf  Example forwarding rules
├─ CHANGELOG.md           Changelog in Chinese
└─ 验证记录.md              Verification results in Chinese
```

### Versioning

`TAILPOUCH_VERSION` in `CMakeLists.txt` is the source of truth. The connection panel and the executable's Properties → Details tab show the full version.

- The first development cycle starts at `0.1.0-dev.1`, with `0.1.0` as the first release target.
- Releases use `X.Y.Z`. After the first release, compatible fixes increment the patch version, compatible features increment the minor version, and approved breaking changes increment the major version.
- Development builds use `X.Y.Z-dev.N`. Increment `N` when a new development build needs a distinct version. Archive `Unreleased` entries once the release is published.

### Third-party components

| Component | Pinned source | Use |
| --- | --- | --- |
| [MicroLink](https://github.com/CamM2325/microlink/tree/ebfd26ac770422f84492756efc298a11363d0f30) | `ebfd26ac770422f84492756efc298a11363d0f30` | Noise, HTTP/2 framing, NaCl, and WireGuard integration |
| [lwIP](https://github.com/lwip-tcpip/lwip/tree/77dcd25a72509eb83f72b033d219b1d40cd8eb95) | `77dcd25a72509eb83f72b033d219b1d40cd8eb95` | Userspace IP/TCP stack |
| [cJSON](https://github.com/DaveGamble/cJSON/tree/v1.7.19) | `v1.7.19` | Control message encoding and parsing |
| [curl](https://github.com/curl/curl/tree/3163ec065643ba20709f190111f42c3e1fe95273) | `3163ec065643ba20709f190111f42c3e1fe95273` | WebSocket compatibility transport |
| [Wintun](https://www.wintun.net/) | `0.14.1` signed AMD64 prebuilt package | Optional Windows layer-3 virtual interface |

## Verification status

Isolated tests cover Headscale enrollment, identity reuse, inbound policy enforcement, expired authorization, DERP forwarding, and bidirectional interoperability with the official `tsnet` implementation. The compatibility transport was forced on the development machine to verify the control connection and DERP. Boot and HTTPS on a real Windows 7 SP1 x64 system, and live hosted Tailscale account sign-in, remain to be verified. In the latest same-host direct UDP retest, both the previous and current builds timed out. [Local verification notes in Chinese](验证记录.md)

## Open source and contributions

Original TailPouch code is available under the [MIT license](LICENSE). Third-party components retain their own license and copyright notices. The shipping executable embeds the license notices and exposes them from the tray.

Bug reports and contributions are welcome. For connection issues, include the Windows version, control server type, reproduction steps, and sanitized logs. For code changes, run the Release build and CTest above. TailPouch is an independently maintained project.

## Buy me a token

If TailPouch saved you time on a deployment or troubleshooting session, consider buying me a token. Donations support maintenance and compatibility testing.

| WeChat Pay | Alipay |
| :---: | :---: |
| <img src="assets/sponsor-wechat.jpg" width="180" alt="WeChat Pay donation QR code"> | <img src="assets/sponsor-alipay.jpg" width="180" alt="Alipay donation QR code"> |

**About the author**

Industrial software engineer focused on industrial PC and supervisory applications, software architecture, industrial communications, and edge computing. I enjoy Rust, .NET, and open source, and aim to build lightweight, reliable software.

Available for freelance work in industrial software, industrial PC applications, communications, and edge computing.
