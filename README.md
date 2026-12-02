# TailPouch · Tailscale 轻量口袋版

<img src="assets/tailpouch.png" alt="TailPouch 标志" width="80">

中文 | [English](README.en.md)

TailPouch 是一款兼容 Tailscale 的 **Windows x64 单文件便携客户端**。它适合访问远程桌面、内网 Web 应用或固定 TCP 业务端口。默认端口转发模式可由普通用户双击运行，无需安装服务或虚拟网卡。

每台电脑以独立设备身份加入所选网络。客户端支持自建 Headscale 的一次性密钥注册，并实现了 Tailscale 官方云的浏览器授权流程。完成授权后，客户端会保存节点身份，并可在下次运行时自动连接。

## 功能

- **单 EXE 分发**。本地 Release 构建约 **1.57 MiB**，仅含 EXE 的 ZIP 约 **821 KiB**。客户端使用 C++、Win32 和静态链接的原生库。
- **两种连接方式**。从托盘单击打开面板，直接选择 Tailscale 官方登录或自建 Headscale。两种模式分别保存节点身份和业务规则。
- **可选启动行为**。「随 Windows 登录启动」和「启动后自动连接」可分别设置。
- **指定 TCP 服务转发**。将本机回环端口映射到远端节点，或将本机回环服务发布给获授权的组网节点。远程桌面入口调用 Windows 自带的 `mstsc.exe`。
- **直连和中继**。支持 WireGuard UDP 直连和 DERP 中继。在进程内运行用户态网络栈，应用通过配置好的 TCP 入口使用组网连接。
- **身份持久化**。节点私钥由当前用户范围的 Windows DPAPI 保护。更换 EXE 后可以继续使用原节点。

默认使用免驱 IPv4 TCP 服务转发。Windows x64 也可以选择系统组网，通过组网 IP 直接访问节点。

## 快速开始

1. 从源码构建分发版，双击 `TailPouch.exe`。已有用户可先从托盘退出旧版，TailPouch 会读取原有节点身份、连接设置和业务规则。
2. 选择一种连接方式。
   - **自建 Headscale**。填写 HTTPS 地址，首次注册时粘贴管理员签发的一次性密钥。已有授权的节点可以留空。
   - **Tailscale 官方登录**。点击「使用浏览器登录」后，在系统浏览器完成首次授权。如关掉了页面，可以从连接面板或托盘菜单重新打开。该流程已在隔离环境验证，真实官方云账号入网待验证。
3. 免驱模式下，先在「端口映射…」添加规则，再连接。要直接用组网 IP 访问远端，请按下节启用系统组网。

发起连接后，面板主按钮变为「断开」。要修改登录方式、服务器地址或密钥，请先断开，等状态显示「已断开」后再编辑。

启用开机启动后，也可以在 Windows 10/11 的「设置 → 应用 → 启动」中管理 TailPouch。若需要重新授权，请从托盘打开连接面板。移动 EXE 后，取消勾选再重新勾选可更新系统记录中的路径。[Windows 启动应用设置](https://support.microsoft.com/en-us/windows/experience/startup-boot/configure-startup-applications-in-windows)

「系统设置」中的自动连接默认开启，适用于已经配置的连接。点窗口右上角的叉时，默认询问退出还是最小化到托盘。可以记住选择，也可以在「关闭窗口时」改回「每次询问」。

管理员如需让 Headscale 客户端首次双击即注册，可以在构建时预置服务器地址，并在目标用户的 Windows 凭据管理器中预置普通凭据。凭据名为 `PortableHeadscale/enrollment/<规范化的 Headscale HTTPS 地址>`，一次性密钥在成功注册后清除。

Headscale 反向代理应允许 `/ts2021` 的 WebSocket 升级。使用 DERP 时，中继服务应提供可验证证书的 `/derp` WebSocket 入口。Windows 7 SP1 的兼容构建需要系统启用 TLS 1.2，并能验证服务器证书。[微软 WinHTTP TLS 说明](https://support.microsoft.com/en-gb/servicing/os/windows-server/2019/07/update-to-enable-tls-1-1-and-tls-1-2-as-default-secure-protocols-in-winhttp-in-windows)

## 系统组网

1. 在两台电脑上从托盘退出正在运行的 TailPouch，再右键新版 EXE，选择「以管理员身份运行」。
2. 勾选「系统组网」，使用各自的节点身份连接同一套 Headscale 或 Tailscale 网络。
3. 两端显示「系统已入网」后，在远程桌面中直接输入目标电脑的组网 IP，例如 `100.64.0.2`。Headscale/Tailscale 的访问策略和目标 Windows 的远程桌面权限仍须允许该连接。

系统组网模式只为认证地图中 `100.64.0.0/10` 范围内的对端 IPv4 地址添加 `/32` 路由，支持 TCP、UDP 和 ICMP Echo。默认网关、DNS 和其他网卡保持原有设置。退出或断开时回收临时网卡与本次创建的路由。

Wintun 已内嵌到单 EXE。系统组网会使用 Windows 驱动存储，登录时若以普通权限启动，面板会提示以管理员身份运行。免驱模式继续使用下面的转发规则。

### 与 Clash Verge / Mihomo 同时使用

在一次双机测试中，两端已安装正确的对端路由，远程桌面仍然超时。本机经 Mihomo 访问 DERP 时 TLS 握手失败，关闭 Clash Verge 后远程桌面恢复。面板显示「系统已入网」表示已经取得组网地址，访问对端还需要可用的 UDP 直连或 DERP 中继。

遇到相同症状，可先用 `Find-NetRoute -RemoteIPAddress <对端组网IPv4>` 检查实际接口。若已选中 TailPouch，再检查代理规则和 DERP 域名解析。可尝试将 `PROCESS-NAME,TailPouch.exe,DIRECT` 放在兜底规则之前，并按当前 DNS 过滤模式为实际使用的 DERP 主机返回真实地址。启用分流后的双机 RDP 仍待验证。[Mihomo 路由规则](https://wiki.metacubex.one/en/config/rules/) · [DNS 过滤](https://wiki.metacubex.one/en/config/dns/)

## TCP 端口映射

断开连接，在连接面板选择 Tailscale 官方或自建 Headscale，取消勾选「系统组网」，然后点击「端口映射…」。在列表中添加、编辑或删除规则，点「保存」后重新连接即可生效。

| 规则类型 | 示例 | 使用方式 |
| --- | --- | --- |
| TCP 转发 | 本机入口 `18080` → `100.64.0.10:8080` | 在本机打开 `http://127.0.0.1:18080` |
| 远程桌面 | 本机入口 `13389` → `100.64.0.10:3389` | 从托盘打开远程桌面，或在 Windows 远程桌面中输入 `127.0.0.1:13389` |
| 发布本机服务 | 组网入口 `18888` → 本机 `8888` | 获准的节点使用你的组网 IP 和端口 `18888` 访问服务 |

TCP 转发和远程桌面的本机入口只监听 `127.0.0.1`。如果被控端也运行在免驱模式，需要在被控端添加「发布本机服务」，例如将组网端口 `3389` 映射到本机 `3389`，并允许组网访问策略中的对应连接。

两种登录方式分别保存规则，升级后会读取原有规则。脚本仍可按 [services.example.conf](services.example.conf) 的格式读写 `%LOCALAPPDATA%\PortableHeadscale` 中的 `services.conf`（Headscale）和 `services-tailscale.conf`（官方 Tailscale）。

## 与同类方案对比

| 项目 | 使用方式 | Windows x64 体积 | 适用场景 |
| --- | --- | --- | --- |
| **TailPouch** | Win32 托盘、界面配置 TCP 转发、受策略约束的本机服务发布及可选系统组网 | 本地测量约 **1.57 MiB EXE**，约 **821 KiB ZIP** | 现场维护、远程桌面和通过组网 IPv4 访问服务 |
| **官方 Tailscale** | 安装完整 Windows 客户端，接入系统网络 | 安装包 | 需要系统级路由、DNS 和完整客户端功能。[官方安装说明](https://tailscale.com/docs/install/windows) |
| **OpenMinis/tsproxy v0.1.0** | 由 `tsnet` 驱动的命令行 SOCKS5/HTTP 代理，支持 Headscale | GitHub 标示 **8.43 MB ZIP** | 代理感知应用、脚本和自动化环境。[功能说明](https://raw.githubusercontent.com/OpenMinis/tsproxy/v0.1.0/README.md) · [发布文件](https://github.com/OpenMinis/tsproxy/releases/expanded_assets/v0.1.0) |
| **CodeXTF2/PortableTailscale 1.0** | 本机 SOCKS5 代理，可配合 FreeRDP 和独立 RDP 启动器 | GitHub 标示 **21 MB 主 EXE**，RDP 启动器 **4.17 MB** | 需要通用本机 SOCKS5 入口，或希望使用 FreeRDP 示例。[项目说明](https://github.com/CodeXTF2/PortableTailscale) · [发布文件](https://github.com/CodeXTF2/PortableTailscale/releases/expanded_assets/1.0) |

TailPouch 的取舍是把体积和操作步骤压到适合现场使用的范围。固定业务入口可以直接交给目标软件，RDP 使用系统自带客户端。表中体积分别注明了原始 EXE 和 ZIP，各方案的功能覆盖范围不同。

## 构建与项目结构

需要 Visual Studio 2022 的 MSVC x64 工具链、Windows SDK 和 CMake 3.25 或以上版本。首次配置从固定提交下载 curl 源码，并核验 SHA-256。在仓库根目录运行以下命令。

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure

cmake -S . -B build/shipping -G "Visual Studio 17 2022" -A x64 -DBUILD_TESTING=OFF
cmake --build build/shipping --config Release --parallel
```

分发版位于 `build/shipping/Release/TailPouch.exe`。如需内置 Headscale 地址，在分发构建的配置命令中附加 `-DHEADSCALE_DEFAULT_SERVER=https://headscale.example.com`。

```text
.
├─ CMakeLists.txt          构建目标、依赖和许可证资源
├─ src/
│  ├─ main.cpp             Win32 托盘、连接配置和授权交互
│  ├─ port_mappings.*      免驱 TCP 端口映射编辑窗口
│  ├─ control.*            TS2021/Noise 控制会话、注册和网络映射
│  ├─ transport.*          WinHTTP 与原生 WebSocket 传输
│  ├─ legacy_websocket.*   基于 libcurl 和 Schannel 的兼容传输
│  ├─ tunnel.*             WireGuard 路径选择、用户态 TCP 与转发
│  ├─ system_tunnel.*      Wintun、组网 IPv4 地址和路由生命周期
│  ├─ ipv4_packet.*        IPv4 包校验和出站连接的回包跟踪
│  ├─ relay.*              DERP 会话与中继包收发
│  └─ state.*              节点密钥、DPAPI、本地设置和 Windows 启动项
├─ assets/                 应用图标和 README 图片
├─ third_party/            随仓库保存的 MicroLink、lwIP、cJSON 源码及许可证
├─ services.example.conf  转发规则示例
├─ CHANGELOG.md           更新日志
└─ 验证记录.md              测试结果和待验收项
```

### 版本规则

`CMakeLists.txt` 中的 `TAILPOUCH_VERSION` 是版本号的唯一来源。连接面板右上角和 EXE「属性 → 详细信息」显示完整版本号。

- 当前开发周期从 `0.1.0-dev.1` 开始，首个正式发布目标为 `0.1.0`。
- 正式版使用 `X.Y.Z`。正式发布后，兼容修复递增补丁号，兼容新功能递增次版本号，不兼容变更经确认后递增主版本号。
- 开发版使用 `X.Y.Z-dev.N`，只在需要区分新的开发制品时递增 `N`。实际发布后再将 `Unreleased` 条目归档。

### 第三方组件

| 组件 | 固定来源 | 用途 |
| --- | --- | --- |
| [MicroLink](https://github.com/CamM2325/microlink/tree/ebfd26ac770422f84492756efc298a11363d0f30) | `ebfd26ac770422f84492756efc298a11363d0f30` | Noise、HTTP/2 编帧、NaCl 和 WireGuard 接口 |
| [lwIP](https://github.com/lwip-tcpip/lwip/tree/77dcd25a72509eb83f72b033d219b1d40cd8eb95) | `77dcd25a72509eb83f72b033d219b1d40cd8eb95` | 用户态 IP/TCP 栈 |
| [cJSON](https://github.com/DaveGamble/cJSON/tree/v1.7.19) | `v1.7.19` | 控制报文编码及解析 |
| [curl](https://github.com/curl/curl/tree/3163ec065643ba20709f190111f42c3e1fe95273) | `3163ec065643ba20709f190111f42c3e1fe95273` | 兼容 WebSocket 传输 |
| [Wintun](https://www.wintun.net/) | `0.14.1` 签名 AMD64 预编译包 | 可选的 Windows 三层虚拟网卡 |

## 验证进度

隔离测试覆盖了 Headscale 独立节点注册、身份复用、入站策略、授权过期、DERP 转发以及和官方 `tsnet` 的双向互通。最新的兼容构建已在开发机上强制使用兼容传输，验证了控制连接和 DERP。实际 Win7 SP1 x64 启动、目标服务器 HTTPS 握手及真实官方云账号入网待验收。最新一轮同机 UDP 直连复测中，新旧构建均超时。[本地验证记录](验证记录.md)

## 开源与贡献

TailPouch 自有代码采用 [MIT 许可证](LICENSE)。第三方组件保留各自的许可证和版权声明，分发版内嵌这些许可文本，可从托盘查看。

欢迎提交问题和改进。报告连接问题时，可提供 Windows 版本、控制服务器类型、复现步骤和脱敏日志。改动代码后请运行上文的 Release 构建与 CTest。TailPouch 由独立开发者维护。

## Buy me a token

如果 TailPouch 帮你省了一次部署或排查时间，欢迎 **Buy me a token**。赞助用于项目维护和兼容性测试。

| 微信支付 | 支付宝 |
| :---: | :---: |
| <img src="assets/sponsor-wechat.jpg" width="180" alt="微信支付赞助二维码"> | <img src="assets/sponsor-alipay.jpg" width="180" alt="支付宝赞助二维码"> |

**关于作者**

工业软件工程师｜专注工业上位机、软件架构、工业通信与边缘计算｜热爱 Rust、.NET 与开源｜追求轻量、可靠、优雅的软件设计

接副业单，欢迎工业软件、上位机、工业通信与边缘计算方向的开发合作。
