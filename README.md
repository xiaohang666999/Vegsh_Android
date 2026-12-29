# Vegsh

**Vegsh** 是一款基于 Android 平台的自包含多协议 VPN 客户端（当前版本 `v1.2.9`，包名 `com.vegsh.vpn`），内置纯 Go 实现的 **WireGuard (`wireguard-go`) + AmneziaWG (AWG) + MASQUE (RFC 9484 CONNECT-IP over HTTP/3 & HTTP/2) + OpenVPN (`minivpn`) + SSTP + `gVisor netstack`** 链式代理内核，无需依赖外部 VPN 客户端即可直接完成 **Cloudflare WARP 节点优选、多协议 WARP 直连、VPNGate 链式/直连** 以及 **Proton VPN 游客免邮箱注册 + 链式代理（WARP → Proton VPN）**。

- **项目主页**：https://github.com/xiaohang666999/Vegsh_Android
- **历史版本**：https://github.com/xiaohang666999/Vegsh_Android/releases

---

## 核心特性

### 1. 五种 WARP 传输协议（主页「传输协议」菜单切换）
- **WireGuard**：默认协议，使用 Curve25519 密钥与 Cloudflare WARP 3 字节 `reserved` 客户端标识。
- **AWG (AmneziaWG)**：面向 Cloudflare WARP 边缘兼容的混淆模式，每次握手前在同一 UDP 五元组上发送 QUIC 风格 CPS 协议特征伪装包（`I1`）及随机垃圾包（`Jc=3, Jmin=64, Jmax=128`），直接复用现有 WARP 账号与扫描节点。
- **AWG-QUIC**：在 AWG 基础上，把每次握手前的伪装包换成可被正常解密的 QUIC v1 Initial。包内是完整的浏览器 TLS ClientHello，域名为常见网站，不出现 WARP 或 Cloudflare 客户端名称。节点扫描与验证使用同样的伪装，账号和节点与 WireGuard、AWG 共用。
- **MASQUE**：基于 RFC 9484 CONNECT-IP（ECDSA P-256 客户端证书 + 边缘公钥校验），支持 **HTTP/3（QUIC）** 和 **HTTP/2（TCP/443）**。使用独立的 Cloudflare WARP 设备、节点缓存和选点设置。首次使用自动注册，凭据被拒绝时重新注册一次。
- **MASQUE 伪装**：账号、节点与 MASQUE 共用。HTTP/2 连接使用 Chrome 的 TLS 指纹，ClientHello 分成两条 TLS 记录发送；HTTP/3 与 HTTP/2 的 SNI 均为常见网站域名，不使用 `consumer-masque.cloudflareclient.com`。服务器身份仍由注册时取得的公钥校验，证书不符时重新拨号。
- 伪装降低按协议特征和域名识别的概率，不能绕过对 IP 地址或 UDP 的整体封锁。UDP 不可用时，选择 MASQUE 伪装并在节点页选「HTTP/2」。

### 2. 五种连接模式
- **WARP 直连**：自动注册 Cloudflare WARP 账号与密钥，按所选传输协议建立隧道。
- **链式代理（WARP → VPNGate）**：第 1 跳建立用户态 WARP（支持全部 WARP 传输协议）+ `gVisor netstack`，第 2 跳在隧道内部拨号连接 VPNGate OpenVPN 节点。
- **链式代理（WARP → Proton VPN 游客免费）**：第 1 跳建立 WARP `netstack`（支持全部 WARP 传输协议），第 2 跳在隧道内部运行 Proton VPN WireGuard 节点。
- **链式首跳自动切换**：两种链式模式中，WARP 节点握手无响应或隧道不通时，自动换下一个节点，首跳总时限 30 秒。所选节点排在最前，其余按延迟排序；MASQUE 只在节点页筛选范围内切换。全部失败才报错，主页显示实际使用的节点。
- **VPNGate 直连（OpenVPN）**：支持直接连接任意 VPNGate 公共中继节点。
- **VPNGate 直连（SSTP）**：连接同一批节点的 TCP 端口，隧道封装在 HTTPS 形式的 TLS 连接内，外部看不到 OpenVPN 握手特征。支持 MS-CHAPv2 与 PAP 认证，校验 `<主机名>.opengw.net` 证书和加密绑定。只提供 UDP 端口的节点不支持 SSTP。

### 3. Proton VPN 游客注册与嵌入式人机验证
- **免邮箱本地注册**：内置 Ed25519 → X25519 密钥派生、WireGuard 会话证书签发与到期自动续签，自动经由 WARP 通道向 Proton 官方接口注册游客账号并拉取免费节点。
- **嵌入式人机验证（Code 9001）**：遇到 Proton 要求人机验证时，自动启动本地 WARP HTTP/CONNECT 代理并结合 AndroidX WebKit `ProxyController` 在应用内弹出官方 `verify.proton.me` 验证弹窗，验证通过后自动续传令牌完成注册。

### 4. 出口连接
- **VPNGate**：家宽节点优先，并显示「家宽」标签。该标签根据运营者信息、反向 DNS 和运营商特征推断，不代表运营商认证。可按地区筛选；延迟测试后，同类节点按可用性和连通性测试延迟排序。
- **Proton VPN**：自动模式按 WARP 隧道内的地区延迟、区内节点负载依次升序选择。指定地区时仅在该地区内重试。
- **指定出口**：单个节点的「链式使用」按钮直接连接该节点，VPNGate 另有直连模式，默认 OpenVPN；主页已选 SSTP 时沿用 SSTP。

### 5. WARP 节点
- 未连接时启动应用，按上次的扫描范围快速刷新，自动选择本轮按延迟排序的第一项。连接中或已连接时再次打开应用，不自动刷新或重置选择。
- 刷新期间请求连接，首个可用节点出现后停止探测，底层扫描退出后立即连接，不用旧缓存代替本轮结果。启用连通性测试时，刷新先列出全部节点，再按列表顺序逐个测试连通性。等待可取消，扫描失败或停止且无新节点时不发起连接。
- 点击节点即可按当前协议直连。MASQUE 锁定 IP、端口和传输方式；同一地址的 H3 和 H2 分开显示。切换到链式模式后可继续使用所选首跳。仅 VPNGate 直连不依赖 WARP 节点。
- **MASQUE 扫描**：按设备配置及消费版 WARP 入口尝试 IPv4、IPv6 或双栈。可选自动、仅 HTTP/3、仅 HTTP/2。使用真实 CONNECT-IP 握手计时；开启连通性测试后，还会通过同一隧道验证网址并单独显示耗时。快速刷新优先常用端口；全量扫描扩展 QUIC 候选端口。
- **MASQUE 重连**：自动选点允许在所选范围内尝试其他端点和传输方式，WARP 直连固定节点时按原选择重连，链式模式先试固定节点再换其他端点，均不切换为 WireGuard。会话意外断开时尝试恢复，每分钟最多一次。实际地址与传输方式显示在主页。
- **MASQUE 出口操作**：已连接时，VPNGate 列表、延迟测试、Proton 注册、证书、列表和人机验证复用当前首跳。未连接时按 MASQUE 配置建立临时隧道，验证代理不可用时提示重试，不绕过隧道直连。第二跳协议：Proton 为 WireGuard，VPNGate 为 OpenVPN。
- **WireGuard / AWG 扫描**：快速刷新采用 32 路握手，全量扫描采用 40 路握手。已连接时手动扫描使用相同并发。快速刷新对每个地址最多尝试 3 个端口，优先复用本轮有响应的端口。全量扫描保留完整端口列表。握手成功的节点立即进入列表。扫描的短时验证隧道一次只收发单个数据包，与常驻 VPN 的收发配置相互独立。
- **连通性测试批次**：设置中开启后，节点刷新完毕才开始测试，同一时刻只有一个节点在测，从列表第一项往下进行。通过的节点连同连通性耗时排在列表上方，尚未测试的显示「测试中」，失败或超时的移动到列表最底部。点击任一 WARP 节点立即停止本轮测试，直到下一次刷新才重新开始；停止时已得到的结果保留并写入缓存。关闭开关则只刷新节点，不测试连通性。
- WireGuard / AWG 支持 IPv4、IPv6、双栈以及手动全量扫描，IPv4 范围包含全部 WARP 地址段。WARP 已连接时，手动扫描使用独立账号，Proton 和 VPNGate 刷新复用现有 WARP 隧道。
- 设置 → 连接与检测 → 连通性测试：开关控制刷新 WARP 节点后是否逐个测试连通性；测试网址始终可编辑，首页状态点也使用它。默认 `http://cp.cloudflare.com/generate_204`，可改为返回 HTTP 200 或 204 的 HTTP(S) 网址。点击「应用」立即保存；「重置」只把默认网址填回输入框。不要填写包含敏感信息的网址。已启动的批次使用开始时的地址，新扫描和延迟测试使用已应用的地址。
- 连接过程不执行连通性测试，直接使用所选节点或延迟最低的节点；链式模式的首跳只确认隧道可用。手动 VPNGate 延迟测试使用已保存的网址，不受开关影响。
- **首页状态点**：右上角圆点显示当前隧道的连通状态。绿色表示检测通过，红色表示连续两次检测失败或当前没有可用网络，灰色表示未连接或首次结果尚未返回。检测失败一次时立即复测，结果确定前保持原状态。域名解析依次询问隧道内的多个 DNS 服务器，丢失单个数据包不算失败。默认网址必须返回 204，自定义网址返回 2xx 或 3xx 即为连通。圆点不受「连通性测试」开关影响。仅首页可见时检测，间隔 5 秒、超时 5000 ms；切换 Wi-Fi 或移动网络、修改网址后立即重新检测，无需重连。
- 只有首页可见时每秒读取流量，其他页面或后台每 10 秒只检查内核运行状态。

### 6. 广告与跟踪拦截
- 设置 → 路由与保护 → 广告与跟踪拦截（默认关闭）。规则内置 [anti-AD](https://github.com/privacy-protection-tools/anti-AD) 域名列表，离线可用，可在「规则详情」中在线更新。
- 实现：开启后系统 DNS 指向虚拟解析器 `198.18.0.53` / `198.18.0.54`，内核对命中的域名（含子域名）直接返回 `0.0.0.0` / `::`，其余查询原样转发给该模式原有的 DNS 服务器。只处理 DNS 报文，不解密流量，没有后台轮询。局域网代理访问命中域名时同样拒绝。
- 生效时机：连接时开启则立即拦截；已连接后才打开开关需重新连接，关闭开关立即停止拦截。
- 限制：系统「专用 DNS」指定主机名、应用自带 DoH 时查询不经过本应用；与内容同域名投放的广告无法按域名拦截。

### 7. 按地区分流
- 设置 → 路由与保护 → 按地区分流（默认全部关闭）。所选国家/地区的网站和应用不经过 VPN，直接使用当前网络，其余流量仍走隧道。
- 数据按需下载，保存在应用私有目录：国家 IP 段来自 [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip)，域名分类来自 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)。VPN 已连接时经隧道下载，未连接或隧道失败时走当前网络；来源为 jsDelivr，失败时改用 GitHub；校验不通过时保留旧文件。广告规则更新走同一通道。「更新地理数据」更新全部已下载文件。
- 匹配顺序：能看到域名时按域名规则，否则按 IP 段。域名规则覆盖中国、俄罗斯、伊朗、土库曼斯坦，其他地区只按 IP。局域网地址不受影响；广告拦截优先于分流。
- 实现：命中的 TCP / UDP 连接交给第二个 gVisor 网络栈，用普通 socket 从当前网络发出（本应用不在自身 VPN 内）。命中域名的 DNS 查询发给当前网络的 DNS。局域网代理共享遵循相同规则。
- 生效时机：IP 规则对已连接的隧道立即生效；域名规则需要虚拟解析器，已连接且广告拦截也未开启时，重新连接后生效。关闭地区后，已建立的直连连接保持到结束。
- 限制：系统「专用 DNS」指定主机名、应用自带 DoH 时只能按 IP 分流；直连的域名查询对当前网络的 DNS 服务商可见；当前网络没有 IPv6 时，IPv6 目标仍走隧道。

### 8. 局域网代理共享、分应用代理与应用内更新
- **重新连接提示**：已连接时修改连接模式、传输协议、WARP 自动选点、MASQUE 节点筛选、VPNGate 直连节点、分应用规则，或打开需要虚拟解析器的广告拦截与地区域名规则，导航栏上方持续显示「设置已保存，重新连接 VPN 时生效」。提示独占一行，不遮挡页面内容；重新连接、断开或改回原值后消失。立即生效的选项不触发提示。
- **局域网代理共享（HTTP / SOCKS5）**：通过 `TunnelMux` 活动隧道复用器在单一端口同时提供 HTTP / HTTPS `CONNECT` 与 SOCKS5 代理，支持自定义端口并在已连接时热启停。
- **分应用代理（Per-App VPN）**：支持全局代理、白名单、黑名单三种模式，自动排除自身防止回环。
- **应用内更新**：首页与设置页支持检查 GitHub Releases 最新版本，在应用内下载 APK 并调起系统安装器。覆盖安装要求包名及签名一致。
- **不记录日志**：应用不写日志文件，也不向系统日志输出内容。Kotlin 层没有日志调用，未捕获异常不打印堆栈；Go 内核把 WireGuard、OpenVPN 内核的日志器设为静默，并在加载时把标准输出与标准错误重定向到 `/dev/null`。

---

## 系统架构

```text
Android App (Kotlin / Material 3)
  ├── UI Layer (连接 / WARP节点 / 出口连接 / 分应用 / 设置 / Proton 人机验证弹窗)
  ├── VegshVpnService (Android VpnService + Foreground Service + 非阻塞取消/状态轮询)
  └── NativeVpnCore (JNI Bridge)
         │
         ▼
libvegshcore.so (Go CGO Shared Library: arm64-v8a / armeabi-v7a)
  ├── engine.go           # WireGuard / AWG / MASQUE / OpenVPN / Proton 链式核心引擎
  ├── tunnel_mux.go       # 活动隧道 L3 四元组复用器与隧道内连通性探测
  ├── adblock.go          # 广告域名规则与 TUN 上的 DNS 过滤
  ├── georoute.go         # 按地区分流：GeoIP / GeoSite 规则与直连网络栈
  ├── download.go         # 经活动隧道下载规则文件
  ├── lan_proxy.go        # 局域网共享单端口混合 HTTP / SOCKS5 代理服务器
  ├── masque.go           # P-256 认证、H3 QUIC / H2 TCP CONNECT-IP 会话
  ├── masque_registration.go # Cloudflare WARP MASQUE 设备注册与端点解析
  ├── masque_scanner.go   # MASQUE 握手、连通性过滤与增量结果
  ├── masque_network.go   # 双栈网络栈、DNS、Android TUN 收发
  ├── masque_route.go     # 端点切换与会话绑定
  ├── warp_hop.go         # 链式首跳：WireGuard / AWG 节点逐个尝试与自动切换
  ├── packet_link.go      # 扫描与 MASQUE 共用的有界数据包队列
  ├── camouflage_tls.go   # MASQUE 伪装：浏览器 TLS 指纹、ClientHello 分段与公钥校验重拨
  ├── quic_decoy.go       # AWG-QUIC 伪装包：完整的 QUIC v1 Initial
  ├── sstp.go             # SSTP 隧道：TLS、PPP 协商与 IPv4 数据包收发
  ├── mschapv2.go         # SSTP 使用的 MS-CHAPv2 认证与会话密钥
  ├── reserved_bind.go    # WireGuard Reserved 字节注入 + AmneziaWG (AWG) CPS 伪装包与垃圾包混淆 Bind
  ├── proton.go           # Proton 游客注册、人机验证解析、本地 WARP 网页代理与 Proton 第二跳
  ├── proton_selection.go # WARP 隧道内的 Proton 地区延迟采样与区内低负载优选
  ├── connectivity.go     # 隧道内 HTTP(S) 连通性测试与网址解析
  ├── log_silence_android.go # 静默内核日志：丢弃日志条目并重定向标准流
  ├── vpngate_204.go      # VPNGate 延迟测试
  ├── vpngate_fetch.go    # 通过 WARP / 直连拉取与解析 VPNGate CSV 节点
  ├── warp_scanner.go     # WireGuard 握手探测、连通性过滤与增量进度
  ├── warp_verify.go      # 刷新后逐个节点的单节点连通性测试与取消
  ├── warp_probe.go       # 扫描专用 UDP 收发与端口调度
  ├── warp_probe_net.go   # 仅用于节点验证的短时网络栈
  ├── ovpn_parser.go      # .ovpn 配置解析器
  └── third_party/minivpn # 定制版纯 Go OpenVPN 内核（支持 P_DATA_V1/V2 协商、快速超时控制等）
```

---

## 从源码构建

### 环境要求
- **JDK**：17
- **Go**：1.25+
- **Android SDK**：API 34（`compileSdk = 34`, `targetSdk = 34`, `minSdk = 24`）
- **Android NDK**：r26+（用于交叉编译 CGO `.so` 动态库）
- **Gradle**：8.7+

### 1. 运行 Go 内核单元测试
```bash
(cd core && go test -v ./...)
```

### 2. 编译 Android 原生内核库 (`libvegshcore.so`)
```bash
export ANDROID_NDK_HOME=/path/to/android-sdk/ndk/26.3.11579264
bash core/build_android_libs.sh
```
编译产物将自动输出到：
- `app/src/main/jniLibs/arm64-v8a/libvegshcore.so`
- `app/src/main/jniLibs/armeabi-v7a/libvegshcore.so`

### 3. 构建 Android APK
在项目根目录的 `local.properties` 中设置 `sdk.dir`，或设置 `ANDROID_HOME`。先编译上述两种架构的原生库，再在项目根目录执行：

```bash
./gradlew :app:testStandardReleaseUnitTest
./gradlew :app:assembleStandardRelease
```

产品风味：
- `standard`：正式包名 `com.vegsh.vpn`。
- `coexist`：共存版，包名改为 `com.vegsh.vpn.test`，应用名带「测试版」，可与正式版同时安装；Java 包名与 JNI 符号仍为 `com.vegsh.vpn`，因此两种构建共用同一份原生库。

```bash
./gradlew :app:assembleCoexistRelease
```

设置页新增功能请遵循 [设置页开发规范](docs/SETTINGS_UI.md)。

要使用自己的签名，在根目录放置 `vegsh-release.jks`，通过环境变量 `VEGSH_STORE_PASSWORD`、`VEGSH_KEY_ALIAS`（默认 `vegsh`）和 `VEGSH_KEY_PASSWORD`（默认与仓库密码相同）传递签名参数。签名密钥不属于源码。未提供密钥时生成未签名 APK，可使用 Android SDK 的 `apksigner` 签名。

产物目录：`app/build/outputs/apk/<flavor>/release/`。

---

## 开源组件与致谢

本项目集成或参考了以下优秀开源项目与公共服务：
- [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT License)
- [anti-AD](https://github.com/privacy-protection-tools/anti-AD) 广告域名规则 (MIT License)
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 域名分类数据 (MIT License)
- [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) 国家 IP 段 (CC-BY-SA-4.0)。This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com
- [AmneziaWG (AWG)](https://github.com/amnezia-vpn/amneziawg-go) (MIT License)
- [quic-go](https://github.com/quic-go/quic-go) & [connect-ip-go](https://github.com/Diniboy1123/connect-ip-go) (MIT License)
- [ooni/minivpn](https://github.com/ooni/minivpn) (GPL-3.0 License)
- [gVisor netstack](https://github.com/google/gvisor) (Apache-2.0 License)
- [uTLS](https://github.com/refraction-networking/utls) (BSD-3-Clause License)
- [OkHttp](https://github.com/square/okhttp) & [Gson](https://github.com/google/gson) (Apache-2.0 License)
- [AndroidX / AndroidX WebKit](https://developer.android.com/jetpack/androidx) & [Material Components for Android](https://github.com/material-components/material-components-android) (Apache-2.0 License)
- [VPN Gate Academic Experiment Project (University of Tsukuba)](https://www.vpngate.net)
- [Cloudflare WARP](https://one.one.one.one)
- [Proton VPN](https://protonvpn.com)

---

## 免责声明

> ⚠️ **使用本项目前，请务必完整阅读并理解以下全部条款。下载、编译、安装或使用本项目（包括其源码、APK 及衍生版本），即视为您已阅读、理解并同意本免责声明的全部内容。若您不同意本声明的任何条款，请立即停止使用并删除本项目。**

### 1. 仅供学习与研究使用

本项目（Vegsh）仅供个人学习、研究、交流和技术验证使用，不构成任何形式的商业服务、产品保证或专业建议。项目作者不鼓励、不支持任何违法、违规或违反第三方服务条款的使用行为。

### 2. 合法合规使用

- 您必须确保在**您所在国家/地区法律法规、当地网络管理规定以及您所接入网络的运营商/组织政策允许**的前提下使用本项目。
- 在某些国家和地区，未经许可使用 VPN、代理或跨境网络工具可能受到法律限制或禁止。**使用本项目所产生的一切法律后果，由使用者自行承担，项目作者不承担任何责任。**
- 您不得利用本项目从事任何违法活动，包括但不限于：侵犯他人隐私、窃取数据、网络攻击、传播恶意软件、诈骗、侵权、绕过合法网络监管以从事违法活动等。
- 如您位于受限制地区或不确定自己的使用是否合法，请先咨询当地法律专业人士。

### 3. 第三方服务与商标声明

- 本项目集成了或调用了 Cloudflare WARP、VPNGate（University of Tsukuba）、Proton VPN、WireGuard、OpenVPN 等第三方服务与开源组件。**本项目与 Cloudflare、Proton、University of Tsukuba 及其他第三方服务提供方之间不存在任何隶属、授权、赞助、合作或背书关系。**
- 所有第三方名称、商标、服务标识均归其各自权利方所有。本项目仅以技术兼容方式调用其公开接口/协议，不拥有、不控制、不运营任何第三方服务器、节点或服务。
- 第三方服务的可用性、稳定性、政策、价格、免费额度、节点列表及接口均可能随时变更、限制或终止，项目作者对此不作任何保证。

### 4. 账号注册与服务条款风险

- 本项目包含自动注册 Cloudflare WARP 账号、自动注册 Proton VPN 游客账号等功能。此类自动化注册、密钥生成、节点优选及链式代理行为，**可能违反相关服务提供方的服务条款（ToS）、使用政策或反滥用规则**。
- 因此，使用过程中可能出现账号被封禁、服务被限制、IP 被屏蔽、接口被关闭、验证流程变更导致功能失效等情况，**相关风险由使用者自行承担**。
- 请勿使用本项目批量注册账号、滥用免费额度、绕过人机验证或进行任何自动化滥用行为。遇到人机验证时，请由您本人手动完成。

### 5. 网络、隐私与安全风险提示

- 使用 VPN/代理意味着您的网络流量将经由第三方节点（WARP 边缘节点、VPNGate 中继节点、Proton VPN 节点等）转发。**项目作者无法控制第三方节点的日志记录、流量处理、速度、稳定性与安全性**，也无法保证您的流量不被记录、分析或干扰。
- 免费公共节点（尤其 VPNGate 公共中继）的安全性、速度和隐私保护水平不可控，**切勿通过本项目传输密码、支付信息、个人身份信息等敏感数据**，或访问您不信任的网站/服务。
- 本项目不收集、不上传、不存储您的个人数据至作者服务器（除为实现功能所必需的、经您主动触发的第三方接口请求外），但**网络传输本身存在被监听、劫持、篡改的风险**，请使用者自行评估并采取额外安全措施（如 HTTPS、端到端加密、双重验证等）。
- 本项目不保证任何节点在任何时间、任何地区的可用性、速度或连通性。

### 6. 不提供保证与责任限制

- 本项目按「**现状（AS IS）**」提供，不附带任何明示或默示的保证，包括但不限于对适销性、特定用途适用性、不侵权性的保证。
- 在任何情况下，项目作者、贡献者、维护者均不对因使用或无法使用本项目（包括但不限于数据丢失、设备损坏、网络中断、账号封禁、法律纠纷、经济损失、间接或后果性损失）而产生的任何直接或间接损失承担责任。
- 您对自己的设备、数据、网络环境及使用行为负责，建议使用前自行备份重要数据。

### 7. 开源许可

- 本项目源代码遵循 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源协议发布（详见仓库根目录 `LICENSE` 文件），其中集成的第三方组件遵循其各自的开源许可（如 MIT、Apache-2.0、GPL-3.0、BSD 等，详见上文「开源组件与致谢」）。
- 您对本项目的修改、分发与使用应遵守 GPL-3.0 及相关开源许可的条款。

### 8. 其他

- 本免责声明可能随项目更新而修订，修订后将在 README 中同步更新。继续使用即视为接受修订后的版本。
- 本项目不对任何因第三方服务变更、政策调整或法律环境变化导致的功能失效承担责任。
- 如您是未成年人，请在监护人指导下使用，并遵守当地法律法规及学校/组织网络规定。

**再次提醒：请合法、合规、理性使用本项目。您对自己的使用行为负全部责任。**

---

### Disclaimer (English)

> This project is provided for educational and research purposes only. By downloading, building, installing, or using this project, you acknowledge that you have read and agree to this disclaimer. You are solely responsible for ensuring your use complies with all applicable local laws, regulations, and the Terms of Service of any third-party providers (Cloudflare, Proton VPN, VPNGate, etc.). This project is not affiliated with, endorsed by, or sponsored by any third-party service provider. Automated account registration and proxy chaining may violate third-party Terms of Service and may result in account suspension or service termination. Traffic routed through third-party nodes is subject to those providers' logging and privacy policies, which the author cannot control. This software is provided "AS IS" without warranty of any kind. The author shall not be liable for any damages arising from its use. Use at your own risk.

