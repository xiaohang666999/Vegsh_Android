# vegsh

**vegsh** 是一款基于 Android 平台的自包含多协议 VPN 客户端（版本号 `1.0`，包名 `com.vegsh.vpn`），内置纯 Go 实现的 **WireGuard (`wireguard-go`) + OpenVPN (`minivpn`) + `gVisor netstack`** 链式代理内核，无需依赖外部 VPN 客户端即可直接完成 **Cloudflare WARP 节点优选、WARP 直连、VPNGate 直连** 以及 **WARP → VPNGate 链式代理**。

- **项目主页**：https://github.com/xiaohang666999/Vegsh_Android
- **Release 下载**：https://github.com/xiaohang666999/Vegsh_Android/releases

---

## 核心特性

### 1. 三种连接模式
- **WARP 直连（WireGuard）**：自动注册 Cloudflare WARP 账号与密钥，支持 WireGuard Reserved 3 字节客户端标识注入，直接走优选边缘节点。
- **链式代理（WARP → VPNGate）**：第 1 跳建立用户态 WireGuard（WARP）+ `gVisor netstack`，第 2 跳在 WARP 隧道内部拨号连接 VPNGate OpenVPN 节点，彻底隐藏真实入口并绕过本地网络对 VPNGate 的干扰。
- **VPNGate 直连（OpenVPN）**：支持直接连接任意 VPNGate 公共中继节点。

### 2. 链式代理 Google 204 自动验证与故障切换
- 链式连接建立第 2 跳 OpenVPN 隧道后，内核在 **Go 用户态网络栈（`netstack`）** 中通过该隧道真实发起 `http://www.gstatic.com/generate_204` 请求验证连通性。
- 若握手失败或 Google 204 探测超时，内核**自动按顺序切换至下一个候选节点**（优先当前选中节点 → 同国家/地区已通过 204 的低延迟节点 → 其他已通过 204 的节点 → 其余节点），直至验证返回 `HTTP 204`。
- 验证通过后直接复用已建好的 OpenVPN 隧道绑定 Android 系统 VPN TUN，无需二次握手；连接过程中可随时点击取消立即中断。

### 3. VPNGate 节点管理与 20 并发 Google 204 延迟测试
- **默认展示全部节点**：拉取全球 VPNGate 节点列表（优先通过当前活跃或临时 WARP 隧道拉取，规避本地 DNS 污染与屏蔽）。
- **按国家/地区动态筛选**：刷新后自动按国家/地区生成横向筛选标签（如 `全部`、`日本`、`韩国`、`美国`、`中国台湾`、`新加坡` 等），实时显示节点总数与 204 可用数。
- **20 并发延迟测试**：点击「延迟测试」即可通过 WARP 隧道以 20 个并发 worker 对当前筛选范围内的节点执行真实 OpenVPN 握手 + Google 204 探测，实时显示进度条与 `204 · XXXms` 标签，并将**通过 Google 204 的节点按 RTT 升序自动置顶**。

### 4. Cloudflare WARP 双栈优选扫描
- 内置真实 WireGuard Noise `IKpsk2` 握手包探测扫描器（IPv4 + IPv6 双栈），自动对 Cloudflare WARP 边缘网段进行并发测速与单 IP 唯一可用端口去重。
- 支持自动选择最低延迟节点或手动指定节点。

### 5. 分应用代理（Per-App VPN）
- 支持全局代理、白名单（仅所选应用走 VPN）、黑名单（所选应用绕过 VPN）三种模式，自动排除自身防止回环。

---

## 系统架构

```text
Android App (Kotlin / Material 3)
  ├── UI Layer (Home / WARP 节点 / VPNGate 节点 / 分应用代理 / 关于)
  ├── VegshVpnService (Android VpnService + Foreground Service + 非阻塞取消/状态轮询)
  └── NativeVpnCore (JNI Bridge)
         │
         ▼
libvegshcore.so (Go CGO Shared Library: arm64-v8a / armeabi-v7a)
  ├── engine.go           # WireGuard / OpenVPN / 链式自动 Failover 核心引擎
  ├── vpngate_204.go      # 基于 netstack 的用户态 Google 204 探测与 20 并发测试器
  ├── vpngate_fetch.go    # 通过 WARP / 直连拉取与解析 VPNGate CSV 节点
  ├── warp_scanner.go     # WireGuard 握手探测与 WARP 节点双栈优选扫描
  ├── ovpn_parser.go      # .ovpn 配置解析器
  ├── reserved_bind.go    # WireGuard UDP Reserved 字节注入 Bind
  └── third_party/minivpn # 定制版纯 Go OpenVPN 内核（支持 P_DATA_V1/V2 协商、快速超时控制等）
```

### 内核关键定制说明
- **SoftEther / VPNGate `P_DATA_V1` 协议兼容**：针对上游 `minivpn` 固定发送 `P_DATA_V2` + 3 字节 PeerID 导致 SoftEther/VPNGate 服务端静默丢弃上行数据包的问题，扩展了 `TunnelInfo.HasPeerID` 状态跟踪——仅当服务端明确下发 `peer-id` 时使用 `P_DATA_V2`，否则自动使用标准 `P_DATA_V1`。
- **异步写切片安全拷贝**：`minivpn` 的 `TUN.Write` 通过通道异步发送报文切片，内核在 `AttachTunToOpenVPN` 与 `probeOpenVPNGoogle204` 中均对上行包做独立拷贝，避免缓冲区复用引起的数据竞态。

---

## 目录结构

```text
vegsh/
├── README.md                         # 项目说明文档
├── build.gradle.kts                  # 顶层 Gradle 配置
├── settings.gradle.kts               # Gradle 模块配置
├── gradle.properties                 # JVM 与 AndroidX 构建参数
├── app/                              # Android 客户端模块 (Kotlin)
│   ├── build.gradle.kts              # 应用构建配置（versionName="1.0", minSdk=24, targetSdk=34）
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── java/com/vegsh/vpn/
│       │   ├── core/NativeVpnCore.kt # JNI 接口与 JSON 封装
│       │   ├── data/                 # 数据模型、偏好存储、WARP/VPNGate 仓库与开源清单
│       │   ├── ui/                   # 首页、WARP、VPNGate、分应用、关于页面
│       │   └── vpn/                  # VegshVpnService 与运行时状态流
│       └── res/                      # Material 3 布局、主题、图标与颜色资源
└── core/                             # Go 原生 VPN 内核模块
    ├── go.mod / go.sum               # Go 依赖定义（wireguard-go, gVisor, utls 等）
    ├── build_android_libs.sh         # arm64-v8a & armeabi-v7a 交叉编译脚本
    ├── engine.go                     # 核心引擎与链式代理自动 Failover
    ├── vpngate_204.go                # Google 204 探测与 20 并发测速引擎
    ├── vpngate_fetch.go              # VPNGate 节点拉取与解析
    ├── warp_scanner.go               # WARP 双栈扫描器
    ├── ovpn_parser.go                # OpenVPN 配置解析
    ├── reserved_bind.go              # WireGuard Reserved 字节注入
    ├── jni_bridge.go / jni_glue.c    # CGO / JNI 桥接层
    ├── core_test.go                  # Go 单元测试
    └── third_party/minivpn/          # 定制 OpenVPN 客户端源码
```

---

## 从源码构建

### 环境要求
- **JDK**：17
- **Go**：1.24+
- **Android SDK**：API 34（`compileSdk = 34`, `targetSdk = 34`, `minSdk = 24`）
- **Android NDK**：r26+（用于交叉编译 CGO `.so` 动态库）
- **Gradle**：8.7+

### 1. 运行 Go 内核单元测试
```bash
cd core
go test -v ./...
```

### 2. 编译 Android 原生内核库 (`libvegshcore.so`)
```bash
export ANDROID_NDK_HOME=/path/to/android-sdk/ndk/26.3.11579264
cd core
bash build_android_libs.sh
```
编译产物将自动输出到：
- `app/src/main/jniLibs/arm64-v8a/libvegshcore.so`
- `app/src/main/jniLibs/armeabi-v7a/libvegshcore.so`

### 3. 构建 Android APK
在项目根目录配置 `local.properties`（指定 `sdk.dir`）以及签名密钥（如使用 Release 构建，请将签名文件配置在 `app/build.gradle.kts` 中）：
```bash
# Debug 包
gradle assembleDebug

# Release 包
gradle assembleRelease
```
构建完成的 APK 位于 `app/build/outputs/apk/release/app-release.apk`。

---

## 使用建议
1. 首次打开后，可在 **WARP 节点** 页扫描获取本机网络下低延迟的 Cloudflare WARP 边缘端点。
2. 切换到 **VPNGate** 页刷新全球节点列表，可点击顶部的**国家/地区标签**筛选目标地区，并点击 **「延迟测试」** 并发筛选出已通过 Google 204 验证的低延迟可用节点。
3. 选择目标节点点击 **「链式使用」**（或 **「直连」**），返回首页一键连接；链式模式下如遇单个节点波动超时，内核会自动切换至下一个可用节点。

---

## 开源组件与致谢

本项目集成或参考了以下优秀开源项目与公共服务：
- [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT License)
- [ooni/minivpn](https://github.com/ooni/minivpn) (GPL-3.0 License)
- [gVisor netstack](https://github.com/google/gvisor) (Apache-2.0 License)
- [uTLS](https://github.com/refraction-networking/utls) (BSD-3-Clause License)
- [OkHttp](https://github.com/square/okhttp) & [Gson](https://github.com/google/gson) (Apache-2.0 License)
- [AndroidX](https://developer.android.com/jetpack/androidx) & [Material Components for Android](https://github.com/material-components/material-components-android) (Apache-2.0 License)
- [VPN Gate Academic Experiment Project (University of Tsukuba)](https://www.vpngate.net)
- [Cloudflare WARP](https://one.one.one.one)
