# Vegsh

**Vegsh** 是一款基于 Android 平台的自包含多协议 VPN 客户端（当前版本 `v1.2.0`，包名 `com.vegsh.vpn`），内置纯 Go 实现的 **WireGuard (`wireguard-go`) + OpenVPN (`minivpn`) + `gVisor netstack`** 链式代理内核，无需依赖外部 VPN 客户端即可直接完成 **Cloudflare WARP 节点优选、WARP 直连、VPNGate 链式/直连** 以及 **Proton VPN 游客免邮箱注册 + 双重 WireGuard 链式代理（WARP → Proton VPN）**。

- **项目主页**：https://github.com/xiaohang666999/Vegsh_Android
- **Release 下载**：https://github.com/xiaohang666999/Vegsh_Android/releases

---

## 核心特性

### 1. 四种连接模式
- **WARP 直连（WireGuard）**：自动注册 Cloudflare WARP 账号与密钥，支持 WireGuard Reserved 3 字节客户端标识注入，直接走优选边缘节点。
- **链式代理（WARP → VPNGate）**：第 1 跳建立用户态 WireGuard（WARP）+ `gVisor netstack`，第 2 跳在 WARP 隧道内部拨号连接 VPNGate OpenVPN 节点，隐藏真实入口并绕过本地网络干扰。
- **链式代理（WARP → Proton VPN 游客免费）**：第 1 跳建立 WARP `netstack`，第 2 跳通过用户态 UDP 绑定在 WARP 隧道内运行第二层 WireGuard 连接 Proton VPN 免费节点（双重 WireGuard 隧道）。
- **VPNGate 直连（OpenVPN）**：支持直接连接任意 VPNGate 公共中继节点。

### 2. Proton VPN 游客注册与嵌入式人机验证
- **免邮箱本地注册**：内置 Ed25519 → X25519 密钥派生、WireGuard 会话证书签发与到期自动续签，自动经由 WARP 通道向 Proton 官方接口注册游客账号并拉取免费节点。
- **嵌入式人机验证（Code 9001）**：遇到 Proton 要求人机验证时，自动启动本地 WARP HTTP/CONNECT 代理并结合 AndroidX WebKit `ProxyController` 在应用内弹出官方 `verify.proton.me` 验证弹窗，验证通过后自动续传令牌完成注册。

### 3. 统一的「出口连接」页（VPNGate + Proton VPN）
- **分区折叠设计**：VPNGate 与 Proton VPN 各自拥有独立操作大框，默认折叠保持界面整洁；点击 **「刷新」** 后自动展开节点列表，支持按国家/地区筛选。
- **HTTPS Google 204 并发测速**：VPNGate 支持 20 并发执行真实 OpenVPN 握手 + `https://www.google.com/generate_204` 探测，通过节点按 RTT 自动置顶。
- **一键链式使用**：点击任意 VPNGate 或 Proton 节点的 **「链式使用」** 即可自动跳转首页并立即启动/无缝切换链式隧道。

### 4. Cloudflare WARP 双栈优选扫描
- 内置真实 WireGuard Noise `IKpsk2` 握手包探测扫描器（IPv4 + IPv6 双栈），自动对 Cloudflare WARP 边缘网段进行并发测速与单 IP 唯一可用端口去重，支持自动最低延迟或手动选定节点。

### 5. 分应用代理与应用内更新
- **分应用代理（Per-App VPN）**：支持全局代理、白名单、黑名单三种模式，自动排除自身防止回环。
- **应用内更新**：首页与关于页支持检查 GitHub Releases 最新版本，在应用内直接下载 APK 并调起系统安装器完成覆盖更新。

---

## 系统架构

```text
Android App (Kotlin / Material 3)
  ├── UI Layer (连接 / WARP节点 / 出口连接 / 分应用 / 关于 / Proton 人机验证弹窗)
  ├── VegshVpnService (Android VpnService + Foreground Service + 非阻塞取消/状态轮询)
  └── NativeVpnCore (JNI Bridge)
         │
         ▼
libvegshcore.so (Go CGO Shared Library: arm64-v8a / armeabi-v7a)
  ├── engine.go           # WireGuard / OpenVPN / Proton 双重链式核心引擎
  ├── proton.go           # Proton 游客注册、人机验证解析、本地 WARP 网页代理与双重 WG 链路
  ├── vpngate_204.go      # 基于 netstack 的 HTTPS Google 204 探测与 20 并发测试器
  ├── vpngate_fetch.go    # 通过 WARP / 直连拉取与解析 VPNGate CSV 节点
  ├── warp_scanner.go     # WireGuard 握手探测与 WARP 节点双栈优选扫描
  ├── ovpn_parser.go      # .ovpn 配置解析器
  ├── reserved_bind.go    # WireGuard UDP Reserved 字节注入 Bind
  └── third_party/minivpn # 定制版纯 Go OpenVPN 内核（支持 P_DATA_V1/V2 协商、快速超时控制等）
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
在项目根目录配置 `local.properties`（指定 `sdk.dir`）：
```bash
# Debug 包
gradle assembleDebug

# Release 包（需在项目根目录放置 vegsh-release.jks）
gradle assembleRelease
```
构建完成的 APK 位于 `app/build/outputs/apk/release/app-release.apk`。

---

## 开源组件与致谢

本项目集成或参考了以下优秀开源项目与公共服务：
- [wireguard-go](https://git.zx2c4.com/wireguard-go) (MIT License)
- [ooni/minivpn](https://github.com/ooni/minivpn) (GPL-3.0 License)
- [gVisor netstack](https://github.com/google/gvisor) (Apache-2.0 License)
- [uTLS](https://github.com/refraction-networking/utls) (BSD-3-Clause License)
- [OkHttp](https://github.com/square/okhttp) & [Gson](https://github.com/google/gson) (Apache-2.0 License)
- [AndroidX / AndroidX WebKit](https://developer.android.com/jetpack/androidx) & [Material Components for Android](https://github.com/material-components/material-components-android) (Apache-2.0 License)
- [VPN Gate Academic Experiment Project (University of Tsukuba)](https://www.vpngate.net)
- [Cloudflare WARP](https://one.one.one.one)
- [Proton VPN](https://protonvpn.com)
