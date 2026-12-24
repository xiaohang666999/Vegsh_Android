package com.vegsh.vpn.data

object OpenSourceRegistry {
    val items: List<OpenSourceItem> = listOf(
        OpenSourceItem(
            name = "wireguard-go & AmneziaWG (AWG)",
            role = "内置 WireGuard / AmneziaWG（CPS 协议特征伪装 + 握手垃圾包混淆）用户态 VPN 核心",
            license = "MIT License",
            url = "https://git.zx2c4.com/wireguard-go"
        ),
        OpenSourceItem(
            name = "quic-go & connect-ip-go (MASQUE / RFC 9484)",
            role = "内置 Cloudflare WARP MASQUE（HTTP/3 QUIC 与 HTTP/2 TCP CONNECT-IP）传输协议实现",
            license = "MIT License",
            url = "https://github.com/quic-go/quic-go"
        ),
        OpenSourceItem(
            name = "ooni/minivpn",
            role = "内置纯 Go OpenVPN 客户端内核（用于 VPNGate 节点及链式代理第 2 跳，含中间证书链验证适配）",
            license = "GPL-3.0 License",
            url = "https://github.com/ooni/minivpn"
        ),
        OpenSourceItem(
            name = "gVisor netstack",
            role = "Google 用户态 TCP/IP 网络协议栈（用于 WireGuard 内部拨号链式代理）",
            license = "Apache-2.0 License",
            url = "https://github.com/google/gvisor"
        ),
        OpenSourceItem(
            name = "v2fly/domain-list-community",
            role = "按地区分流使用的域名分类数据（按需下载）",
            license = "MIT License",
            url = "https://github.com/v2fly/domain-list-community"
        ),
        OpenSourceItem(
            name = "Loyalsoldier/geoip",
            role = "按地区分流使用的国家 IP 地址段（按需下载）；包含 MaxMind（https://www.maxmind.com）提供的 GeoLite2 数据",
            license = "CC-BY-SA-4.0",
            url = "https://github.com/Loyalsoldier/geoip"
        ),
        OpenSourceItem(
            name = "uTLS (refraction-networking/utls)",
            role = "OpenVPN、MASQUE 伪装与 SSTP 的浏览器指纹 TLS 握手实现",
            license = "BSD-3-Clause License",
            url = "https://github.com/refraction-networking/utls"
        ),
        OpenSourceItem(
            name = "Go Standard Library & golang.org/x/{crypto,net,sys}",
            role = "Curve25519 / BLAKE2s / ChaCha20-Poly1305 密码学原语、WireGuard 握手探测与系统调用",
            license = "BSD-3-Clause License",
            url = "https://go.dev"
        ),
        OpenSourceItem(
            name = "Kotlin & Kotlinx Coroutines",
            role = "Android 客户端主语言与异步并发协程框架",
            license = "Apache-2.0 License",
            url = "https://github.com/Kotlin/kotlinx.coroutines"
        ),
        OpenSourceItem(
            name = "AndroidX (Core, AppCompat, Lifecycle, RecyclerView, ConstraintLayout)",
            role = "Android Jetpack 官方基础组件库",
            license = "Apache-2.0 License",
            url = "https://developer.android.com/jetpack/androidx"
        ),
        OpenSourceItem(
            name = "Material Components for Android",
            role = "Material Design 3 界面组件与主题系统",
            license = "Apache-2.0 License",
            url = "https://github.com/material-components/material-components-android"
        ),
        OpenSourceItem(
            name = "OkHttp",
            role = "Cloudflare WARP 官方注册接口与 VPNGate 节点接口 HTTP 客户端",
            license = "Apache-2.0 License",
            url = "https://github.com/square/okhttp"
        ),
        OpenSourceItem(
            name = "Google Gson",
            role = "JSON 数据解析与本地配置持久化序列化",
            license = "Apache-2.0 License",
            url = "https://github.com/google/gson"
        ),
        OpenSourceItem(
            name = "anti-AD",
            role = "内置广告与跟踪域名规则（用于 DNS 层广告拦截）",
            license = "MIT License",
            url = "https://github.com/privacy-protection-tools/anti-AD"
        ),
        OpenSourceItem(
            name = "VPN Gate Academic Experiment Project (University of Tsukuba)",
            role = "公共免费 VPN 中继节点列表数据源（含日本家庭宽带志愿节点）",
            license = "Academic / Public Service",
            url = "https://www.vpngate.net"
        ),
        OpenSourceItem(
            name = "Cloudflare WARP Client API",
            role = "官方设备注册、WireGuard 密钥绑定与边缘接入点服务",
            license = "Cloudflare Terms of Service",
            url = "https://one.one.one.one"
        )
    )
}
