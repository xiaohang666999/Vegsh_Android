package com.vegsh.vpn.data

import com.google.gson.annotations.SerializedName

data class WarpAccount(
    val deviceId: String = "",
    val token: String = "",
    val privateKey: String = "",
    val publicKey: String = "",
    val peerPublicKey: String = DEFAULT_WARP_PEER_PUBKEY,
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val clientId: String = "",
    val reserved: List<Int> = listOf(0, 0, 0),
    val registeredAt: Long = 0L
) {
    val isValid: Boolean
        get() = deviceId.isNotBlank() && privateKey.isNotBlank() && peerPublicKey.isNotBlank()

    companion object {
        const val DEFAULT_WARP_PEER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    }
}

data class WarpEndpoint(
    val ip: String = "",
    val port: Int = 2408,
    val rttMs: Long = 9999L,
    val googleRttMs: Long = 0L,
    val transport: String = ""
) {
    val isMasque: Boolean get() = transport == MASQUE_H3 || transport == MASQUE_H2
    val nodeKey: String get() = if (isMasque) "$transport|$address" else ip
    val displayName: String get() = if (isMasque) "$address · $transport" else address
    val isIPv6: Boolean get() = ip.contains(":")
    val address: String get() = if (isIPv6) "[$ip]:$port" else "$ip:$port"
}

data class WarpScanRequest(
    val privateKey: String,
    val peerPublicKey: String,
    val addressV4: String = "172.16.0.2",
    val reserved: List<Int>,
    val cidrs: List<String> = emptyList(),
    val scope: String = "all",
    val ports: List<Int> = emptyList(),
    val fastPorts: Boolean = true,
    val verifyGoogle: Boolean = true,
    val verifyConcurrency: Int = 12,
    val verifyTimeoutMs: Int = 3800,
    val concurrency: Int = 32,
    val timeoutMs: Int = 1150,
    val maxIps: Int = 0,
    val scanId: Long = 0L,
    val masqueConfig: MasqueNativeConfig? = null,
    val connectivityUrl: String = DEFAULT_CONNECTIVITY_URL,
    val awgEnabled: Boolean = false,
    val awgQuic: Boolean = false
)

data class WarpScanProgress(
    val scanning: Boolean = false,
    val scanned: Long = 0L,
    val total: Long = 0L,
    val found: Long = 0L,
    val handshakeFound: Long = 0L,
    val googleFailed: Long = 0L,
    val phase: String = "",
    val nodes: List<WarpEndpoint>? = emptyList(),
    val revision: Long = 0L,
    val error: String = "",
    override val authRejected: Boolean = false
) : MasqueResult

/** One node of the connectivity pass that follows a WARP node refresh. */
data class WarpVerifyRequest(
    val verifyId: Long,
    val privateKey: String,
    val peerPublicKey: String,
    val addressV4: String = "172.16.0.2",
    val reserved: List<Int> = emptyList(),
    val awgEnabled: Boolean = false,
    val awgQuic: Boolean = false,
    val fastPorts: Boolean = true,
    val timeoutMs: Int = WARP_VERIFY_TIMEOUT_MS,
    val connectivityUrl: String = DEFAULT_CONNECTIVITY_URL,
    val node: WarpEndpoint
)

/** Result of testing one node, with the latency of the HTTP check in [rttMs]. */
data class WarpVerifyResponse(
    val ok: Boolean = false,
    val rttMs: Long = -1L,
    val canceled: Boolean = false,
    val error: String = ""
)

data class WireGuardNativeConfig(
    val privateKey: String,
    val peerPublicKey: String,
    val endpoint: String,
    val addressV4: String,
    val addressV6: String,
    val reserved: List<Int>,
    val mtu: Int = 1280,
    val awgEnabled: Boolean = false,
    val awgQuic: Boolean = false,
    val awgJc: Int = 4,
    val awgJmin: Int = 40,
    val awgJmax: Int = 120,
    val awgI1: String = "",
    // Tried in order when a chain cannot open its first hop through endpoint.
    val alternatives: List<String> = emptyList()
)

data class EngineStats(
    val running: Boolean = false,
    val connecting: Boolean = false,
    val mode: String = "idle",
    val phase: String = "",
    val endpoint: String = "",
    val exitNode: String = "",
    @SerializedName("assignedIp")
    val assignedIp: String = "",
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val lastError: String = "",
    /** DNS requests refused by ad blocking on this connection. */
    val adBlocked: Long = 0L
)

data class VpnGateNode(
    val hostName: String = "",
    val ip: String = "",
    val score: Long = 0L,
    val ping: Int = -1,
    val speedBps: Long = 0L,
    val countryLong: String = "",
    val countryShort: String = "",
    val sessions: Int = 0,
    val uptimeSec: Long = 0L,
    val operator: String = "",
    val ovpnBase64: String = "",
    val ovpnDecoded: String = "",
    val remoteHost: String = "",
    val remotePort: Int = 0,
    val protocol: String = "TCP",
    val rdns: String = "",
    val ispLabel: String = "",
    val isJapanResidential: Boolean = false,
    val isResidential: Boolean = false,
    val liveRttMs: Long = -1L,
    val google204Ms: Long = -1L,
    val google204Tested: Boolean = false
) {
    val speedMbps: Double get() = speedBps / 1_000_000.0
    val displayEndpoint: String get() = "${remoteHost.ifBlank { ip }}:$remotePort"
    val nodeKey: String get() = "$ip:$remotePort"
    val passedGoogle204: Boolean get() = google204Ms > 0L
    val isHomeBroadband: Boolean
        get() = isResidential || isJapanResidential ||
            ispLabel.contains("家宽") || ispLabel.contains("家庭宽带") ||
            ispLabel.contains("光宽带") || ispLabel.contains("住宅宽带")
}

/** A download made by the native core; [noTunnel] means there is no connected VPN. */
data class TunnelDownload(
    val noTunnel: Boolean = false,
    val status: Int = 0,
    val error: String? = null
)

data class ActivePingResponse(
    val ok: Boolean = false,
    val rttMs: Long = -1L,
    val error: String = ""
)

data class ChainVpnGateCandidate(
    val hostName: String = "",
    val ip: String = "",
    val remoteHost: String = "",
    val remotePort: Int = 0,
    val ispLabel: String = "",
    val countryLong: String = "",
    val ovpnDecoded: String = ""
)

data class ChainConnectRequest(
    val warpConfig: WireGuardNativeConfig? = null,
    val useMasque: Boolean = false,
    val masqueConfig: MasqueNativeConfig? = null,
    val candidates: List<ChainVpnGateCandidate>,
    val pingTimeoutMs: Int = 5000,
    val skipConnectivity: Boolean = true
)

data class ChainConnectResponse(
    val ok: Boolean = false,
    val assignedIp: String = "",
    val selectedIndex: Int = -1,
    val selectedIp: String = "",
    val selectedPort: Int = 0,
    val selectedLabel: String = "",
    val google204Ms: Long = -1L,
    val triedCount: Int = 0,
    val error: String = "",
    val warpEndpoint: String = "",
    val masque: MasqueConnection? = null,
    override val authRejected: Boolean = false
) : MasqueResult

data class VpnGateTestTarget(
    val key: String = "",
    val hostName: String = "",
    val ip: String = "",
    val remotePort: Int = 0,
    val ovpnDecoded: String = ""
)

data class VpnGateTestRequest(
    val masqueConfig: MasqueNativeConfig? = null,
    val useWarp: Boolean = true,
    val preferActiveTunnel: Boolean = true,
    val warpConfig: WireGuardNativeConfig? = null,
    val nodes: List<VpnGateTestTarget> = emptyList(),
    val concurrency: Int = 20,
    val timeoutMs: Int = 10000,
    val connectivityUrl: String = DEFAULT_CONNECTIVITY_URL
)

data class VpnGate204Result(
    val key: String = "",
    val rttMs: Long = -1L,
    val error: String = ""
)

data class VpnGateTestProgress(
    val testing: Boolean = false,
    val tested: Int = 0,
    val total: Int = 0,
    val passed: Int = 0,
    val phase: String = "",
    val routeDesc: String = "",
    val error: String = "",
    val results: List<VpnGate204Result>? = emptyList(),
    override val authRejected: Boolean = false
) : MasqueResult

data class VpnGateFetchRequest(
    val masqueConfig: MasqueNativeConfig? = null,
    val useWarp: Boolean = true,
    val preferActiveTunnel: Boolean = true,
    val warpConfig: WireGuardNativeConfig? = null,
    val probeJpNodes: Boolean = true,
    val timeoutSec: Int = 45
)

data class VpnGateFetchResponse(
    val nodes: List<VpnGateNode>? = emptyList(),
    val viaWarp: Boolean = false,
    val warpEndpoint: String = "",
    val routeDesc: String = "",
    val error: String = "",
    override val authRejected: Boolean = false
) : MasqueResult

data class VpnGateFetchResult(
    val nodes: List<VpnGateNode>,
    val viaWarp: Boolean,
    val warpEndpoint: String,
    val routeDesc: String
)

data class ProtonGuestAccount(
    val uid: String = "",
    val userId: String = "",
    val accessToken: String = "",
    val refreshToken: String = "",
    val ed25519SeedBase64: String = "",
    val wgPrivateKeyBase64: String = "",
    val certSerial: String = "",
    val certExpireAt: Long = 0L,
    val certRefreshAt: Long = 0L,
    val registeredAt: Long = 0L
) {
    val isValid: Boolean
        get() = uid.isNotBlank() && accessToken.isNotBlank() && wgPrivateKeyBase64.isNotBlank()
}

data class ProtonServerNode(
    val name: String = "",
    val exitCountry: String = "",
    val city: String = "",
    val load: Int = 0,
    val score: Double = 0.0,
    val entryIp: String = "",
    val exitIp: String = "",
    val domain: String = "",
    val x25519PublicKey: String = "",
    val port: Int = 51820
) {
    val countryCode: String get() = exitCountry.trim().uppercase()
    val nodeKey: String get() = "$name|$entryIp"
    val displayEndpoint: String get() = "$entryIp:${if (port > 0) port else 51820}"
}

data class ProtonHumanVerificationChallenge(
    val token: String = "",
    val methods: List<String> = emptyList(),
    val webUrl: String = "",
    val pendingUid: String = "",
    val pendingToken: String = "",
    val errorMessage: String = ""
)

data class ProtonGuestRequest(
    val masqueConfig: MasqueNativeConfig? = null,
    val useWarp: Boolean = true,
    val preferActiveTunnel: Boolean = true,
    val warpConfig: WireGuardNativeConfig? = null,
    val account: ProtonGuestAccount? = null,
    val forceNewAccount: Boolean = false,
    val forceRefreshCert: Boolean = false,
    val timeoutSec: Int = 45,
    val humanVerificationToken: String = "",
    val humanVerificationType: String = "",
    val pendingSessionUid: String = "",
    val pendingSessionToken: String = ""
)

data class ProtonGuestResponse(
    val ok: Boolean = false,
    val account: ProtonGuestAccount? = null,
    val servers: List<ProtonServerNode>? = emptyList(),
    val routeDesc: String = "",
    val error: String = "",
    val humanVerification: ProtonHumanVerificationChallenge? = null,
    val masque: MasqueConnection? = null,
    override val authRejected: Boolean = false
) : MasqueResult

data class WarpWebProxyRequest(
    val id: Long,
    val masqueConfig: MasqueNativeConfig? = null,
    val preferActiveTunnel: Boolean = false,
    val warpConfig: WireGuardNativeConfig? = null
)

data class WarpWebProxyResponse(
    val ok: Boolean = false,
    val port: Int = 0,
    val routeDesc: String = "",
    val error: String = "",
    override val authRejected: Boolean = false
) : MasqueResult

data class ChainProtonRequest(
    val warpConfig: WireGuardNativeConfig? = null,
    val useMasque: Boolean = false,
    val masqueConfig: MasqueNativeConfig? = null,
    val account: ProtonGuestAccount,
    val candidates: List<ProtonServerNode>,
    val exitCountry: String = "",
    // A row selected on the All tab is still a manual choice.
    val serverPinned: Boolean = false,
    val serversFetchedAt: Long = 0L, // Unix seconds; 0 when the cache has no timestamp.
    val pingTimeoutMs: Int = 7000,
    val skipConnectivity: Boolean = true
)

data class ChainProtonResponse(
    val ok: Boolean = false,
    val assignedIp: String = "",
    val selectedIndex: Int = -1,
    val selectedServer: ProtonServerNode? = null,
    val regionRttMs: Long = 0L, // WARP → Proton region sample, not the end-to-end HTTP check.
    val google204Ms: Long = -1L,
    val triedCount: Int = 0,
    val updatedAccount: ProtonGuestAccount? = null,
    val updatedServers: List<ProtonServerNode>? = emptyList(),
    val error: String = "",
    val warpEndpoint: String = "",
    val masque: MasqueConnection? = null,
    override val authRejected: Boolean = false
) : MasqueResult

data class AttachProtonRequest(
    val wgPrivateKeyBase64: String,
    val peerPublicKey: String,
    val entryIp: String,
    val port: Int = 51820,
    val mtu: Int = 1280
)

enum class WarpTransportProtocol(
    val label: String,
    val isMasque: Boolean = false,
    val usesAwg: Boolean = false
) {
    WIREGUARD("WireGuard"),
    AWG("AWG", usesAwg = true),

    /** AWG whose first packets are complete QUIC handshakes with an ordinary website name. */
    AWG_QUIC("AWG-QUIC", usesAwg = true),
    MASQUE("MASQUE", isMasque = true),

    /** MASQUE with a browser TLS handshake that names neither WARP nor Cloudflare's client. */
    MASQUE_STEALTH("MASQUE 伪装", isMasque = true)
}

data class MasqueAccount(
    val deviceId: String = "",
    val token: String = "",
    val privateKey: String = "",
    val endpointPublicKey: String = "",
    val endpointV4: String = MASQUE_V4,
    val endpointV6: String = "",
    val endpointH2V4: String = "",
    val endpointH2V6: String = "",
    val ports: List<Int> = MASQUE_PORTS,
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val registeredAt: Long = 0L
) {
    val isValid: Boolean
        get() = privateKey.isNotBlank() && endpointPublicKey.isNotBlank()
}

data class MasqueRegisterResponse(
    val ok: Boolean = false,
    val deviceId: String = "",
    val token: String = "",
    val privateKey: String = "",
    val endpointPublicKey: String = "",
    val endpointV4: String = MASQUE_V4,
    val endpointV6: String = "",
    val endpointH2V4: String = "",
    val endpointH2V6: String = "",
    val ports: List<Int>? = emptyList(),
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val error: String = ""
)

interface MasqueResult {
    val authRejected: Boolean
}

data class MasqueTarget(val endpoint: String, val transport: String)

data class MasqueConnection(
    val endpoint: String = "",
    val transport: String = "",
    val rttMs: Long = -1L,
    val checkMs: Long = 0L
) {
    val latencyMs: Long get() = checkMs.takeIf { it > 0 } ?: rttMs
}

data class MasqueStartResponse(
    val connection: MasqueConnection? = null,
    val error: String = "",
    override val authRejected: Boolean = false
) : MasqueResult

data class MasqueNativeConfig(
    val privateKey: String,
    val endpointPublicKey: String,
    val endpoint: String,
    val addressV4: String = "172.16.0.2",
    val addressV6: String = "",
    val sni: String = "consumer-masque.cloudflareclient.com",
    val stealth: Boolean = false,
    val mtu: Int = 1280,
    val transport: String,
    val alternatives: List<MasqueTarget> = emptyList()
)

data class MasqueProbeRequest(
    val masqueConfig: MasqueNativeConfig,
    val timeoutMs: Int = 8000,
    val connectivityUrl: String = DEFAULT_CONNECTIVITY_URL
)

data class MasqueProbeResponse(
    val ok: Boolean = false,
    val rttMs: Long = -1L,
    val transport: String = "",
    val error: String = "",
    val endpoint: String = "",
    override val authRejected: Boolean = false
) : MasqueResult

enum class ProxyMode(val label: String, val protocolDesc: String) {
    WARP_DIRECT("WARP 直连", "WireGuard"),
    CHAIN_WARP_VPNGATE("链式代理 (WARP → VPNGate)", "WireGuard → OpenVPN"),
    CHAIN_WARP_PROTON("链式代理 (WARP → Proton VPN)", "WireGuard → WireGuard"),
    VPNGATE_DIRECT("仅 VPNGate 节点", "OpenVPN"),
    VPNGATE_SSTP("仅 VPNGate 节点", "SSTP")
}

enum class PerAppMode(val title: String, val subtitle: String) {
    BYPASS_CHECKED(
        "仅勾选应用直连，其余应用（含系统应用）走VPN",
        "未勾选的所有用户应用与系统应用均经过 VPN 隧道，勾选的应用直接连接网络"
    ),
    PROXY_CHECKED(
        "仅勾选应用走VPN，其余应用直连",
        "已勾选的应用走 VPN，其余应用直连"
    ),
    GLOBAL_ALL(
        "全局代理（所有应用含系统应用走VPN）",
        "设备上全部应用与系统服务均通过 VPN 代理"
    )
}

data class AppEntry(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val isChecked: Boolean
)

data class OpenSourceItem(
    val name: String,
    val role: String,
    val license: String,
    val url: String
)
