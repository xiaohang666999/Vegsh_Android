package com.vegsh.vpn.core

import com.google.gson.Gson
import com.vegsh.vpn.data.ActivePingResponse
import com.vegsh.vpn.data.AttachProtonRequest
import com.vegsh.vpn.data.ChainConnectRequest
import com.vegsh.vpn.data.ChainConnectResponse
import com.vegsh.vpn.data.ChainProtonRequest
import com.vegsh.vpn.data.ChainProtonResponse
import com.vegsh.vpn.data.EngineStats
import com.vegsh.vpn.data.MasqueNativeConfig
import com.vegsh.vpn.data.MasqueProbeRequest
import com.vegsh.vpn.data.MasqueProbeResponse
import com.vegsh.vpn.data.MasqueRegisterResponse
import com.vegsh.vpn.data.MasqueStartResponse
import com.vegsh.vpn.data.ProtonGuestRequest
import com.vegsh.vpn.data.ProtonGuestResponse
import com.vegsh.vpn.data.TunnelDownload
import com.vegsh.vpn.data.VpnGateFetchRequest
import com.vegsh.vpn.data.VpnGateFetchResponse
import com.vegsh.vpn.data.VpnGateTestProgress
import com.vegsh.vpn.data.VpnGateTestRequest
import com.vegsh.vpn.data.WarpScanProgress
import com.vegsh.vpn.data.WarpScanRequest
import com.vegsh.vpn.data.WarpVerifyRequest
import com.vegsh.vpn.data.WarpVerifyResponse
import com.vegsh.vpn.data.WarpWebProxyRequest
import com.vegsh.vpn.data.WarpWebProxyResponse
import com.vegsh.vpn.data.WireGuardNativeConfig

object NativeVpnCore {
    private val gson = Gson()

    @Volatile
    var loaded: Boolean = false
        private set

    init {
        try {
            System.loadLibrary("vegshcore")
            loaded = true
        } catch (t: Throwable) {
            loaded = false
        }
    }

    external fun generateKeyPair(): String
    external fun scanWarpEndpoints(requestJson: String): String
    private external fun getScanProgress(since: Long): String
    external fun cancelWarpScan(scanId: Long)
    private external fun verifyWarpNode(requestJson: String): String
    external fun cancelWarpVerify(id: Long)
    external fun cancelWarpProbe()
    external fun startWireGuard(tunFd: Int, wgConfigJson: String): String
    external fun prepareChainWarpVpnGate(wgConfigJson: String, ovpnConfig: String): String
    external fun prepareDirectVpnGate(ovpnConfig: String, sstpHost: String): String
    external fun attachTunToOpenVPN(tunFd: Int): String
    external fun stopVpn(): String
    private external fun getStats(includeTraffic: Boolean): String
    external fun fetchVpnGateNodes(requestJson: String): String
    external fun prepareChainWarpVpnGateAuto(requestJson: String): String
    external fun testVpnGate204(requestJson: String): String
    external fun getVpnGateTestProgress(): String
    external fun cancelVpnGateTest()
    external fun registerOrRefreshProtonGuest(requestJson: String): String
    external fun prepareChainWarpProton(requestJson: String): String
    external fun attachTunToProton(tunFd: Int, requestJson: String): String
    external fun startWarpWebProxy(requestJson: String): String
    external fun stopWarpWebProxy(id: Long)
    external fun registerMasqueAccount(id: Long): String
    external fun cancelMasqueRegistration(id: Long)
    external fun probeMasqueGoogle204(requestJson: String): String
    external fun startMasque(tunFd: Int, cfgJson: String): String
    external fun startLanProxy(port: Int): String
    external fun stopLanProxy()
    private external fun pingActiveConnectivity(url: String, timeoutMs: Int): String
    private external fun downloadViaTunnel(url: String, path: String, maxBytes: Long, timeoutMs: Int): String
    external fun cancelActivePing()
    private external fun loadAdBlockRules(path: String): Int
    private external fun setAdBlockDns(upstreams: String)
    private external fun setGeoRoute(config: String): String
    private external fun setGeoNetwork(servers: String, hasIPv6: Boolean)

    data class KeyPairResult(
        val privateKey: String = "",
        val publicKey: String = ""
    )

    fun generateKeyPairParsed(): KeyPairResult {
        val raw = generateKeyPair()
        return gson.fromJson(raw, KeyPairResult::class.java)
    }

    fun scanWarpEndpointsParsed(request: WarpScanRequest): WarpScanProgress {
        val raw = scanWarpEndpoints(gson.toJson(request))
        return parseScanProgress(raw)
    }

    // Without a cursor the caller always receives the complete list. The scan
    // poller alone uses incremental updates; the blocking call remains complete.
    fun getScanProgressParsed(since: Long = -1L): WarpScanProgress =
        parseScanProgress(getScanProgress(since))

    private fun parseScanProgress(raw: String): WarpScanProgress {
        return try {
            // The core already returns unique rows ordered by latency and IP.
            gson.fromJson(raw, WarpScanProgress::class.java) ?: WarpScanProgress()
        } catch (_: Throwable) {
            WarpScanProgress()
        }
    }

    /**
     * Blocks until the core has tested one node, so callers must be on a worker
     * thread. [WarpRepository] cancels a waiting probe with [cancelWarpVerifySafely].
     */
    fun verifyWarpNodeParsed(req: WarpVerifyRequest): WarpVerifyResponse {
        if (!loaded) {
            return WarpVerifyResponse(rttMs = -1L, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = verifyWarpNode(gson.toJson(req))
            gson.fromJson(raw, WarpVerifyResponse::class.java)
                ?: WarpVerifyResponse(rttMs = -1L, error = "内核返回空响应")
        } catch (t: Throwable) {
            WarpVerifyResponse(rttMs = -1L, error = t.message ?: "连通性测试异常")
        }
    }

    /** Releases a probe that is already blocked inside the core. */
    fun cancelWarpVerifySafely(id: Long = 0L) {
        if (!loaded) return
        runCatching {
            cancelWarpVerify(id)
            cancelWarpProbe()
        }
    }

    fun startWireGuardConfig(tunFd: Int, cfg: WireGuardNativeConfig): Result<Unit> {
        val res = startWireGuard(tunFd, gson.toJson(cfg))
        return if (res.isEmpty()) Result.success(Unit)
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun prepareChainWarpVpnGateConfig(
        wgCfg: WireGuardNativeConfig,
        ovpnConfig: String
    ): Result<String> {
        val res = prepareChainWarpVpnGate(gson.toJson(wgCfg), ovpnConfig)
        return if (res.startsWith("OK:")) Result.success(res.removePrefix("OK:"))
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    /** A non-empty [sstpHost] selects SSTP and names the server its certificate must match. */
    fun prepareDirectVpnGateConfig(ovpnConfig: String, sstpHost: String): Result<String> {
        val res = prepareDirectVpnGate(ovpnConfig, sstpHost)
        return if (res.startsWith("OK:")) Result.success(res.removePrefix("OK:"))
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun attachTunToOpenVpnResult(tunFd: Int): Result<Unit> {
        val res = attachTunToOpenVPN(tunFd)
        return if (res.isEmpty()) Result.success(Unit)
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun getStatsParsed(includeTraffic: Boolean = true): EngineStats {
        return try {
            gson.fromJson(getStats(includeTraffic), EngineStats::class.java) ?: EngineStats()
        } catch (_: Throwable) {
            EngineStats()
        }
    }

    fun fetchVpnGateNodesParsed(req: VpnGateFetchRequest): VpnGateFetchResponse {
        if (!loaded) {
            return VpnGateFetchResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = fetchVpnGateNodes(gson.toJson(req))
            gson.fromJson(raw, VpnGateFetchResponse::class.java)
                ?: VpnGateFetchResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            VpnGateFetchResponse(error = t.message ?: "内核拉取异常")
        }
    }

    fun prepareChainWarpVpnGateAutoParsed(req: ChainConnectRequest): ChainConnectResponse {
        if (!loaded) {
            return ChainConnectResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = prepareChainWarpVpnGateAuto(gson.toJson(req))
            gson.fromJson(raw, ChainConnectResponse::class.java)
                ?: ChainConnectResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            ChainConnectResponse(error = t.message ?: "链式连接异常")
        }
    }

    fun testVpnGate204Parsed(req: VpnGateTestRequest): VpnGateTestProgress {
        if (!loaded) {
            return VpnGateTestProgress(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = testVpnGate204(gson.toJson(req))
            gson.fromJson(raw, VpnGateTestProgress::class.java)
                ?: VpnGateTestProgress(error = "内核返回空响应")
        } catch (t: Throwable) {
            VpnGateTestProgress(error = t.message ?: "延迟测试异常")
        }
    }

    fun getVpnGateTestProgressParsed(): VpnGateTestProgress {
        if (!loaded) return VpnGateTestProgress()
        return try {
            gson.fromJson(getVpnGateTestProgress(), VpnGateTestProgress::class.java)
                ?: VpnGateTestProgress()
        } catch (_: Throwable) {
            VpnGateTestProgress()
        }
    }

    fun registerOrRefreshProtonGuestParsed(req: ProtonGuestRequest): ProtonGuestResponse {
        if (!loaded) {
            return ProtonGuestResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = registerOrRefreshProtonGuest(gson.toJson(req))
            gson.fromJson(raw, ProtonGuestResponse::class.java)
                ?: ProtonGuestResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            ProtonGuestResponse(error = t.message ?: "Proton 游客注册异常")
        }
    }

    fun prepareChainWarpProtonParsed(req: ChainProtonRequest): ChainProtonResponse {
        if (!loaded) {
            return ChainProtonResponse(error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = prepareChainWarpProton(gson.toJson(req))
            gson.fromJson(raw, ChainProtonResponse::class.java)
                ?: ChainProtonResponse(error = "内核返回空响应")
        } catch (t: Throwable) {
            ChainProtonResponse(error = t.message ?: "Proton 链式连接异常")
        }
    }

    fun attachTunToProtonResult(tunFd: Int, req: AttachProtonRequest): Result<Unit> {
        if (!loaded) {
            return Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        val res = attachTunToProton(tunFd, gson.toJson(req))
        return if (res.isEmpty()) Result.success(Unit)
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun startWarpWebProxyParsed(req: WarpWebProxyRequest): WarpWebProxyResponse {
        if (!loaded) {
            return WarpWebProxyResponse(ok = false, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = startWarpWebProxy(gson.toJson(req))
            gson.fromJson(raw, WarpWebProxyResponse::class.java)
                ?: WarpWebProxyResponse(ok = false, error = "代理内核返回空响应")
        } catch (t: Throwable) {
            WarpWebProxyResponse(ok = false, error = t.message ?: "启动 WARP 网页代理异常")
        }
    }

    fun stopWarpWebProxySafe(id: Long) {
        if (!loaded) return
        try {
            stopWarpWebProxy(id)
        } catch (_: Throwable) {
        }
    }

    fun registerMasqueAccountParsed(id: Long): MasqueRegisterResponse {
        if (!loaded) {
            return MasqueRegisterResponse(ok = false, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = registerMasqueAccount(id)
            gson.fromJson(raw, MasqueRegisterResponse::class.java)
                ?: MasqueRegisterResponse(ok = false, error = "内核返回空响应")
        } catch (t: Throwable) {
            MasqueRegisterResponse(ok = false, error = t.message ?: "MASQUE 账号注册异常")
        }
    }

    fun probeMasqueGoogle204Parsed(req: MasqueProbeRequest): MasqueProbeResponse {
        if (!loaded) {
            return MasqueProbeResponse(ok = false, rttMs = -1L, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = probeMasqueGoogle204(gson.toJson(req))
            gson.fromJson(raw, MasqueProbeResponse::class.java)
                ?: MasqueProbeResponse(ok = false, rttMs = -1L, error = "内核返回空响应")
        } catch (t: Throwable) {
            MasqueProbeResponse(ok = false, rttMs = -1L, error = t.message ?: "MASQUE 连通性检测异常")
        }
    }

    fun startMasqueConfig(tunFd: Int, cfg: MasqueNativeConfig): MasqueStartResponse {
        if (!loaded) return MasqueStartResponse(error = "内置 VPN 内核未加载")
        val raw = startMasque(tunFd, gson.toJson(cfg))
        return gson.fromJson(raw, MasqueStartResponse::class.java)
            ?: MasqueStartResponse(error = "内核返回空响应")
    }

    fun startLanProxySafe(port: Int): Result<Int> {
        if (!loaded) {
            return Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        return try {
            val res = startLanProxy(port)
            if (res.startsWith("OK:")) {
                Result.success(res.removePrefix("OK:").toIntOrNull() ?: port)
            } else {
                Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
            }
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    fun stopLanProxySafe() {
        if (!loaded) return
        runCatching { stopLanProxy() }
    }

    /** Replaces the live ad block rules; an empty path unloads them. Returns the count or -1. */
    fun loadAdBlockRulesSafe(path: String): Int =
        if (!loaded) -1 else runCatching { loadAdBlockRules(path) }.getOrDefault(-1)

    /** Real resolvers behind the filtering ones for the next tunnel; empty disables filtering. */
    fun setAdBlockDnsSafe(upstreams: List<String>) {
        if (loaded) runCatching { setAdBlockDns(upstreams.joinToString(",")) }
    }

    /** Replies "OK:<address rules>,<domain rules>", "ERROR:<reason>", or "" without the core. */
    fun setGeoRouteSafe(config: String): String =
        if (!loaded) "" else runCatching { setGeoRoute(config) }.getOrDefault("")

    fun setGeoNetworkSafe(servers: List<String>, hasIPv6: Boolean) {
        if (loaded) runCatching { setGeoNetwork(servers.joinToString(","), hasIPv6) }
    }

    /** Saves [url] to [path] through the connected tunnel. Blocks. */
    fun downloadViaTunnelSafe(url: String, path: String, maxBytes: Long, timeoutMs: Int = 90_000): TunnelDownload {
        if (!loaded) return TunnelDownload(noTunnel = true)
        return runCatching {
            gson.fromJson(downloadViaTunnel(url, path, maxBytes, timeoutMs), TunnelDownload::class.java)
        }.getOrNull() ?: TunnelDownload(noTunnel = true)
    }

    fun pingActiveConnectivityParsed(url: String, timeoutMs: Int = 4500): ActivePingResponse {
        if (!loaded) {
            return ActivePingResponse(ok = false, rttMs = -1L, error = "内置 VPN 内核未加载")
        }
        return try {
            val raw = pingActiveConnectivity(url, timeoutMs)
            gson.fromJson(raw, ActivePingResponse::class.java)
                ?: ActivePingResponse(ok = false, rttMs = -1L, error = "内核返回空响应")
        } catch (t: Throwable) {
            ActivePingResponse(ok = false, rttMs = -1L, error = t.message ?: "检测异常")
        }
    }
}
