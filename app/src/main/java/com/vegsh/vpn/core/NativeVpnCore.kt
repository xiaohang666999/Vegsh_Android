package com.vegsh.vpn.core

import com.google.gson.Gson
import com.vegsh.vpn.data.ChainConnectRequest
import com.vegsh.vpn.data.ChainConnectResponse
import com.vegsh.vpn.data.EngineStats
import com.vegsh.vpn.data.VpnGateFetchRequest
import com.vegsh.vpn.data.VpnGateFetchResponse
import com.vegsh.vpn.data.VpnGateTestProgress
import com.vegsh.vpn.data.VpnGateTestRequest
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpScanProgress
import com.vegsh.vpn.data.WarpScanRequest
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
    external fun getScanProgress(): String
    external fun cancelWarpScan()
    external fun startWireGuard(tunFd: Int, wgConfigJson: String): String
    external fun prepareChainWarpVpnGate(wgConfigJson: String, ovpnConfig: String): String
    external fun prepareDirectVpnGate(ovpnConfig: String): String
    external fun attachTunToOpenVPN(tunFd: Int): String
    external fun stopVpn(): String
    external fun getStats(): String
    external fun fetchVpnGateNodes(requestJson: String): String
    external fun prepareChainWarpVpnGateAuto(requestJson: String): String
    external fun testVpnGate204(requestJson: String): String
    external fun getVpnGateTestProgress(): String
    external fun cancelVpnGateTest()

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

    fun getScanProgressParsed(): WarpScanProgress {
        return parseScanProgress(getScanProgress())
    }

    private fun parseScanProgress(raw: String): WarpScanProgress {
        return try {
            val parsed = gson.fromJson(raw, WarpScanProgress::class.java)
            val dedup = (parsed.nodes ?: emptyList())
                .distinctBy { it.ip }
                .sortedWith(compareBy<WarpEndpoint> { it.rttMs }.thenBy { it.ip })
            parsed.copy(nodes = dedup, found = dedup.size.toLong())
        } catch (_: Throwable) {
            WarpScanProgress()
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

    fun prepareDirectVpnGateConfig(ovpnConfig: String): Result<String> {
        val res = prepareDirectVpnGate(ovpnConfig)
        return if (res.startsWith("OK:")) Result.success(res.removePrefix("OK:"))
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun attachTunToOpenVpnResult(tunFd: Int): Result<Unit> {
        val res = attachTunToOpenVPN(tunFd)
        return if (res.isEmpty()) Result.success(Unit)
        else Result.failure(IllegalStateException(res.removePrefix("ERROR:")))
    }

    fun getStatsParsed(): EngineStats {
        return try {
            gson.fromJson(getStats(), EngineStats::class.java) ?: EngineStats()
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
}
