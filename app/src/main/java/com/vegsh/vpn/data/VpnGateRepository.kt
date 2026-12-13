package com.vegsh.vpn.data

import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

private val vpnGateTests = WarpScanRunner()

class VpnGateRepository(
    private val store: PrefsStore,
    private val warpRepo: WarpRepository = WarpRepository(store)
) {

    // The native route borrows the live first hop, including in WARP direct
    // mode. A temporary route is only created while WARP is offline.
    suspend fun fetchNodes(probeJpNodes: Boolean = true): Result<VpnGateFetchResult> =
        withContext(Dispatchers.IO) {
            if (!NativeVpnCore.loaded) {
                return@withContext Result.failure(IllegalStateException("内置 VPN 内核未加载，无法获取 VPNGate 节点"))
            }

            val snap = VpnRuntimeState.snapshot.value
            if (snap.hasActiveWarp) {
                val activeEndpoint = snap.activeWarpEndpoint
                val req = VpnGateFetchRequest(
                    useWarp = true,
                    preferActiveTunnel = true,
                    probeJpNodes = probeJpNodes,
                    timeoutSec = 45
                )
                val resp = NativeVpnCore.fetchVpnGateNodesParsed(req)
                val list = resp.nodes.orEmpty()
                if (resp.error.isBlank() && list.isNotEmpty()) {
                    store.saveCachedVpnGateNodes(list)
                    val route = resp.routeDesc.ifBlank { "当前连接的 WARP ($activeEndpoint)" }
                    return@withContext Result.success(
                        VpnGateFetchResult(
                            nodes = list,
                            viaWarp = true,
                            warpEndpoint = resp.warpEndpoint.ifBlank { activeEndpoint },
                            routeDesc = route
                        )
                    )
                }

                val errMsg = resp.error.ifBlank { "通过当前 WARP ($activeEndpoint) 拉取 VPNGate 失败" }
                return@withContext Result.failure(IllegalStateException(errMsg))
            }

            if (!snap.allowsTemporaryWarp) return@withContext switchingError()
            val protocol = store.getWarpProtocol()
            if (protocol == WarpTransportProtocol.MASQUE) {
                return@withContext routeResult {
                    val resp = warpRepo.withTemporaryMasque { config ->
                        NativeVpnCore.fetchVpnGateNodesParsed(
                            VpnGateFetchRequest(
                                preferActiveTunnel = false,
                                masqueConfig = config,
                                probeJpNodes = probeJpNodes
                            )
                        )
                    }
                    val list = resp.nodes.orEmpty()
                    check(resp.viaWarp && resp.error.isBlank() && list.isNotEmpty()) {
                        resp.error.ifBlank { "通过 MASQUE 获取 VPNGate 节点失败" }
                    }
                    store.saveCachedVpnGateNodes(list)
                    VpnGateFetchResult(list, true, resp.warpEndpoint, resp.routeDesc)
                }
            }
            var lastError = ""
            val account = store.getWarpAccount() ?: warpRepo.registerAccount().getOrNull()
            if (account != null) {
                val candidateEndpoints = buildList {
                    if (!store.isAutoLowestWarp(protocol)) {
                        store.getManualWarpNode(protocol)?.let { add(it.address) }
                    }
                    store.getWarpNodes(protocol).take(2).forEach { ep ->
                        if (!contains(ep.address)) add(ep.address)
                    }
                    if (isEmpty()) {
                        add("162.159.192.1:2408")
                        add("8.35.211.10:2408")
                    }
                }

                for (ep in candidateEndpoints) {
                    currentCoroutineContext().ensureActive()
                    if (protocol != store.getWarpProtocol() || !VpnRuntimeState.snapshot.value.allowsTemporaryWarp) return@withContext switchingError()
                    val req = VpnGateFetchRequest(
                        useWarp = true,
                        preferActiveTunnel = false,
                        warpConfig = account.forRequest(ep),
                        probeJpNodes = probeJpNodes,
                        timeoutSec = 35
                    )
                    val resp = NativeVpnCore.fetchVpnGateNodesParsed(req)
                    currentCoroutineContext().ensureActive()
                    if (protocol != store.getWarpProtocol() || !VpnRuntimeState.snapshot.value.allowsTemporaryWarp) return@withContext switchingError()
                    val list = resp.nodes.orEmpty()
                    if (resp.error.isBlank() && list.isNotEmpty()) {
                        store.saveCachedVpnGateNodes(list)
                        val route = resp.routeDesc.ifBlank { "WARP 临时隧道 ($ep)" }
                        return@withContext Result.success(
                            VpnGateFetchResult(
                                nodes = list,
                                viaWarp = true,
                                warpEndpoint = resp.warpEndpoint.ifBlank { ep },
                                routeDesc = route
                            )
                        )
                    }
                    lastError = resp.error
                }
            }

            // Final fallback when not connected to WARP: try direct fetch
            currentCoroutineContext().ensureActive()
            if (protocol != store.getWarpProtocol() || !VpnRuntimeState.snapshot.value.allowsTemporaryWarp) return@withContext switchingError()
            val directReq = VpnGateFetchRequest(
                useWarp = false,
                preferActiveTunnel = false,
                warpConfig = null,
                probeJpNodes = probeJpNodes,
                timeoutSec = 25
            )
            val directResp = NativeVpnCore.fetchVpnGateNodesParsed(directReq)
            val directList = directResp.nodes.orEmpty()
            if (directResp.error.isBlank() && directList.isNotEmpty()) {
                store.saveCachedVpnGateNodes(directList)
                return@withContext Result.success(
                    VpnGateFetchResult(
                        nodes = directList,
                        viaWarp = false,
                        warpEndpoint = "",
                        routeDesc = "直连网络"
                    )
                )
            }

            val finalErr = directResp.error.ifBlank { lastError.ifBlank { "无法获取 VPNGate 节点列表，请先连接 WARP 后重试" } }
            Result.failure(IllegalStateException(finalErr))
        }

    private fun <T> switchingError(): Result<T> = Result.failure(IllegalStateException("VPN 连接切换中"))

    private suspend fun <T> routeResult(action: suspend () -> T): Result<T> = try {
        Result.success(action())
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Result.failure(e)
    }

    /**
     * Tests VPNGate nodes in parallel (default 20 workers) by actually establishing OpenVPN
     * through WARP and requesting the configured URL inside each tunnel.
     * Passing nodes are sorted by RTT within each connection type.
     */
    suspend fun testNodesGoogle204(
        nodes: List<VpnGateNode>,
        concurrency: Int = 20,
        onProgress: (VpnGateTestProgress) -> Unit
    ): Result<VpnGateTestProgress> = withContext(Dispatchers.IO) {
        if (!NativeVpnCore.loaded) {
            return@withContext Result.failure(IllegalStateException("内置 VPN 内核未加载"))
        }
        if (nodes.isEmpty()) {
            return@withContext Result.failure(IllegalStateException("没有可测试的 VPNGate 节点"))
        }

        val snap = VpnRuntimeState.snapshot.value
        if (!snap.hasActiveWarp && !snap.allowsTemporaryWarp) return@withContext switchingError()
        val protocol = store.getWarpProtocol()
        val temporaryMasque = !snap.hasActiveWarp && protocol == WarpTransportProtocol.MASQUE
        var wgCfg: WireGuardNativeConfig? = null
        if (!snap.hasActiveWarp && !temporaryMasque) {
            val acc = store.getWarpAccount() ?: warpRepo.registerAccount().getOrNull()
            if (acc != null) {
                val ep = if (!store.isAutoLowestWarp(protocol)) {
                    store.getManualWarpNode(protocol)?.address
                } else {
                    null
                } ?: store.getWarpNodes(protocol).minByOrNull { it.rttMs }?.address ?: "162.159.192.1:2408"
                wgCfg = acc.forRequest(ep)
            }
        }

        val targets = nodes.map { n ->
            VpnGateTestTarget(
                key = n.nodeKey,
                hostName = n.hostName,
                ip = n.ip,
                remotePort = n.remotePort,
                ovpnDecoded = n.ovpnDecoded
            )
        }

        currentCoroutineContext().ensureActive()
        if (protocol != store.getWarpProtocol() || (!snap.hasActiveWarp && !VpnRuntimeState.snapshot.value.allowsTemporaryWarp)) {
            return@withContext switchingError()
        }
        val req = VpnGateTestRequest(
            useWarp = snap.hasActiveWarp || temporaryMasque || wgCfg != null,
            preferActiveTunnel = snap.hasActiveWarp,
            warpConfig = wgCfg,
            nodes = targets,
            concurrency = concurrency,
            connectivityUrl = store.getConnectivityUrl(),
            timeoutMs = 10000
        )

        val finalProg = routeResult {
            if (temporaryMasque) {
                warpRepo.withTemporaryMasque { config -> runTest(req.copy(masqueConfig = config), onProgress) }
            } else {
                runTest(req, onProgress)
            }
        }.getOrElse { return@withContext Result.failure(it) }
        currentCoroutineContext().ensureActive()

        if (finalProg.error.isNotBlank() && finalProg.results.isNullOrEmpty()) {
            return@withContext Result.failure(IllegalStateException(finalProg.error))
        }

        val resultMap = finalProg.results.orEmpty().associateBy { it.key }
        val updatedCache = sortVpnGateNodes(
            store.getCachedVpnGateNodes().map { n ->
                val r = resultMap[n.nodeKey]
                if (r != null) {
                    n.copy(google204Ms = r.rttMs, google204Tested = true)
                } else {
                    n
                }
            }
        )
        if (updatedCache.isNotEmpty()) {
            store.saveCachedVpnGateNodes(updatedCache)
        }
        onProgress(finalProg.copy(testing = false))
        Result.success(finalProg)
    }

    private suspend fun runTest(
        req: VpnGateTestRequest,
        onProgress: (VpnGateTestProgress) -> Unit
    ): VpnGateTestProgress = vpnGateTests.run(
        poll = {
            if (VpnRuntimeState.isUiInForeground) onProgress(NativeVpnCore.getVpnGateTestProgressParsed())
        },
        pollDelayMs = { if (VpnRuntimeState.isUiInForeground) 350L else 1500L },
        cancelNative = { NativeVpnCore.cancelVpnGateTest() }
    ) {
        NativeVpnCore.testVpnGate204Parsed(req).copy(testing = false)
    }

    fun cancel204Test() {
        NativeVpnCore.cancelVpnGateTest()
    }
}
