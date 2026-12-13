package com.vegsh.vpn.data

import android.os.Build
import android.util.Base64
import com.google.gson.JsonParser
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicLong
import okhttp3.Call
import okhttp3.Callback
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONObject
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

private val nativeScans = WarpScanRunner()

// A first scan can be stopped while it is still preparing its account. Don't
// hold the account lock or keep an HTTP call alive until the network timeout.
internal suspend fun <T> Call.useWarpReply(read: (Response) -> T): T =
    suspendCancellableCoroutine { waiting ->
        waiting.invokeOnCancellation { cancel() }
        enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                waiting.resumeWith(Result.failure(e))
            }

            override fun onResponse(call: Call, response: Response) {
                waiting.resumeWith(runCatching { response.use(read) })
            }
        })
    }

class WarpRepository(private val store: PrefsStore) {

    private companion object {
        val accountLock = Mutex()
        val helperLock = Mutex()
        val client by lazy {
            OkHttpClient.Builder()
                .connectTimeout(15, TimeUnit.SECONDS)
                .readTimeout(20, TimeUnit.SECONDS)
                .writeTimeout(15, TimeUnit.SECONDS)
                .build()
        }
    }

    private val regEndpoints = listOf(
        "https://api.cloudflareclient.com/v0a2158/reg",
        "https://api.cloudflareclient.com/v0a2483/reg",
        "https://api.cloudflareclient.com/v0a4005/reg"
    )

    /**
     * Registers a new primary device account directly via Cloudflare WARP's official API.
     */
    suspend fun registerAccount(force: Boolean = false): Result<WarpAccount> = accountLock.withLock {
        if (!force) store.getWarpAccount()?.let { return@withLock Result.success(it) }
        registerAccountInternal().onSuccess { store.saveWarpAccount(it) }
    }

    /**
     * Registers a new Cloudflare WARP MASQUE device account (ECDSA P-256 + tunnel_type=masque)
     * through the native Go kernel and persists it.
     */
    suspend fun registerMasqueAccount(): Result<MasqueAccount> = withContext(Dispatchers.IO) {
        val resp = NativeVpnCore.registerMasqueAccountParsed()
        if (!resp.ok || resp.privateKey.isBlank() || resp.endpointPublicKey.isBlank()) {
            return@withContext Result.failure(
                IllegalStateException(resp.error.ifBlank { "MASQUE 官方接口注册失败" })
            )
        }
        val ports = resp.ports?.filter { it > 0 }.orEmpty().ifEmpty {
            listOf(443, 8443, 4443, 500, 4500)
        }
        val account = MasqueAccount(
            deviceId = resp.deviceId,
            token = resp.token,
            privateKey = resp.privateKey,
            endpointPublicKey = resp.endpointPublicKey,
            endpointV4 = resp.endpointV4.ifBlank { "162.159.198.1" },
            ports = ports,
            addressV4 = resp.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = resp.addressV6,
            registeredAt = System.currentTimeMillis()
        )
        store.saveMasqueAccount(account)
        Result.success(account)
    }

    /** Explicit scans on a live tunnel must use a distinct key, never a primary fallback. */
    private suspend fun getOrRegisterHelperAccount(): Result<WarpAccount> = helperLock.withLock {
        val primary = store.getWarpAccount()?.privateKey
        store.getWarpHelperAccount()?.takeIf { it.privateKey != primary }?.let {
            return@withLock Result.success(it)
        }
        registerAccountInternal().mapCatching {
            check(it.privateKey != primary) { "WARP 辅助账号不可用" }
            store.saveWarpHelperAccount(it)
            it
        }
    }

    private suspend fun registerAccountInternal(): Result<WarpAccount> = withContext(Dispatchers.IO) {
        try {
            val kp = NativeVpnCore.generateKeyPairParsed()
            if (kp.privateKey.isBlank() || kp.publicKey.isBlank()) {
                return@withContext Result.failure(IllegalStateException("无法生成 WireGuard Curve25519 密钥对"))
            }

            val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            val tos = sdf.format(Date())

            val payload = JSONObject().apply {
                put("key", kp.publicKey)
                put("install_id", "")
                put("fcm_token", "")
                put("tos", tos)
                put("model", Build.MODEL ?: "Android")
                put("type", "Android")
                put("locale", "zh_CN")
            }.toString()

            val mediaType = "application/json; charset=UTF-8".toMediaType()
            var lastErr: Exception? = null

            for (url in regEndpoints) {
                currentCoroutineContext().ensureActive()
                try {
                    val req = Request.Builder()
                        .url(url)
                        .post(payload.toRequestBody(mediaType))
                        .header("Content-Type", "application/json; charset=UTF-8")
                        .header("User-Agent", "okhttp/3.12.1")
                        .header("CF-Client-Version", "a-6.11-2223")
                        .build()

                    val (code, bodyStr) = client.newCall(req).useWarpReply { resp ->
                        resp.code to resp.body?.string().orEmpty()
                    }
                    if (code !in 200..299) {
                        lastErr = IllegalStateException("HTTP $code: ${bodyStr.take(180)}")
                        continue
                    }
                    val root = JsonParser.parseString(bodyStr).asJsonObject
                    val id = root.get("id")?.asString.orEmpty()
                    val token = root.get("token")?.asString.orEmpty()
                    val cfg = root.getAsJsonObject("config")
                    val clientId = cfg?.get("client_id")?.asString.orEmpty()

                    val addresses = cfg?.getAsJsonObject("interface")?.getAsJsonObject("addresses")
                    val v4 = addresses?.get("v4")?.asString?.ifBlank { "172.16.0.2" } ?: "172.16.0.2"
                    val v6 = addresses?.get("v6")?.asString.orEmpty()

                    val peers = cfg?.getAsJsonArray("peers")
                    val peerPub = if (peers != null && peers.size() > 0) {
                        peers[0].asJsonObject.get("public_key")?.asString
                            ?: WarpAccount.DEFAULT_WARP_PEER_PUBKEY
                    } else {
                        WarpAccount.DEFAULT_WARP_PEER_PUBKEY
                    }

                    val reserved = decodeReserved(clientId)
                    val account = WarpAccount(
                        deviceId = id,
                        token = token,
                        privateKey = kp.privateKey,
                        publicKey = kp.publicKey,
                        peerPublicKey = peerPub,
                        addressV4 = v4,
                        addressV6 = v6,
                        clientId = clientId,
                        reserved = reserved,
                        registeredAt = System.currentTimeMillis()
                    )
                    if (!account.isValid) {
                        lastErr = IllegalStateException("WARP 返回数据缺少必要字段")
                        continue
                    }

                    // Best-effort enable WARP flag on the newly registered device
                    enableWarpFlag(url, id, token)

                    return@withContext Result.success(account)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (e: Exception) {
                    lastErr = e
                }
            }

            Result.failure(lastErr ?: IllegalStateException("WARP 官方接口注册失败"))
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private suspend fun enableWarpFlag(regBaseUrl: String, deviceId: String, token: String) {
        if (deviceId.isBlank() || token.isBlank()) return
        try {
            val mediaType = "application/json; charset=UTF-8".toMediaType()
            val req = Request.Builder()
                .url("$regBaseUrl/$deviceId")
                .patch("""{"warp_enabled":true}""".toRequestBody(mediaType))
                .header("Authorization", "Bearer $token")
                .header("User-Agent", "okhttp/3.12.1")
                .build()
            client.newCall(req).useWarpReply { Unit }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            // Optional step; registration already enables WireGuard peer
        }
    }

    private fun decodeReserved(clientId: String): List<Int> {
        if (clientId.isBlank()) return listOf(0, 0, 0)
        return try {
            val bytes = Base64.decode(clientId, Base64.DEFAULT)
            if (bytes.size >= 3) {
                listOf(
                    bytes[0].toInt() and 0xFF,
                    bytes[1].toInt() and 0xFF,
                    bytes[2].toInt() and 0xFF
                )
            } else listOf(0, 0, 0)
        } catch (_: Throwable) {
            listOf(0, 0, 0)
        }
    }

    /**
     * Scans Cloudflare WARP WireGuard endpoints (including all verified 8.x.x.x subnets
     * and 162.159.x / 188.114.x subnets) using real WireGuard Noise_IKpsk2 handshake
     * packets. Guarantees at most ONE reachable port per unique IP and detects real PoP region.
     */
    suspend fun scanEndpoints(
        fullScan: Boolean,
        scope: String = "all",
        persistResult: Boolean = true,
        verifyGoogle: Boolean = store.isConnectivityCheckEnabled(),
        onProgress: (WarpScanProgress) -> Unit
    ): Result<List<WarpEndpoint>> = withContext(Dispatchers.IO) {
        try {
            check(NativeVpnCore.loaded) { "VPN 内核未加载" }
            val active = VpnRuntimeState.snapshot.value
            val account = if (active.hasActiveWarp) {
                getOrRegisterHelperAccount().getOrThrow()
            } else {
                registerAccount().getOrThrow()
            }

            val maxIps = when {
                fullScan -> if (scope == "ipv6") 300 else 0
                scope == "only_8x" -> 160
                scope == "ipv6" -> 140
                scope == "dual" -> 210
                else -> 180
            }

            val req = WarpScanRequest(
                privateKey = account.privateKey,
                peerPublicKey = account.peerPublicKey,
                addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
                reserved = account.reserved,
                scope = scope,
                fastPorts = !fullScan,
                probeColo = true,
                verifyGoogle = verifyGoogle,
                connectivityUrl = store.getConnectivityUrl(),
                verifyConcurrency = if (fullScan) 14 else 12,
                verifyTimeoutMs = 3800,
                concurrency = if (fullScan) 40 else 32,
                timeoutMs = if (fullScan) 1050 else 1200,
                maxIps = maxIps
            )

            val updates = WarpScanUpdates()
            val finalResult = nativeScans.run(
                poll = {
                    val delta = NativeVpnCore.getScanProgressParsed(updates.revision)
                    updates.accept(delta)?.let(onProgress)
                },
                pollDelayMs = updates::delayMs,
                cancelNative = NativeVpnCore::cancelWarpScan
            ) { id ->
                NativeVpnCore.scanWarpEndpointsParsed(req.copy(scanId = id))
            }
            currentCoroutineContext().ensureActive()

            val nodes = finalResult.nodes.orEmpty()

            if (persistResult && nodes.isNotEmpty()) {
                withContext(Dispatchers.Main.immediate) {
                    if (!WarpScanCoordinator.state.value.isScanning) {
                        store.saveWarpNodes(nodes)
                        WarpScanCoordinator.syncExternalNodes(nodes)
                    }
                }
            }
            onProgress(finalResult.copy(scanning = false, nodes = nodes, found = nodes.size.toLong()))
            Result.success(nodes)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }
}

data class WarpScanUiState(
    val isScanning: Boolean = false,
    val scanned: Int = 0,
    val total: Int = 1,
    val nodes: List<WarpEndpoint> = emptyList(),
    val summaryText: String = "",
    val hasFreshNodes: Boolean = false
) {
    // A stopped or unsuccessful scan may display old cached nodes for manual use.
    val firstAvailable: WarpEndpoint? get() = if (hasFreshNodes) nodes.firstOrNull() else null
}

internal suspend fun StateFlow<WarpScanUiState>.awaitFreshWarpNode(): WarpEndpoint {
    val ready = first { it.firstAvailable != null || !it.isScanning }
    return ready.firstAvailable ?: throw IllegalStateException(
        ready.summaryText.ifBlank { "暂无可用的 WARP 节点" }
    )
}

/** One scan across tabs; only the current generation can update the list and disk cache. */
object WarpScanCoordinator {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val scanGeneration = AtomicLong(0L)
    private var activeJob: Job? = null
    private var preScanNodes: List<WarpEndpoint> = emptyList()
    private var initializedFromPrefs = false
    private var launched = false

    var lastScrollPosition: Int = 0
        private set
    var lastScrollOffset: Int = 0
        private set

    private val _state = MutableStateFlow(WarpScanUiState())
    val state: StateFlow<WarpScanUiState> = _state.asStateFlow()

    fun saveScrollPosition(position: Int, offset: Int) {
        if (position >= 0) {
            lastScrollPosition = position
            lastScrollOffset = offset
        }
    }

    fun ensureLoaded(store: PrefsStore) {
        if (initializedFromPrefs) return
        initializedFromPrefs = true
        syncExternalNodes(store.getWarpNodes())
    }

    fun syncExternalNodes(nodes: List<WarpEndpoint>) {
        val clean = nodes.distinctBy { it.ip }
        if (clean.isEmpty() || _state.value.isScanning) return
        initializedFromPrefs = true
        _state.value = WarpScanUiState(nodes = clean, summaryText = summary(clean))
    }

    fun onAppLaunch(store: PrefsStore, restoring: Boolean) {
        // Recreating the activity (e.g. rotation) is not another app launch.
        if (restoring && launched) return
        launched = true
        // Opening the launcher while a tunnel is live is not a new selection.
        if (!VpnRuntimeState.snapshot.value.state.allowsWarpRefresh(automatic = true)) return
        if (_state.value.isScanning) return
        store.resetWarpSelection()
        saveScrollPosition(0, 0)
        startScan(store, WarpRepository(store), fullScan = false, scope = store.getWarpScanScope())
    }

    fun startScan(store: PrefsStore, warpRepo: WarpRepository, fullScan: Boolean, scope: String) {
        if (!VpnRuntimeState.snapshot.value.state.allowsWarpRefresh(automatic = false)) return
        beginScan(store, warpRepo, fullScan, scope)
    }

    private fun beginScan(store: PrefsStore, warpRepo: WarpRepository, fullScan: Boolean, scope: String) {
        ensureLoaded(store)
        if (_state.value.isScanning) return
        store.setWarpScanScope(scope)
        val verifyGoogle = store.isConnectivityCheckEnabled()
        val gen = scanGeneration.incrementAndGet()
        preScanNodes = _state.value.nodes.ifEmpty { store.getWarpNodes() }
        _state.value = WarpScanUiState(
            isScanning = true,
            summaryText = if (fullScan) "正在全量扫描…" else "正在快速刷新…"
        )

        activeJob = appScope.launch {
            val result = warpRepo.scanEndpoints(
                fullScan = fullScan,
                scope = scope,
                persistResult = false,
                verifyGoogle = verifyGoogle
            ) { progress ->
                if (!progress.scanning) return@scanEndpoints
                appScope.launch progressUpdate@{
                    if (scanGeneration.get() != gen || !_state.value.isScanning) return@progressUpdate
                    val total = progress.total.coerceAtLeast(1L).toInt()
                    val scanned = progress.scanned.toInt().coerceIn(0, total)
                    // The native list contains only completed checks, not raw handshake counts.
                    val nodes = progress.nodes.orEmpty()
                    // Make the first result available to offline list requests. Only
                    // save again on completion or stop, not on each progress tick.
                    if (nodes.isNotEmpty() && !_state.value.hasFreshNodes) store.saveWarpNodes(nodes)
                    val label = when (progress.phase) {
                        "verifying_google" -> "验证连通性"
                        "detecting_region" -> "识别地区"
                        else -> "扫描 $scanned/$total"
                    }
                    _state.value = WarpScanUiState(
                        isScanning = true,
                        scanned = scanned,
                        total = total,
                        nodes = nodes,
                        summaryText = "$label · 可用 ${nodes.size}",
                        hasFreshNodes = nodes.isNotEmpty()
                    )
                }
            }
            if (scanGeneration.get() != gen) return@launch
            activeJob = null
            val current = _state.value
            val fresh = result.getOrNull().orEmpty().ifEmpty { current.nodes }
            if (fresh.isNotEmpty()) store.saveWarpNodes(fresh)
            val message = when {
                fresh.isNotEmpty() -> summary(fresh)
                result.isFailure -> "刷新失败：${result.exceptionOrNull()?.message}"
                else -> "未找到可用的 WARP 节点"
            }
            _state.value = current.copy(
                isScanning = false,
                scanned = current.total,
                nodes = fresh.ifEmpty { preScanNodes },
                summaryText = message,
                hasFreshNodes = fresh.isNotEmpty()
            )
            preScanNodes = emptyList()
        }
    }

    /**
     * A connection requested during a refresh consumes its first usable result.
     * Stop further probes with the same WireGuard key before opening the tunnel.
     */
    suspend fun takeForConnection(
        store: PrefsStore,
        repo: WarpRepository,
        requireFresh: Boolean,
        serviceRequest: Boolean = false
    ): WarpEndpoint? = withContext(Dispatchers.Main.immediate) {
        if (!serviceRequest && !VpnRuntimeState.snapshot.value.allowsTemporaryWarp) {
            throw IllegalStateException("VPN 连接已变更")
        }
        if (!state.value.isScanning && !requireFresh && store.getWarpNodes().isEmpty() &&
            (store.isAutoLowestWarp() || store.getManualWarpNode() == null)
        ) {
            // Only the connection itself may start a missing first-hop scan while CONNECTING.
            beginScan(store, repo, fullScan = false, scope = store.getWarpScanScope())
        }
        val first = if (requireFresh || state.value.isScanning) state.awaitFreshWarpNode() else null
        stopForConnection(store, reusePeer = true)
        first
    }

    suspend fun stopForConnection(
        store: PrefsStore,
        reusePeer: Boolean = false
    ) = withContext(Dispatchers.Main.immediate) {
        stopScan(store, state.value.nodes, forConnection = true)
        // Even a manual node selection can have stopped the UI earlier. Always
        // drain native activity, including that cached/manual fast path.
        nativeScans.awaitIdle(reusePeer)
    }

    fun stopScan(
        store: PrefsStore,
        displayedNodes: List<WarpEndpoint>,
        forConnection: Boolean = false
    ) {
        val current = _state.value
        if (!current.isScanning) return
        scanGeneration.incrementAndGet()
        activeJob?.cancel()
        activeJob = null
        val fresh = if (current.hasFreshNodes) displayedNodes.ifEmpty { current.nodes } else emptyList()
        if (fresh.isNotEmpty()) store.saveWarpNodes(fresh)
        _state.value = current.copy(
            isScanning = false,
            nodes = fresh.ifEmpty { preScanNodes },
            hasFreshNodes = fresh.isNotEmpty(),
            summaryText = when {
                fresh.isEmpty() -> "已停止刷新，未找到可用的 WARP 节点"
                forConnection -> summary(fresh)
                else -> "已停止 · ${summary(fresh)}"
            }
        )
        preScanNodes = emptyList()
    }

    private fun summary(nodes: List<WarpEndpoint>): String =
        "${nodes.size} 个节点 · 最低 ${nodes.minOf { it.rttMs }} ms"
}
