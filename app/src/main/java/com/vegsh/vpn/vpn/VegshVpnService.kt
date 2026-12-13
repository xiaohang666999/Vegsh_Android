package com.vegsh.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import com.vegsh.vpn.R
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.data.AttachProtonRequest
import com.vegsh.vpn.data.ChainConnectRequest
import com.vegsh.vpn.data.ChainProtonRequest
import com.vegsh.vpn.data.ChainVpnGateCandidate
import com.vegsh.vpn.data.MasqueAccount
import com.vegsh.vpn.data.MasqueNativeConfig
import com.vegsh.vpn.data.MasqueProbeRequest
import com.vegsh.vpn.data.PerAppMode
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProtonGuestAccount
import com.vegsh.vpn.data.ProtonRepository
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.VpnGateNode
import com.vegsh.vpn.data.WarpAccount
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpGoogleProbeRequest
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpScanCoordinator
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.data.WireGuardNativeConfig
import com.vegsh.vpn.data.protonCandidates
import com.vegsh.vpn.data.sortVpnGateNodes
import com.vegsh.vpn.data.usesWarpNodes
import com.vegsh.vpn.data.warpCandidates
import com.vegsh.vpn.ui.MainActivity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import java.util.concurrent.atomic.AtomicLong

class VegshVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository

    private val connectionEpoch = AtomicLong(0L)

    @Volatile
    private var statsJob: Job? = null

    @Volatile
    private var healthMonitorJob: Job? = null

    @Volatile
    private var connectJob: Job? = null

    @Volatile
    private var activePfd: ParcelFileDescriptor? = null

    @Volatile
    private var activeWarpEndpointForAlert: String = ""

    override fun onCreate() {
        super.onCreate()
        store = PrefsStore(this)
        warpRepo = WarpRepository(store)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                // NEVER call blocking JNI/native methods on the Android Main Thread!
                forceStopAsync()
                return START_NOT_STICKY
            }
            ACTION_SYNC_LAN_PROXY -> {
                serviceScope.launch {
                    syncLanProxyState()
                }
            }
            ACTION_REFRESH_AND_SWITCH, ACTION_START, null -> {
                val epoch = connectionEpoch.incrementAndGet()
                val refresh = intent?.action == ACTION_REFRESH_AND_SWITCH
                val failedEndpoint = activeWarpEndpointForAlert
                val requireFresh = intent?.getBooleanExtra(EXTRA_FRESH_WARP, false) == true
                cancelHealthAlertNotification()
                startForegroundCompat(if (refresh) "正在刷新并切换节点…" else "正在连接…")
                val previous = connectJob
                previous?.cancel()
                statsJob?.cancel()
                healthMonitorJob?.cancel()
                connectJob = serviceScope.launch {
                    // Let the old attempt finish its native cleanup before probing the new peer.
                    if (previous != null && !previous.isCompleted && isCurrentEpoch(epoch)) {
                        runCatching { NativeVpnCore.stopVpn() }
                        previous.join()
                    }
                    if (!isCurrentEpoch(epoch)) return@launch
                    if (refresh) refreshAndSwitchWarpNode(epoch, failedEndpoint)
                    else startVpnInternal(epoch, requireFresh)
                }
            }
        }
        return START_STICKY
    }

    private fun isCurrentEpoch(epoch: Long): Boolean = connectionEpoch.get() == epoch

    private suspend fun startVpnInternal(epoch: Long, requireFresh: Boolean = false) {
        val mode = store.getProxyMode()
        if (!isCurrentEpoch(epoch)) return
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.CONNECTING,
                statusMessage = "正在准备 ${mode.label}…",
                mode = mode
            )
        }

        if (!NativeVpnCore.loaded) {
            fail(epoch, "内置原生 VPN 内核 (libvegshcore.so) 未加载")
            return
        }

        // Tear down any previous active tunnel cleanly before starting a new connection
        NativeVpnCore.stopLanProxySafe()
        runCatching { NativeVpnCore.stopVpn() }
        runCatching {
            activePfd?.close()
            activePfd = null
        }
        if (!isCurrentEpoch(epoch)) return

        try {
            val fresh = if (mode.usesWarpNodes(store.getWarpProtocol())) {
                if (WarpScanCoordinator.state.value.isScanning || store.getWarpNodes().isEmpty()) {
                    updateConnecting(epoch, "等待可用的 WARP 节点…")
                }
                WarpScanCoordinator.takeForConnection(store, warpRepo, requireFresh, serviceRequest = true)
            } else {
                // MASQUE and direct VPNGate do not need a new WireGuard peer.
                WarpScanCoordinator.stopForConnection(store)
                null
            }
            if (!isCurrentEpoch(epoch)) return
            when (mode) {
                ProxyMode.WARP_DIRECT -> startWarpDirect(epoch, fresh)
                ProxyMode.CHAIN_WARP_VPNGATE -> startChainWarpVpnGate(epoch, fresh)
                ProxyMode.CHAIN_WARP_PROTON -> startChainWarpProton(epoch, fresh)
                ProxyMode.VPNGATE_DIRECT -> startDirectVpnGate(epoch)
            }
        } catch (_: CancellationException) {
            // User clicked cancel/disconnect; forceStopAsync already reset state cleanly.
        } catch (t: Throwable) {
            if (isCurrentEpoch(epoch)) {
                fail(epoch, humanizeError(t.message ?: "VPN 启动异常"))
            }
        }
    }

    private data class VerifiedWarpSelection(
        val account: WarpAccount,
        val endpoint: WarpEndpoint,
        val googleRttMs: Long,
        val triedCount: Int
    )

    private suspend fun ensureWarpAccountAndVerifiedEndpoint(
        epoch: Long,
        useAwg: Boolean,
        fresh: WarpEndpoint?,
        direct: Boolean = false
    ): VerifiedWarpSelection {
        var account = store.getWarpAccount()
        if (account == null) {
            updateConnecting(epoch, "正在通过 Cloudflare WARP 官方接口注册账号…")
            account = warpRepo.registerAccount().getOrElse {
                throw IllegalStateException("WARP 账号注册失败: ${it.message}")
            }
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val manual = if (store.isAutoLowestWarp()) null else store.getManualWarpNode()
        val orderedCandidates = warpCandidates(store.getWarpNodes(), manual, fresh, direct)

        if (!store.isConnectivityCheckEnabled()) {
            val chosen = orderedCandidates.first()
            return VerifiedWarpSelection(
                account = account,
                endpoint = chosen,
                googleRttMs = -1L,
                triedCount = 1
            )
        }

        val protoName = if (useAwg) "AWG" else "WARP"
        var lastError = ""
        for ((index, ep) in orderedCandidates.withIndex()) {
            if (!isCurrentEpoch(epoch)) throw CancellationException()
            updateConnecting(
                epoch,
                "正在验证 $protoName · ${ep.address} (${index + 1}/${orderedCandidates.size})"
            )

            val probeCfg = WireGuardNativeConfig(
                privateKey = account.privateKey,
                peerPublicKey = account.peerPublicKey,
                endpoint = ep.address,
                addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
                addressV6 = account.addressV6,
                reserved = account.reserved,
                mtu = 1280,
                awgEnabled = useAwg,
                awgJc = 3,
                awgJmin = 64,
                awgJmax = 128
            )
            val probeResp = withContext(Dispatchers.IO) {
                NativeVpnCore.probeWarpGoogle204Parsed(
                    WarpGoogleProbeRequest(
                        warpConfig = probeCfg,
                        connectivityUrl = store.getConnectivityUrl(),
                        timeoutMs = 5000
                    )
                )
            }
            if (!isCurrentEpoch(epoch)) throw CancellationException()

            if (probeResp.ok) {
                return VerifiedWarpSelection(
                    account = account,
                    endpoint = ep,
                    googleRttMs = probeResp.rttMs,
                    triedCount = index + 1
                )
            }

            lastError = probeResp.error.ifBlank { "连通性测试超时" }
            if (index + 1 < orderedCandidates.size) {
                updateConnecting(
                    epoch,
                    "$protoName ${ep.address} 连通性测试失败，正在自动切换下一个节点 (${index + 2}/${orderedCandidates.size})…"
                )
            }
        }

        throw IllegalStateException(
            if (orderedCandidates.size == 1) "$protoName ${orderedCandidates.first().address} 不可用：$lastError"
            else "$protoName 连接失败：${orderedCandidates.size} 个节点不可用（$lastError）"
        )
    }

    private data class VerifiedMasqueSelection(
        val account: MasqueAccount,
        val config: MasqueNativeConfig,
        val transport: String,
        val googleRttMs: Long,
        val triedCount: Int
    )

    private suspend fun ensureMasqueAccountAndVerifiedEndpoint(epoch: Long): VerifiedMasqueSelection {
        var account: MasqueAccount = store.getMasqueAccount() ?: run {
            updateConnecting(epoch, "正在通过 Cloudflare 官方接口注册 MASQUE 账号…")
            warpRepo.registerMasqueAccount().getOrElse {
                throw IllegalStateException("MASQUE 账号注册失败: ${it.message}")
            }
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        data class MasqueCandidate(val endpoint: String, val useHttp2: Boolean)

        fun buildCandidates(acc: MasqueAccount): List<MasqueCandidate> = buildList {
            val seen = LinkedHashSet<String>()
            fun addUnique(host: String, port: Int, useHttp2: Boolean) {
                val h = host.trim()
                if (h.isBlank() || port <= 0) return
                val ep = if (h.contains(":")) "[$h]:$port" else "$h:$port"
                val key = "$ep|$useHttp2"
                if (seen.add(key)) {
                    add(MasqueCandidate(ep, useHttp2))
                }
            }

            val primaryHost = acc.endpointV4.ifBlank { "162.159.198.1" }
            val ports = acc.ports.filter { it > 0 }.ifEmpty { listOf(443, 8443, 4443, 500, 4500) }
            val mainPort = ports.firstOrNull() ?: 443

            // Primary H3/QUIC candidates (auto-fallback to H2/TCP inside native dialer too)
            addUnique(primaryHost, mainPort, false)
            addUnique("162.159.198.1", 443, false)
            addUnique("162.159.198.2", 443, false)
            for (p in ports) {
                if (p != mainPort) {
                    addUnique(primaryHost, p, false)
                }
            }
            // Explicit HTTP/2 over TCP/443 fallback
            addUnique(primaryHost, 443, true)
            addUnique("162.159.198.1", 443, true)
        }.take(6)

        fun buildCfg(acc: MasqueAccount, c: MasqueCandidate) = MasqueNativeConfig(
            privateKey = acc.privateKey,
            endpointPublicKey = acc.endpointPublicKey,
            endpoint = c.endpoint,
            addressV4 = acc.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = acc.addressV6,
            mtu = 1240,
            useHttp2 = c.useHttp2
        )

        var candidates = buildCandidates(account)

        if (!store.isConnectivityCheckEnabled()) {
            val first = candidates.first()
            return VerifiedMasqueSelection(
                account = account,
                config = buildCfg(account, first),
                transport = if (first.useHttp2) "H2/TCP" else "H3/QUIC",
                googleRttMs = -1L,
                triedCount = 1
            )
        }

        var retriedAuth = false
        var lastError = ""
        var index = 0
        while (index < candidates.size) {
            if (!isCurrentEpoch(epoch)) throw CancellationException()
            val cand = candidates[index]
            val protoTag = if (cand.useHttp2) "H2/TCP" else "H3/QUIC"
            updateConnecting(
                epoch,
                "正在连接 MASQUE 节点 ${index + 1}/${candidates.size} (${cand.endpoint} · $protoTag) 并测试连通性…"
            )
            val cfg = buildCfg(account, cand)
            val probeResp = withContext(Dispatchers.IO) {
                NativeVpnCore.probeMasqueGoogle204Parsed(
                    MasqueProbeRequest(
                        masqueConfig = cfg,
                        connectivityUrl = store.getConnectivityUrl(),
                        timeoutMs = 8500
                    )
                )
            }
            if (!isCurrentEpoch(epoch)) throw CancellationException()

            if (probeResp.ok) {
                val actualTransport = probeResp.transport.ifBlank { protoTag }
                val finalCfg = cfg.copy(useHttp2 = actualTransport.contains("H2", ignoreCase = true))
                return VerifiedMasqueSelection(
                    account = account,
                    config = finalCfg,
                    transport = actualTransport,
                    googleRttMs = probeResp.rttMs,
                    triedCount = index + 1
                )
            }

            lastError = probeResp.error.ifBlank { "MASQUE 连通性测试超时" }
            if (!retriedAuth && lastError.contains("access denied", ignoreCase = true)) {
                retriedAuth = true
                updateConnecting(epoch, "MASQUE 凭据已失效，正在自动重新注册…")
                val refreshed = warpRepo.registerMasqueAccount().getOrNull()
                if (refreshed != null) {
                    account = refreshed
                    candidates = buildCandidates(account)
                    index = 0
                    continue
                }
            }
            index++
        }

        throw IllegalStateException(
            "已依次尝试 ${candidates.size} 个 MASQUE 端点均未通过连通性测试（$lastError）"
        )
    }

    private suspend fun startWarpMasqueDirect(epoch: Long) {
        val selection = ensureMasqueAccountAndVerifiedEndpoint(epoch)
        val cfg = selection.config
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        updateConnecting(
            epoch,
            if (selection.googleRttMs > 0) {
                "连通性测试通过 (${selection.googleRttMs}ms)，正在建立 MASQUE 隧道 (${cfg.endpoint})…"
            } else {
                "正在建立 MASQUE 隧道 (${cfg.endpoint})…"
            }
        )

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh MASQUE",
            ipv4 = cfg.addressV4.ifBlank { "172.16.0.2" },
            ipv6 = cfg.addressV6,
            mtu = 1240,
            dnsServers = listOf("1.1.1.1", "1.0.0.1")
        )

        if (!isCurrentEpoch(epoch)) throw CancellationException()
        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        val res = NativeVpnCore.startMasqueConfig(tunFd, cfg)
        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val transport = res.getOrElse {
            throw it
        }

        val statusOverride = when {
            selection.googleRttMs > 0 ->
                "已连接 · MASQUE ($transport) · 延迟 ${selection.googleRttMs}ms"
            else ->
                "已连接 · MASQUE ($transport)"
        }

        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.WARP_DIRECT,
            warpEndpoint = cfg.endpoint,
            warpRttMs = selection.googleRttMs,
            exitNode = "Cloudflare WARP MASQUE (${cfg.endpoint} · $transport)",
            assignedIp = cfg.addressV4.ifBlank { "172.16.0.2" },
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startWarpDirect(epoch: Long, fresh: WarpEndpoint?) {
        val protocol = store.getWarpProtocol()
        if (protocol == WarpTransportProtocol.MASQUE) {
            startWarpMasqueDirect(epoch)
            return
        }

        val useAwg = protocol == WarpTransportProtocol.AWG
        val protoLabel = protocol.label
        val selection = ensureWarpAccountAndVerifiedEndpoint(epoch, useAwg, fresh, direct = true)
        val account = selection.account
        val endpoint = selection.endpoint
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        updateConnecting(
            epoch,
            if (selection.googleRttMs > 0) {
                "连通性测试通过 (${selection.googleRttMs}ms)，正在建立 $protoLabel 隧道 (${endpoint.address})…"
            } else {
                "正在建立 $protoLabel 隧道 (${endpoint.address})…"
            }
        )

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh $protoLabel",
            ipv4 = account.addressV4.ifBlank { "172.16.0.2" },
            ipv6 = account.addressV6,
            mtu = 1280,
            dnsServers = listOf("1.1.1.1", "1.0.0.1")
        )

        if (!isCurrentEpoch(epoch)) throw CancellationException()
        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        val wgCfg = WireGuardNativeConfig(
            privateKey = account.privateKey,
            peerPublicKey = account.peerPublicKey,
            endpoint = endpoint.address,
            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = account.addressV6,
            reserved = account.reserved,
            mtu = 1280,
            awgEnabled = useAwg,
            awgJc = 3,
            awgJmin = 64,
            awgJmax = 128
        )

        val res = NativeVpnCore.startWireGuardConfig(tunFd, wgCfg)
        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        if (res.isFailure) {
            throw res.exceptionOrNull() ?: IllegalStateException("$protoLabel 内核启动失败")
        }

        val statusOverride = when {
            selection.googleRttMs > 0 && selection.triedCount > 1 ->
                "已连接 · $protoLabel · 延迟 ${selection.googleRttMs}ms (自动切换至第 ${selection.triedCount} 个节点)"
            selection.googleRttMs > 0 ->
                "已连接 · $protoLabel · 延迟 ${selection.googleRttMs}ms"
            else ->
                "已连接 · $protoLabel"
        }

        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.WARP_DIRECT,
            warpEndpoint = endpoint.address,
            warpRttMs = if (selection.googleRttMs > 0) selection.googleRttMs else endpoint.rttMs,
            exitNode = "Cloudflare WARP $protoLabel (${endpoint.address})",
            assignedIp = account.addressV4.ifBlank { "172.16.0.2" },
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startChainWarpVpnGate(epoch: Long, fresh: WarpEndpoint?) {
        val selectedNode = store.getSelectedVpnGateNode()
        val cachedNodes = store.getCachedVpnGateNodes()

        // Build ordered failover candidate list:
        // 1) User-selected node first
        // 2) Prefer the same country, then residential and tested nodes.
        val candidateNodes: List<VpnGateNode> = buildList {
            if (selectedNode != null) {
                add(selectedNode)
            }
            val preferredCountry = selectedNode?.countryShort?.uppercase().orEmpty()
            val remaining = cachedNodes.filter { n ->
                selectedNode == null || n.nodeKey != selectedNode.nodeKey
            }
            val orderedRemaining = sortVpnGateNodes(remaining).sortedByDescending {
                preferredCountry.isNotBlank() && it.countryShort.equals(preferredCountry, ignoreCase = true)
            }
            addAll(orderedRemaining)
        }

        if (candidateNodes.isEmpty()) {
            throw IllegalStateException("请先在「出口连接」页刷新列表并选择一个链式出口节点")
        }

        val protocol = store.getWarpProtocol()
        val useMasque = protocol == WarpTransportProtocol.MASQUE
        val useAwg = protocol == WarpTransportProtocol.AWG
        var masqueSelection: VerifiedMasqueSelection? = null
        var wgSelection: VerifiedWarpSelection? = null
        if (useMasque) {
            masqueSelection = ensureMasqueAccountAndVerifiedEndpoint(epoch)
        } else {
            wgSelection = ensureWarpAccountAndVerifiedEndpoint(epoch, useAwg, fresh)
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val hop1Endpoint = if (useMasque) masqueSelection!!.config.endpoint else wgSelection!!.endpoint.address
        val hop1Rtt = if (useMasque) masqueSelection!!.googleRttMs else wgSelection!!.endpoint.rttMs
        val hop1ProtoLabel = protocol.label

        val firstNode = candidateNodes.first()
        val firstTitle = firstNode.ispLabel.ifBlank { firstNode.countryLong }
        updateConnecting(
            epoch,
            "链式第1跳：连接 WARP $hop1ProtoLabel ($hop1Endpoint) → 第2跳：$firstTitle (共 ${candidateNodes.size} 个候选节点，失败时自动切换)…"
        )

        val wgCfg = if (useMasque) {
            WireGuardNativeConfig("", "", "", "172.16.0.2", "", listOf(0, 0, 0), 1240)
        } else {
            val acc = wgSelection!!.account
            val ep = wgSelection.endpoint
            WireGuardNativeConfig(
                privateKey = acc.privateKey,
                peerPublicKey = acc.peerPublicKey,
                endpoint = ep.address,
                addressV4 = acc.addressV4.ifBlank { "172.16.0.2" },
                addressV6 = acc.addressV6,
                reserved = acc.reserved,
                mtu = 1280,
                awgEnabled = useAwg,
                awgJc = 3,
                awgJmin = 64,
                awgJmax = 128
            )
        }

        val chainReq = ChainConnectRequest(
            warpConfig = wgCfg,
            useMasque = useMasque,
            masqueConfig = masqueSelection?.config,
            candidates = candidateNodes.map { n ->
                ChainVpnGateCandidate(
                    hostName = n.hostName,
                    ip = n.ip,
                    remoteHost = n.remoteHost,
                    remotePort = n.remotePort,
                    ispLabel = n.ispLabel,
                    countryLong = n.countryLong,
                    ovpnDecoded = n.ovpnDecoded
                )
            },
            connectivityUrl = store.getConnectivityUrl(),
            skipConnectivity = !store.isConnectivityCheckEnabled(),
            pingTimeoutMs = 5000
        )

        val phasePoller = pollConnectingPhase(epoch)

        val chainResp = try {
            NativeVpnCore.prepareChainWarpVpnGateAutoParsed(chainReq)
        } finally {
            phasePoller.cancel()
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        if (!chainResp.ok || chainResp.assignedIp.isBlank()) {
            throw IllegalStateException(
                humanizeError(chainResp.error.ifBlank { "链式代理连接失败" })
            )
        }

        val winIndex = chainResp.selectedIndex.coerceIn(0, candidateNodes.lastIndex)
        // A handshake with checks disabled must not rewrite a measured latency.
        val winner = candidateNodes[winIndex]
        val winningNode = if (chainResp.google204Ms > 0) {
            winner.copy(google204Ms = chainResp.google204Ms, google204Tested = true)
        } else winner
        store.setSelectedVpnGateNode(winningNode)
        if (cachedNodes.isNotEmpty()) {
            val updated = sortVpnGateNodes(
                cachedNodes.map { n ->
                    if (n.nodeKey == winningNode.nodeKey) winningNode else n
                }
            )
            store.saveCachedVpnGateNodes(updated)
        }

        val assignedIp = chainResp.assignedIp
        updateConnecting(
            epoch,
            if (chainResp.google204Ms > 0) "连通性测试通过 (${chainResp.google204Ms}ms)，正在绑定系统 VPN 接口…"
            else "正在绑定系统 VPN 接口…"
        )

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh Chain (${winningNode.hostName})",
            ipv4 = assignedIp,
            ipv6 = "",
            mtu = 1400,
            dnsServers = listOf("1.1.1.1", "8.8.8.8")
        )

        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        NativeVpnCore.attachTunToOpenVpnResult(tunFd).getOrElse {
            runCatching { NativeVpnCore.stopVpn() }
            throw IllegalStateException("绑定链式 TUN 失败: ${it.message}")
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        val exitTitle = buildString {
            if (winningNode.ispLabel.isNotBlank()) append(winningNode.ispLabel).append(" · ")
            append(winningNode.displayEndpoint)
            if (chainResp.google204Ms > 0) {
                append(" · ").append(chainResp.google204Ms).append("ms")
            }
        }
        val statusOverride = buildString {
            append("已连接 · $hop1ProtoLabel → OpenVPN")
            if (chainResp.google204Ms > 0) append(" (${chainResp.google204Ms}ms)")
            if (chainResp.triedCount > 1) append(" (自动切换至第 ${chainResp.triedCount} 个节点)")
        }
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.CHAIN_WARP_VPNGATE,
            warpEndpoint = hop1Endpoint,
            warpRttMs = hop1Rtt,
            exitNode = exitTitle,
            assignedIp = assignedIp,
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startChainWarpProton(epoch: Long, fresh: WarpEndpoint?) {
        val protocol = store.getWarpProtocol()
        val useMasque = protocol == WarpTransportProtocol.MASQUE
        val useAwg = protocol == WarpTransportProtocol.AWG
        var masqueSelection: VerifiedMasqueSelection? = null
        var wgSelection: VerifiedWarpSelection? = null
        if (useMasque) {
            masqueSelection = ensureMasqueAccountAndVerifiedEndpoint(epoch)
        } else {
            wgSelection = ensureWarpAccountAndVerifiedEndpoint(epoch, useAwg, fresh)
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val hop1Endpoint = if (useMasque) masqueSelection!!.config.endpoint else wgSelection!!.endpoint.address
        val hop1Rtt = if (useMasque) masqueSelection!!.googleRttMs else wgSelection!!.endpoint.rttMs
        val hop1ProtoLabel = protocol.label

        val protonAccount = store.getProtonAccount() ?: ProtonGuestAccount()
        val country = store.getProtonExitCountry().trim().uppercase()
        val selectedServer = store.getSelectedProtonServer()?.takeIf {
            country.isEmpty() || it.countryCode == country
        }
        val candidates = protonCandidates(store.getCachedProtonServers(), selectedServer, country)
        val firstLabel = when {
            selectedServer != null -> selectedServer.name
            country.isNotBlank() -> ProtonRepository.countryDisplayName(country)
            else -> "自动选择"
        }
        updateConnecting(epoch, "WARP → Proton · $firstLabel")

        val wgCfg = if (useMasque) {
            WireGuardNativeConfig("", "", "", "172.16.0.2", "", listOf(0, 0, 0), 1240)
        } else {
            val acc = wgSelection!!.account
            val ep = wgSelection.endpoint
            WireGuardNativeConfig(
                privateKey = acc.privateKey,
                peerPublicKey = acc.peerPublicKey,
                endpoint = ep.address,
                addressV4 = acc.addressV4.ifBlank { "172.16.0.2" },
                addressV6 = acc.addressV6,
                reserved = acc.reserved,
                mtu = 1420,
                awgEnabled = useAwg,
                awgJc = 3,
                awgJmin = 64,
                awgJmax = 128
            )
        }

        val chainReq = ChainProtonRequest(
            warpConfig = wgCfg,
            useMasque = useMasque,
            masqueConfig = masqueSelection?.config,
            account = protonAccount,
            candidates = candidates,
            exitCountry = country,
            serverPinned = selectedServer != null,
            serversFetchedAt = store.getProtonServersFetchedAt(),
            connectivityUrl = store.getConnectivityUrl(),
            skipConnectivity = !store.isConnectivityCheckEnabled(),
            pingTimeoutMs = 7000
        )

        val phasePoller = pollConnectingPhase(epoch)

        val chainResp = try {
            NativeVpnCore.prepareChainWarpProtonParsed(chainReq)
        } finally {
            phasePoller.cancel()
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        chainResp.updatedAccount?.takeIf { it.isValid }?.let { updated ->
            store.saveProtonAccount(updated)
        }
        chainResp.updatedServers?.takeIf { it.isNotEmpty() }?.let { updatedList ->
            store.saveCachedProtonServers(updatedList)
        }

        val activeProtonAccount = chainResp.updatedAccount?.takeIf { it.isValid }
            ?: store.getProtonAccount()
            ?: protonAccount

        val winningNode = chainResp.selectedServer
        if (!chainResp.ok || winningNode == null || activeProtonAccount.wgPrivateKeyBase64.isBlank()) {
            throw IllegalStateException(
                humanizeError(chainResp.error.ifBlank { "WARP → Proton VPN 链式连接失败" })
            )
        }

        if (country.isNotBlank() && winningNode.countryCode != country) {
            throw IllegalStateException("Proton 返回的节点不在所选地区")
        }
        if (selectedServer != null) store.setSelectedProtonServer(winningNode)

        val assignedIp = chainResp.assignedIp.ifBlank { "10.2.0.2" }
        val latency = if (chainResp.google204Ms > 0) " · 延迟 ${chainResp.google204Ms} ms" else ""
        updateConnecting(epoch, "Proton ${winningNode.name}$latency")

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh Proton (${winningNode.name})",
            ipv4 = assignedIp,
            ipv6 = "",
            mtu = 1280,
            dnsServers = listOf("10.2.0.1", "1.1.1.1")
        )

        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        val attachReq = AttachProtonRequest(
            wgPrivateKeyBase64 = activeProtonAccount.wgPrivateKeyBase64,
            peerPublicKey = winningNode.x25519PublicKey,
            entryIp = winningNode.entryIp,
            port = if (winningNode.port > 0) winningNode.port else 51820,
            mtu = 1280
        )

        NativeVpnCore.attachTunToProtonResult(tunFd, attachReq).getOrElse {
            runCatching { NativeVpnCore.stopVpn() }
            throw IllegalStateException("绑定 Proton 链式 TUN 失败: ${it.message}")
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        val regionName = ProtonRepository.countryDisplayName(winningNode.exitCountry)
        val exitTitle = buildString {
            append("Proton ").append(winningNode.name).append(" · ").append(regionName)
            if (winningNode.city.isNotBlank()) {
                append(" ").append(winningNode.city)
            }
            if (chainResp.regionRttMs > 0) {
                append(" · 地区延迟 ").append(chainResp.regionRttMs).append(" ms")
            }
            append(" · 负载 ").append(winningNode.load).append('%')
        }
        val statusOverride = "已连接 · $hop1ProtoLabel → Proton VPN$latency"
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.CHAIN_WARP_PROTON,
            warpEndpoint = hop1Endpoint,
            warpRttMs = hop1Rtt,
            exitNode = exitTitle,
            assignedIp = assignedIp,
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startDirectVpnGate(epoch: Long) {
        val vgNode = store.getSelectedVpnGateNode()
            ?: throw IllegalStateException("请先在「VPNGate」页选择一个节点")

        updateConnecting(epoch, "正在直连 VPNGate (${vgNode.displayEndpoint})…")

        val phasePoller = pollConnectingPhase(epoch)

        val watchdog = serviceScope.launch {
            delay(22_000L)
            if (isCurrentEpoch(epoch)) {
                runCatching { NativeVpnCore.stopVpn() }
            }
        }

        val assignedIp = try {
            NativeVpnCore.prepareDirectVpnGateConfig(vgNode.ovpnDecoded).getOrElse {
                if (!isCurrentEpoch(epoch)) throw CancellationException()
                throw IllegalStateException(humanizeError(it.message ?: "VPNGate OpenVPN 握手失败"))
            }
        } finally {
            watchdog.cancel()
            phasePoller.cancel()
        }

        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh VPNGate (${vgNode.hostName})",
            ipv4 = assignedIp,
            ipv6 = "",
            mtu = 1400,
            dnsServers = listOf("1.1.1.1", "8.8.8.8")
        )

        val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN TUN 接口")
        if (!isCurrentEpoch(epoch)) {
            runCatching { pfd.close() }
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        val tunFd = pfd.detachFd()

        NativeVpnCore.attachTunToOpenVpnResult(tunFd).getOrElse {
            runCatching { NativeVpnCore.stopVpn() }
            throw IllegalStateException("绑定 OpenVPN TUN 失败: ${it.message}")
        }

        val exitTitle = buildString {
            if (vgNode.ispLabel.isNotBlank()) append(vgNode.ispLabel).append(" · ")
            append(vgNode.displayEndpoint)
        }
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.VPNGATE_DIRECT,
            warpEndpoint = "",
            warpRttMs = -1L,
            exitNode = exitTitle,
            assignedIp = assignedIp
        )
    }

    private fun humanizeError(raw: String): String {
        return when {
            raw.contains("bad auth", ignoreCase = true) ->
                "VPNGate 节点拒绝连接（该志愿节点可能已满载或拒绝认证），请在「VPNGate」页换一个节点重试"
            raw.contains("context deadline exceeded", ignoreCase = true) ->
                "节点握手超时（${raw.take(80)}），建议换一个延迟更低的节点重试"
            else -> raw
        }
    }

    private fun buildBaseVpnBuilder(
        sessionName: String,
        ipv4: String,
        ipv6: String,
        mtu: Int,
        dnsServers: List<String>
    ): Builder {
        val builder = Builder()
            .setSession(sessionName)
            .setMtu(mtu)
            .addAddress(ipv4, 32)
            .addRoute("0.0.0.0", 0)

        if (ipv6.isNotBlank()) {
            try {
                builder.addAddress(ipv6, 128)
                builder.addRoute("::", 0)
            } catch (_: Throwable) {
                // Ignore if device/kernel rejects IPv6 address
            }
        }

        for (dns in dnsServers) {
            try {
                builder.addDnsServer(dns)
            } catch (_: Throwable) {
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        applyPerAppRules(builder)
        return builder
    }

    private fun applyPerAppRules(builder: Builder) {
        val perAppMode = store.getPerAppMode()
        val checked = store.getCheckedPackages()

        when (perAppMode) {
            PerAppMode.BYPASS_CHECKED -> {
                safeDisallow(builder, packageName)
                for (pkg in checked) {
                    if (pkg != packageName) {
                        safeDisallow(builder, pkg)
                    }
                }
            }
            PerAppMode.PROXY_CHECKED -> {
                var addedAny = false
                for (pkg in checked) {
                    if (pkg != packageName && safeAllow(builder, pkg)) {
                        addedAny = true
                    }
                }
                if (!addedAny) {
                    safeDisallow(builder, packageName)
                }
            }
            PerAppMode.GLOBAL_ALL -> {
                safeDisallow(builder, packageName)
            }
        }
    }

    private fun safeDisallow(builder: Builder, pkg: String) {
        try {
            builder.addDisallowedApplication(pkg)
        } catch (_: Throwable) {
        }
    }

    private fun safeAllow(builder: Builder, pkg: String): Boolean {
        return try {
            builder.addAllowedApplication(pkg)
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun onTunnelConnected(
        epoch: Long,
        mode: ProxyMode,
        warpEndpoint: String,
        warpRttMs: Long,
        exitNode: String,
        assignedIp: String,
        customStatusMessage: String? = null
    ) {
        if (!isCurrentEpoch(epoch)) return
        cancelHealthAlertNotification()
        activeWarpEndpointForAlert = warpEndpoint
        val now = System.currentTimeMillis()
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.CONNECTED,
                statusMessage = customStatusMessage ?: "已连接 · ${mode.protocolDesc}",
                mode = mode,
                activeWarpEndpoint = warpEndpoint,
                activeWarpRttMs = warpRttMs,
                activeExitNode = exitNode,
                assignedIp = assignedIp,
                connectedSinceMs = now
            )
        }
        updateNotification("已连接 (${mode.protocolDesc}) · $exitNode")
        serviceScope.launch {
            if (isCurrentEpoch(epoch)) {
                syncLanProxyState()
            }
        }
        startStatsPolling(epoch)
        startHealthMonitor(epoch, warpEndpoint, exitNode)
    }

    private fun syncLanProxyState() {
        val runtime = VpnRuntimeState.snapshot.value
        if (runtime.state == ConnectionState.CONNECTED && store.isLanProxyEnabled()) {
            val port = store.getLanProxyPort()
            NativeVpnCore.startLanProxySafe(port)
        } else {
            NativeVpnCore.stopLanProxySafe()
        }
    }

    private fun startHealthMonitor(epoch: Long, warpEndpoint: String, exitNode: String) {
        healthMonitorJob?.cancel()
        healthMonitorJob = serviceScope.launch {
            val node = warpEndpoint.ifBlank { exitNode }.ifBlank { "当前节点" }
            var initialized = false
            store.connectivityChanges().onEach {
                // Unblock any old JNI read before collectLatest waits for it to finish.
                if (initialized && isCurrentEpoch(epoch)) NativeVpnCore.cancelActivePing()
            }.collectLatest settings@{ url ->
                if (!isCurrentEpoch(epoch)) return@settings
                var checkNow = initialized
                initialized = true
                cancelHealthAlertNotification()
                if (url == null) return@settings
                var alerted = false
                fun stillCurrent() = isCurrentEpoch(epoch) && store.activeConnectivityUrl() == url
                VpnRuntimeState.uiInForeground.collectLatest { foreground ->
                    while (currentCoroutineContext().isActive && stillCurrent()) {
                        // Applying a new URL takes effect on this tunnel without reconnecting.
                        if (checkNow) yield() else delay(if (foreground) 5_000L else 30_000L)
                        checkNow = false
                        currentCoroutineContext().ensureActive()
                        if (!stillCurrent()) break
                        val first = NativeVpnCore.pingActiveConnectivityParsed(url, 4500)
                        currentCoroutineContext().ensureActive()
                        if (!stillCurrent()) break
                        if (first.ok) {
                            if (alerted) cancelHealthAlertNotification()
                            alerted = false
                            continue
                        }
                        if (alerted) continue
                        delay(1000L)
                        if (!stillCurrent()) break
                        val second = NativeVpnCore.pingActiveConnectivityParsed(url, 4000)
                        currentCoroutineContext().ensureActive()
                        if (!second.ok && stillCurrent()) {
                            alerted = true
                            showNodeUnreachableAlert(node)
                        }
                    }
                }
            }
        }
    }

    private suspend fun refreshAndSwitchWarpNode(epoch: Long, failedEndpoint: String) {
        val mode = store.getProxyMode()
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.CONNECTING,
                statusMessage = "正在刷新 WARP 节点并切换…",
                mode = mode
            )
        }
        updateNotification("正在刷新 WARP 节点并切换…")

        // Stop old broken tunnel first so scan runs cleanly over underlying network
        NativeVpnCore.stopLanProxySafe()
        runCatching { NativeVpnCore.stopVpn() }
        runCatching {
            activePfd?.close()
            activePfd = null
        }
        if (!isCurrentEpoch(epoch)) return

        try {
            WarpScanCoordinator.stopForConnection(store)
            if (!isCurrentEpoch(epoch)) return
            val scanRes = warpRepo.scanEndpoints(
                fullScan = false,
                scope = store.getWarpScanScope(),
                persistResult = true,
                onProgress = { p ->
                    if (isCurrentEpoch(epoch) && p.found > 0) {
                        updateConnecting(epoch, "正在刷新 WARP 节点… 已发现 ${p.found} 个")
                    }
                }
            )
            if (!isCurrentEpoch(epoch)) return

            val scanned = scanRes.getOrElse { emptyList() }
            if (scanned.isNotEmpty()) {
                val cleanFailed = failedEndpoint.trim()
                val preferred = scanned.firstOrNull {
                    it.address.isNotBlank() && !cleanFailed.contains(it.address)
                } ?: scanned.first()

                if (!store.isAutoLowestWarp() || cleanFailed.contains(scanned.first().address)) {
                    store.setAutoLowestWarp(false)
                    store.setManualWarpNode(preferred)
                }
                updateConnecting(epoch, "已找到新节点 ${preferred.address}，正在重连…")
            } else {
                updateConnecting(epoch, "未扫描到新节点，正在尝试重新连接…")
            }

            if (isCurrentEpoch(epoch)) {
                startVpnInternal(epoch)
            }
        } catch (_: CancellationException) {
            // Cancelled by user stop/new connect
        } catch (t: Throwable) {
            if (isCurrentEpoch(epoch)) {
                fail(epoch, humanizeError(t.message ?: "刷新并切换节点失败"))
            }
        }
    }

    private fun pollConnectingPhase(epoch: Long): Job = serviceScope.launch {
        var previous = ""
        while (isActive && isCurrentEpoch(epoch)) {
            delay(if (VpnRuntimeState.isUiInForeground) 300L else 1500L)
            if (!isCurrentEpoch(epoch)) break
            val phase = NativeVpnCore.getStatsParsed(includeTraffic = false).phase
            if (isActive && phase.isNotBlank() && phase != previous) {
                previous = phase
                updateConnecting(epoch, phase)
            }
        }
    }

    private fun startStatsPolling(epoch: Long) {
        statsJob?.cancel()
        statsJob = serviceScope.launch {
            // Only the home tab shows counters. Leaving it cancels the 1s timer;
            // the lightweight liveness check does not read WireGuard configuration.
            VpnRuntimeState.trafficVisible.collectLatest { visible ->
                var lastAt = 0L
                var lastRx = 0L
                var lastTx = 0L
                while (currentCoroutineContext().isActive && isCurrentEpoch(epoch)) {
                    if (!visible) delay(10_000L) else if (lastAt != 0L) delay(1_000L)
                    if (!isCurrentEpoch(epoch)) break
                    val st = NativeVpnCore.getStatsParsed(includeTraffic = visible)
                    currentCoroutineContext().ensureActive()
                    if (!isCurrentEpoch(epoch)) break
                    if (!st.running) {
                        if (st.lastError.isNotBlank()) fail(epoch, humanizeError(st.lastError))
                        else forceStopAsync()
                        break
                    }
                    if (!visible) continue
                    val now = SystemClock.elapsedRealtime()
                    val elapsed = (now - lastAt).coerceAtLeast(1L)
                    fun rate(delta: Long) = if (lastAt == 0L) 0L else delta.coerceAtLeast(0L) * 1000L / elapsed
                    val rxSpeed = rate(st.rxBytes - lastRx)
                    val txSpeed = rate(st.txBytes - lastTx)
                    lastAt = now
                    lastRx = st.rxBytes
                    lastTx = st.txBytes
                    VpnRuntimeState.update { current ->
                        if (!isCurrentEpoch(epoch) || current.state != ConnectionState.CONNECTED ||
                            (current.rxBytes == st.rxBytes && current.txBytes == st.txBytes &&
                                current.rxSpeedBps == rxSpeed && current.txSpeedBps == txSpeed)
                        ) current else current.copy(
                            rxBytes = st.rxBytes, txBytes = st.txBytes,
                            rxSpeedBps = rxSpeed, txSpeedBps = txSpeed
                        )
                    }
                }
            }
        }
    }

    private fun updateConnecting(epoch: Long, msg: String) {
        if (!isCurrentEpoch(epoch)) return
        VpnRuntimeState.update {
            if (it.state == ConnectionState.CONNECTING) {
                it.copy(statusMessage = msg)
            } else {
                it
            }
        }
        updateNotification(msg)
    }

    private fun fail(epoch: Long, reason: String) {
        if (!isCurrentEpoch(epoch)) return
        statsJob?.cancel()
        healthMonitorJob?.cancel()
        cancelHealthAlertNotification()
        serviceScope.launch {
            NativeVpnCore.stopLanProxySafe()
            runCatching { NativeVpnCore.stopVpn() }
        }
        VpnRuntimeState.update {
            it.copy(
                state = ConnectionState.ERROR,
                statusMessage = "连接失败",
                errorDetail = reason
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /**
     * Instant, non-blocking force-stop safe to invoke on Android Main Thread.
     * Immediately updates UI to DISCONNECTED and aborts native handshakes off-thread.
     */
    private fun forceStopAsync() {
        val stopEpoch = connectionEpoch.incrementAndGet()
        connectJob?.cancel()
        statsJob?.cancel()
        healthMonitorJob?.cancel()
        cancelHealthAlertNotification()

        // Immediately reflect DISCONNECTED in UI so the button is responsive right away
        VpnRuntimeState.update {
            VpnRuntimeSnapshot(
                state = ConnectionState.DISCONNECTED,
                statusMessage = "未连接",
                mode = store.getProxyMode()
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)

        // Abort native Go handshake & tear down tunnel off the Main Thread
        serviceScope.launch(Dispatchers.IO) {
            NativeVpnCore.stopLanProxySafe()
            runCatching { NativeVpnCore.stopVpn() }
            runCatching {
                activePfd?.close()
                activePfd = null
            }
            if (isCurrentEpoch(stopEpoch)) {
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        forceStopAsync()
        super.onRevoke()
    }

    override fun onDestroy() {
        connectionEpoch.incrementAndGet()
        statsJob?.cancel()
        healthMonitorJob?.cancel()
        connectJob?.cancel()
        cancelHealthAlertNotification()
        // Never block Main Thread on destroy
        Thread {
            NativeVpnCore.stopLanProxySafe()
            runCatching { NativeVpnCore.stopVpn() }
        }.start()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Vegsh VPN 状态",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Vegsh 内置 WireGuard / 链式代理隧道运行通知"
            }
            nm.createNotificationChannel(ch)

            val alertCh = NotificationChannel(
                CHANNEL_ALERT_ID,
                "Vegsh 节点异常提醒",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "VPN 节点不可用时提醒"
            }
            nm.createNotificationChannel(alertCh)
        }
    }

    private fun showNodeUnreachableAlert(nodeDisplay: String) {
        val openIntent = PendingIntent.getActivity(
            this, 10,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val refreshSwitchIntent = PendingIntent.getService(
            this, 11,
            Intent(this, VegshVpnService::class.java).apply {
                action = ACTION_REFRESH_AND_SWITCH
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERT_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle("当前节点可能无法使用")
            .setContentText("节点 $nodeDisplay 连通性测试失败")
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .addAction(0, "刷新并切换", refreshSwitchIntent)
            .build()
        val nm = getSystemService(NotificationManager::class.java)
        runCatching { nm.notify(ALERT_NOTIF_ID, notif) }
    }

    private fun cancelHealthAlertNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        runCatching { nm.cancel(ALERT_NOTIF_ID) }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, VegshVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_key)
            .setContentTitle("Vegsh VPN")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "断开连接", stopIntent)
            .build()
    }

    private fun startForegroundCompat(text: String) {
        val notif = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    companion object {
        const val EXTRA_FRESH_WARP = "com.vegsh.vpn.EXTRA_FRESH_WARP"
        const val ACTION_START = "com.vegsh.vpn.ACTION_START"
        const val ACTION_STOP = "com.vegsh.vpn.ACTION_STOP"
        const val ACTION_SYNC_LAN_PROXY = "com.vegsh.vpn.ACTION_SYNC_LAN_PROXY"
        const val ACTION_REFRESH_AND_SWITCH = "com.vegsh.vpn.ACTION_REFRESH_AND_SWITCH"
        private const val CHANNEL_ID = "vegsh_vpn_channel"
        private const val CHANNEL_ALERT_ID = "vegsh_vpn_alert_channel"
        private const val NOTIF_ID = 1001
        private const val ALERT_NOTIF_ID = 1002
    }
}
