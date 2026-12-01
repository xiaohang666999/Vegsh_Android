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
import androidx.core.app.NotificationCompat
import com.vegsh.vpn.R
import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.data.AttachProtonRequest
import com.vegsh.vpn.data.ChainConnectRequest
import com.vegsh.vpn.data.ChainProtonRequest
import com.vegsh.vpn.data.ChainVpnGateCandidate
import com.vegsh.vpn.data.PerAppMode
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProtonGuestAccount
import com.vegsh.vpn.data.ProtonRepository
import com.vegsh.vpn.data.ProtonServerNode
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.VpnGateNode
import com.vegsh.vpn.data.VpnGateRepository
import com.vegsh.vpn.data.WarpAccount
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WireGuardNativeConfig
import com.vegsh.vpn.ui.MainActivity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

class VegshVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository

    private val connectionEpoch = AtomicLong(0L)

    @Volatile
    private var statsJob: Job? = null

    @Volatile
    private var connectJob: Job? = null

    @Volatile
    private var activePfd: ParcelFileDescriptor? = null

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
            ACTION_START, null -> {
                val epoch = connectionEpoch.incrementAndGet()
                startForegroundCompat("正在初始化 Vegsh VPN 内核…")
                connectJob?.cancel()
                statsJob?.cancel()
                connectJob = serviceScope.launch {
                    startVpnInternal(epoch)
                }
            }
        }
        return START_STICKY
    }

    private fun isCurrentEpoch(epoch: Long): Boolean = connectionEpoch.get() == epoch

    private suspend fun startVpnInternal(epoch: Long) {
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
        runCatching { NativeVpnCore.stopVpn() }
        runCatching {
            activePfd?.close()
            activePfd = null
        }
        if (!isCurrentEpoch(epoch)) return

        try {
            when (mode) {
                ProxyMode.WARP_DIRECT -> startWarpDirect(epoch)
                ProxyMode.CHAIN_WARP_VPNGATE -> startChainWarpVpnGate(epoch)
                ProxyMode.CHAIN_WARP_PROTON -> startChainWarpProton(epoch)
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

    private suspend fun ensureWarpAccountAndEndpoint(epoch: Long): Pair<WarpAccount, WarpEndpoint> {
        var account = store.getWarpAccount()
        if (account == null) {
            updateConnecting(epoch, "正在通过 Cloudflare WARP 官方接口注册账号…")
            account = warpRepo.registerAccount().getOrElse {
                throw IllegalStateException("WARP 账号注册失败: ${it.message}")
            }
        }
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val autoLowest = store.isAutoLowestWarp()
        val chosen: WarpEndpoint = if (autoLowest) {
            var nodes = store.getWarpNodes()
            if (nodes.isEmpty()) {
                updateConnecting(epoch, "正在自动扫描延迟最低的 WARP 节点…")
                nodes = warpRepo.scanEndpoints(fullScan = false) {}.getOrDefault(emptyList())
            }
            nodes.minByOrNull { it.rttMs } ?: WarpEndpoint("162.159.192.1", 2408, -1L)
        } else {
            store.getManualWarpNode()
                ?: store.getWarpNodes().minByOrNull { it.rttMs }
                ?: WarpEndpoint("162.159.192.1", 2408, -1L)
        }

        return account to chosen
    }

    private suspend fun startWarpDirect(epoch: Long) {
        val (account, endpoint) = ensureWarpAccountAndEndpoint(epoch)
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        updateConnecting(epoch, "正在建立 WireGuard 隧道 (${endpoint.address})…")

        val builder = buildBaseVpnBuilder(
            sessionName = "Vegsh WireGuard",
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
            mtu = 1280
        )

        val res = NativeVpnCore.startWireGuardConfig(tunFd, wgCfg)
        if (!isCurrentEpoch(epoch)) {
            runCatching { NativeVpnCore.stopVpn() }
            throw CancellationException()
        }
        if (res.isFailure) {
            throw res.exceptionOrNull() ?: IllegalStateException("WireGuard 内核启动失败")
        }

        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.WARP_DIRECT,
            warpEndpoint = endpoint.address,
            warpRttMs = endpoint.rttMs,
            exitNode = "Cloudflare WARP (${endpoint.address})",
            assignedIp = account.addressV4.ifBlank { "172.16.0.2" }
        )
    }

    private suspend fun startChainWarpVpnGate(epoch: Long) {
        val selectedNode = store.getSelectedVpnGateNode()
        val cachedNodes = store.getCachedVpnGateNodes()

        // Build ordered failover candidate list:
        // 1) User-selected node first
        // 2) Remaining cached nodes (prioritizing 204-passing + same country as selected)
        val candidateNodes: List<VpnGateNode> = buildList {
            if (selectedNode != null) {
                add(selectedNode)
            }
            val preferredCountry = selectedNode?.countryShort?.uppercase().orEmpty()
            val remaining = cachedNodes.filter { n ->
                selectedNode == null || n.nodeKey != selectedNode.nodeKey
            }
            val orderedRemaining = remaining.sortedWith(
                compareByDescending<VpnGateNode> { it.passedGoogle204 }
                    .thenByDescending {
                        preferredCountry.isNotBlank() && it.countryShort.equals(preferredCountry, ignoreCase = true)
                    }
                    .thenBy { if (it.passedGoogle204) it.google204Ms else Long.MAX_VALUE }
                    .thenByDescending { !it.google204Tested }
                    .thenBy { if (it.liveRttMs > 0) it.liveRttMs else Long.MAX_VALUE }
                    .thenByDescending { it.score }
            )
            addAll(orderedRemaining)
        }

        if (candidateNodes.isEmpty()) {
            throw IllegalStateException("请先在「VPNGate」页刷新列表并选择一个链式出口节点")
        }

        val (account, endpoint) = ensureWarpAccountAndEndpoint(epoch)
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val firstNode = candidateNodes.first()
        val firstTitle = firstNode.ispLabel.ifBlank { firstNode.countryLong }
        updateConnecting(
            epoch,
            "链式第1跳：连接 WARP (${endpoint.address}) → 第2跳：$firstTitle (共 ${candidateNodes.size} 个候选节点，自动 204 切换)…"
        )

        val wgCfg = WireGuardNativeConfig(
            privateKey = account.privateKey,
            peerPublicKey = account.peerPublicKey,
            endpoint = endpoint.address,
            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = account.addressV6,
            reserved = account.reserved,
            mtu = 1280
        )

        val chainReq = ChainConnectRequest(
            warpConfig = wgCfg,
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
            pingTimeoutMs = 5000
        )

        // Poll native kernel phase live so user watches Hop-1 -> Hop-2 -> Google 204 -> auto-failover
        val phasePoller = serviceScope.launch {
            while (isActive && isCurrentEpoch(epoch)) {
                delay(300)
                val phase = NativeVpnCore.getStatsParsed().phase
                if (phase.isNotBlank() && isCurrentEpoch(epoch)) {
                    updateConnecting(epoch, phase)
                }
            }
        }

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
        val winningNode = candidateNodes[winIndex].copy(
            google204Ms = chainResp.google204Ms,
            google204Tested = true
        )
        // Persist winning node & its verified Google 204 latency
        store.setSelectedVpnGateNode(winningNode)
        if (cachedNodes.isNotEmpty()) {
            val updated = VpnGateRepository.sortNodesWith204Priority(
                cachedNodes.map { n ->
                    if (n.nodeKey == winningNode.nodeKey) winningNode else n
                }
            )
            store.saveCachedVpnGateNodes(updated)
        }

        val assignedIp = chainResp.assignedIp
        updateConnecting(
            epoch,
            "连通性测试通过 (${chainResp.google204Ms}ms)，正在绑定系统 VPN 接口…"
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
        val statusOverride = if (chainResp.triedCount > 1) {
            "已连接 · ${chainResp.google204Ms}ms (自动切换至第 ${chainResp.triedCount} 个节点)"
        } else {
            "已连接 · WireGuard → OpenVPN (${chainResp.google204Ms}ms)"
        }
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.CHAIN_WARP_VPNGATE,
            warpEndpoint = endpoint.address,
            warpRttMs = endpoint.rttMs,
            exitNode = exitTitle,
            assignedIp = assignedIp,
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startChainWarpProton(epoch: Long) {
        val (account, endpoint) = ensureWarpAccountAndEndpoint(epoch)
        if (!isCurrentEpoch(epoch)) throw CancellationException()

        val protonAccount = store.getProtonAccount() ?: ProtonGuestAccount()
        val selectedServer = store.getSelectedProtonServer()
        val cachedServers = store.getCachedProtonServers()

        val candidates: List<ProtonServerNode> = buildList {
            if (selectedServer != null) {
                add(selectedServer)
            }
            val preferredCountry = selectedServer?.exitCountry.orEmpty()
            val remaining = cachedServers.filter { n ->
                selectedServer == null || n.nodeKey != selectedServer.nodeKey
            }.sortedWith(
                compareByDescending<ProtonServerNode> {
                    preferredCountry.isNotBlank() && it.exitCountry.equals(preferredCountry, ignoreCase = true)
                }.thenBy { it.score }.thenBy { it.load }
            )
            addAll(remaining)
        }

        val firstLabel = selectedServer?.let { "${it.name} (${ProtonRepository.countryDisplayName(it.exitCountry)})" }
            ?: "自动注册游客账号并挑选免费节点"
        updateConnecting(
            epoch,
            "链式第1跳：连接 WARP (${endpoint.address}) → 第2跳：Proton VPN ($firstLabel)…"
        )

        val wgCfg = WireGuardNativeConfig(
            privateKey = account.privateKey,
            peerPublicKey = account.peerPublicKey,
            endpoint = endpoint.address,
            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = account.addressV6,
            reserved = account.reserved,
            mtu = 1420
        )

        val chainReq = ChainProtonRequest(
            warpConfig = wgCfg,
            account = protonAccount,
            candidates = candidates,
            pingTimeoutMs = 7000
        )

        val phasePoller = serviceScope.launch {
            while (isActive && isCurrentEpoch(epoch)) {
                delay(300)
                val phase = NativeVpnCore.getStatsParsed().phase
                if (phase.isNotBlank() && isCurrentEpoch(epoch)) {
                    updateConnecting(epoch, phase)
                }
            }
        }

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

        store.setSelectedProtonServer(winningNode)

        val assignedIp = chainResp.assignedIp.ifBlank { "10.2.0.2" }
        updateConnecting(
            epoch,
            "Proton ${winningNode.name} 连通 (${chainResp.google204Ms}ms)，正在绑定系统 VPN 接口…"
        )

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
            if (chainResp.google204Ms > 0) {
                append(" · ").append(chainResp.google204Ms).append("ms")
            }
        }
        val statusOverride = if (chainResp.triedCount > 1) {
            "已连接 · ${chainResp.google204Ms}ms (自动切换至第 ${chainResp.triedCount} 个 Proton 节点)"
        } else {
            "已连接 · WARP → Proton VPN (${chainResp.google204Ms}ms)"
        }
        onTunnelConnected(
            epoch = epoch,
            mode = ProxyMode.CHAIN_WARP_PROTON,
            warpEndpoint = endpoint.address,
            warpRttMs = endpoint.rttMs,
            exitNode = exitTitle,
            assignedIp = assignedIp,
            customStatusMessage = statusOverride
        )
    }

    private suspend fun startDirectVpnGate(epoch: Long) {
        val vgNode = store.getSelectedVpnGateNode()
            ?: throw IllegalStateException("请先在「VPNGate」页选择一个节点")

        updateConnecting(epoch, "正在直连 VPNGate (${vgNode.displayEndpoint})…")

        val phasePoller = serviceScope.launch {
            while (isActive && isCurrentEpoch(epoch)) {
                delay(350)
                val phase = NativeVpnCore.getStatsParsed().phase
                if (phase.isNotBlank() && isCurrentEpoch(epoch)) {
                    updateConnecting(epoch, phase)
                }
            }
        }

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

    /**
     * Requirement 7: Per-app VPN routing, including:
     * "仅勾选应用直连，其余应用包括系统应用走VPN" (BYPASS_CHECKED)
     */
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
        startStatsPolling(epoch)
    }

    private fun startStatsPolling(epoch: Long) {
        statsJob?.cancel()
        statsJob = serviceScope.launch {
            var lastRx = 0L
            var lastTx = 0L
            var bgTick = 0
            while (isActive && isCurrentEpoch(epoch)) {
                val fg = VpnRuntimeState.isUiInForeground
                if (fg) {
                    delay(1000)
                    bgTick = 0
                } else {
                    // When app is in background, avoid waking JNI/WireGuard IpcGet every second.
                    // Check liveness only once every 10s so background CPU stays near 0%.
                    delay(2000)
                    bgTick++
                    if (bgTick < 5 && !VpnRuntimeState.isUiInForeground) {
                        continue
                    }
                    bgTick = 0
                }
                if (!isCurrentEpoch(epoch)) break
                val st = NativeVpnCore.getStatsParsed()
                if (!st.running) {
                    if (isCurrentEpoch(epoch)) {
                        if (st.lastError.isNotBlank()) {
                            fail(epoch, humanizeError(st.lastError))
                        } else {
                            forceStopAsync()
                        }
                    }
                    break
                }
                if (st.rxBytes != lastRx || st.txBytes != lastTx || VpnRuntimeState.isUiInForeground) {
                    val rxDelta = (st.rxBytes - lastRx).coerceAtLeast(0L)
                    val txDelta = (st.txBytes - lastTx).coerceAtLeast(0L)
                    lastRx = st.rxBytes
                    lastTx = st.txBytes
                    if (isCurrentEpoch(epoch)) {
                        VpnRuntimeState.update {
                            it.copy(
                                rxBytes = st.rxBytes,
                                txBytes = st.txBytes,
                                rxSpeedBps = rxDelta,
                                txSpeedBps = txDelta
                            )
                        }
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
        serviceScope.launch {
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
            runCatching { NativeVpnCore.cancelWarpScan() }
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
        connectJob?.cancel()
        // Never block Main Thread on destroy
        Thread {
            runCatching { NativeVpnCore.cancelWarpScan() }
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
        }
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
        const val ACTION_START = "com.vegsh.vpn.ACTION_START"
        const val ACTION_STOP = "com.vegsh.vpn.ACTION_STOP"
        private const val CHANNEL_ID = "vegsh_vpn_channel"
        private const val NOTIF_ID = 1001
    }
}
