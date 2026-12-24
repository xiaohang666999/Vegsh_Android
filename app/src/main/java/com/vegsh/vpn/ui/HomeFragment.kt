package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.appcompat.view.ContextThemeWrapper
import androidx.appcompat.widget.PopupMenu
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.vegsh.vpn.BuildConfig
import com.vegsh.vpn.R
import com.vegsh.vpn.data.MasqueAccount
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProtonGuestAccount
import com.vegsh.vpn.data.ProtonHumanVerificationException
import com.vegsh.vpn.data.ProtonRepository
import com.vegsh.vpn.data.ProtonServerNode
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.data.WarpAccount
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpRouteHint
import com.vegsh.vpn.data.WarpScanCoordinator
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.data.usesWarpNodes
import com.vegsh.vpn.databinding.FragmentHomeBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeSnapshot
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class HomeFragment : Fragment() {

    private var _binding: FragmentHomeBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository
    private lateinit var protonRepo: ProtonRepository
    private var isCheckingUpdate: Boolean = false
    private var isBusyProton: Boolean = false
    private var guestWaitJob: Job? = null
    private var protocolMenu: PopupMenu? = null
    private var lastRenderedState: ConnectionState? = null
    private var lastRenderedExitNode: String? = null

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentHomeBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())
        warpRepo = WarpRepository(store)
        protonRepo = ProtonRepository(store)

        setupProtocolSelector()
        setupModeSelector()
        refreshAccountCard()
        refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
        refreshTopologyAndPerApp()

        binding.btnConnectContainer.setOnClickListener {
            val snap = VpnRuntimeState.snapshot.value
            if (guestWaitJob?.isActive == true) {
                guestWaitJob?.cancel()
            } else if ((snap.state == ConnectionState.DISCONNECTED || snap.state == ConnectionState.ERROR) &&
                store.getProxyMode() == ProxyMode.CHAIN_WARP_PROTON &&
                store.getProtonAccount()?.isValid != true
            ) {
                connectNewProtonGuest()
            } else {
                (activity as? MainActivity)?.toggleVpnConnection()
            }
        }

        binding.btnRegisterWarp.setOnClickListener {
            registerWarpAccount()
        }

        binding.btnRegisterProton.setOnClickListener {
            registerProtonGuestAccount(connectAfter = false)
        }

        binding.btnGoConnectProton.setOnClickListener {
            (activity as? MainActivity)?.navigateToExitConnections(autoRefreshProton = true)
        }

        binding.tvHomeRepoLink.text = UpdateChecker.GITHUB_REPO_URL
        binding.tvHomeVersionInfo.text = "当前版本：v${BuildConfig.VERSION_NAME}"
        binding.tvHomeRepoLink.setOnClickListener {
            UpdateChecker.openUrl(requireContext(), UpdateChecker.GITHUB_REPO_URL)
        }
        binding.btnCheckUpdateHome.setOnClickListener {
            checkForUpdates()
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    VpnRuntimeState.snapshot.collect { snap -> renderRuntimeState(snap) }
                }
                launch {
                    WarpScanCoordinator.state.map { it.isScanning to it.firstAvailable }
                        .distinctUntilChanged().collect {
                            refreshAccountCard()
                            refreshTopologyAndPerApp()
                        }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        VpnRuntimeState.setHomeVisible(true)
    }

    override fun onStop() {
        VpnRuntimeState.setHomeVisible(false)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        syncModeRadioChecked(store.getProxyMode())
        showProtocol(store.getWarpProtocol())
        refreshAccountCard()
        refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
        refreshTopologyAndPerApp()
    }

    private fun setupProtocolSelector() {
        showProtocol(store.getWarpProtocol())
        binding.btnWarpProtocol.setOnClickListener { openProtocolMenu(it) }
    }

    private fun openProtocolMenu(anchor: View) {
        protocolMenu?.dismiss()
        val menu = PopupMenu(ContextThemeWrapper(anchor.context, R.style.ThemeOverlay_Vegsh_Menu), anchor, Gravity.END)
        val current = store.getWarpProtocol()
        WarpTransportProtocol.entries.forEach { proto ->
            menu.menu.add(0, proto.ordinal, proto.ordinal, proto.label).isChecked = proto == current
        }
        menu.menu.setGroupCheckable(0, true, true)
        menu.setOnMenuItemClickListener { item ->
            selectProtocol(WarpTransportProtocol.entries[item.itemId])
            true
        }
        menu.setOnDismissListener { if (protocolMenu === it) protocolMenu = null }
        protocolMenu = menu
        menu.show()
    }

    private fun selectProtocol(proto: WarpTransportProtocol) {
        val current = store.getWarpProtocol()
        if (proto == current) return
        val snap = VpnRuntimeState.snapshot.value
        val changesMasque = proto.isMasque || current.isMasque
        if (changesMasque && (!snap.allowsTemporaryWarp || guestWaitJob?.isActive == true || isBusyProton)) {
            Toast.makeText(requireContext(), "请先结束当前连接或验证，再切换 WARP 协议", Toast.LENGTH_SHORT).show()
            return
        }
        WarpScanCoordinator.changeProtocol(store, proto)
        showProtocol(proto)
        refreshAccountCard()
        refreshTopologyAndPerApp()
        if (snap.state == ConnectionState.DISCONNECTED) {
            binding.tvStatusText.text = disconnectedStatusText()
        }
    }

    private fun showProtocol(protocol: WarpTransportProtocol) {
        binding.btnWarpProtocol.text = protocol.label
        binding.btnWarpProtocol.contentDescription = "传输协议：${protocol.label}"
    }

    private fun disconnectedStatusText(): String {
        val mode = store.getProxyMode()
        val label = if (mode.usesWarpNodes()) store.getWarpProtocol().label else mode.protocolDesc
        return "未连接 · $label 协议"
    }

    private fun setupModeSelector() {
        syncModeRadioChecked(store.getProxyMode())

        binding.rgProxyMode.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                R.id.rbChainWarpVpnGate -> ProxyMode.CHAIN_WARP_VPNGATE
                R.id.rbChainWarpProton -> ProxyMode.CHAIN_WARP_PROTON
                R.id.rbVpnGateDirect -> ProxyMode.VPNGATE_DIRECT
                R.id.rbVpnGateSstp -> ProxyMode.VPNGATE_SSTP
                else -> ProxyMode.WARP_DIRECT
            }
            store.setProxyMode(mode)
            refreshTopologyAndPerApp()
            if (VpnRuntimeState.snapshot.value.state == ConnectionState.DISCONNECTED) {
                binding.tvStatusText.text = disconnectedStatusText()
            }
        }
    }

    private fun syncModeRadioChecked(mode: ProxyMode) {
        val targetId = when (mode) {
            ProxyMode.WARP_DIRECT -> R.id.rbWarpDirect
            ProxyMode.CHAIN_WARP_VPNGATE -> R.id.rbChainWarpVpnGate
            ProxyMode.CHAIN_WARP_PROTON -> R.id.rbChainWarpProton
            ProxyMode.VPNGATE_DIRECT -> R.id.rbVpnGateDirect
            ProxyMode.VPNGATE_SSTP -> R.id.rbVpnGateSstp
        }
        if (binding.rgProxyMode.checkedRadioButtonId != targetId) {
            binding.rgProxyMode.check(targetId)
        }
    }

    private fun registerWarpAccount() {
        val proto = store.getWarpProtocol()
        binding.btnRegisterWarp.isEnabled = false
        binding.btnRegisterWarp.text = "注册中…"
        viewLifecycleOwner.lifecycleScope.launch {
            if (proto.isMasque) {
                val res = warpRepo.registerMasqueAccount(force = true)
                if (_binding == null) return@launch
                binding.btnRegisterWarp.isEnabled = true
                refreshAccountCard()
                res.onSuccess {
                    Toast.makeText(requireContext(), "WARP MASQUE 账号注册成功", Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    Toast.makeText(requireContext(), "MASQUE 注册失败: ${err.message}", Toast.LENGTH_LONG).show()
                }
            } else {
                val res = warpRepo.registerAccount(force = true)
                if (_binding == null) return@launch
                binding.btnRegisterWarp.isEnabled = true
                refreshAccountCard()
                res.onSuccess {
                    Toast.makeText(requireContext(), "Cloudflare WARP 官方账号注册成功", Toast.LENGTH_SHORT).show()
                }.onFailure { err ->
                    Toast.makeText(requireContext(), "注册失败: ${err.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    // The first guest login needs an Activity for Proton's verification dialog.
    // Wait for the same first hop as the VPN service, rather than starting a second scan.
    private fun connectNewProtonGuest() {
        if (isBusyProton) return
        if (!WarpScanCoordinator.state.value.isScanning ||
            !store.getProxyMode().usesWarpNodes()
        ) {
            registerProtonGuestAccount(connectAfter = true)
            return
        }
        guestWaitJob = viewLifecycleOwner.lifecycleScope.launch {
            binding.tvConnectLabel.text = "取消连接"
            binding.tvStatusText.text = "等待可用的 WARP 节点…"
            try {
                WarpScanCoordinator.takeForConnection(store, warpRepo, requireFresh = true)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (err: IllegalStateException) {
                Toast.makeText(requireContext(), err.message, Toast.LENGTH_LONG).show()
                return@launch
            } finally {
                if (_binding != null) renderRuntimeState(VpnRuntimeState.snapshot.value)
            }
            if (store.getProxyMode() == ProxyMode.CHAIN_WARP_PROTON) {
                registerProtonGuestAccount(connectAfter = true)
            }
        }
    }

    private fun setProtonButtonsBusy(busy: Boolean, regText: String? = null) {
        isBusyProton = busy
        binding.btnRegisterProton.isEnabled = !busy
        binding.btnGoConnectProton.isEnabled = !busy
        if (regText != null) binding.btnRegisterProton.text = regText
    }

    private fun registerProtonGuestAccount(
        connectAfter: Boolean = false,
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredRoute: WarpRouteHint? = null,
        requireActiveWarp: Boolean = false,
        hvAttempt: Int = 0
    ) {
        if (isBusyProton && hvAttempt == 0) return
        setProtonButtonsBusy(true, regText = if (hvAttempt > 0) "提交验证…" else "注册中…")
        binding.tvProtonAccountInfo.text = if (hvAttempt > 0) {
            "正在提交验证…"
        } else {
            "正在注册 Proton 游客账号…"
        }

        viewLifecycleOwner.lifecycleScope.launch {
            val res = protonRepo.registerGuestAccount(
                forceNew = true,
                hvToken = hvToken,
                hvType = hvType,
                pendingUid = pendingUid,
                pendingToken = pendingToken,
                preferredRoute = preferredRoute,
                requireActiveWarp = requireActiveWarp
            )
            if (_binding == null) return@launch

            res.onSuccess { resp ->
                setProtonButtonsBusy(false)
                val servers = store.getCachedProtonServers()
                refreshProtonCard(resp.account, servers, store.getSelectedProtonServer())
                refreshTopologyAndPerApp()
                val route = resp.routeDesc.takeIf { it.isNotBlank() }?.let { "（经由 $it）" }.orEmpty()
                Toast.makeText(
                    requireContext(),
                    "Proton 游客注册成功$route，已获取 ${servers.size} 个免费节点",
                    Toast.LENGTH_SHORT
                ).show()
                if (connectAfter && store.getProxyMode() == ProxyMode.CHAIN_WARP_PROTON) {
                    (activity as? MainActivity)?.connectVpnNow()
                }
            }.onFailure { err ->
                if (err is ProtonHumanVerificationException && hvAttempt < 3) {
                    showProtonHumanVerificationDialog(
                        ex = err,
                        onVerified = { solvedToken, solvedType ->
                            if (_binding == null || !isAdded) return@showProtonHumanVerificationDialog
                            registerProtonGuestAccount(
                                connectAfter = connectAfter,
                                hvToken = solvedToken,
                                hvType = solvedType,
                                pendingUid = err.challenge.pendingUid,
                                pendingToken = err.challenge.pendingToken,
                                preferredRoute = err.routeHint,
                                requireActiveWarp = err.requireActiveWarp,
                                hvAttempt = hvAttempt + 1
                            )
                        },
                        onCancelled = {
                            if (_binding == null) return@showProtonHumanVerificationDialog
                            setProtonButtonsBusy(false)
                            refreshProtonCard(
                                store.getProtonAccount(),
                                store.getCachedProtonServers(),
                                store.getSelectedProtonServer()
                            )
                            binding.tvProtonAccountInfo.text = "已取消 Proton 验证"
                        }
                    )
                    return@onFailure
                }

                setProtonButtonsBusy(false)
                refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
                binding.tvProtonAccountInfo.text = "注册失败：${err.message}"
                Toast.makeText(
                    requireContext(),
                    "Proton 游客注册失败：${err.message}",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun showProtonHumanVerificationDialog(
        ex: ProtonHumanVerificationException,
        onVerified: (solvedToken: String, solvedType: String) -> Unit,
        onCancelled: () -> Unit
    ) {
        if (!isAdded || parentFragmentManager.isStateSaved) {
            onCancelled()
            return
        }
        binding.tvProtonAccountInfo.text = "等待 Proton 人机验证…"
        (childFragmentManager.findFragmentByTag(ProtonVerifyDialogFragment.TAG) as? ProtonVerifyDialogFragment)
            ?.dismissAllowingStateLoss()

        val dialog = ProtonVerifyDialogFragment.newInstance(
            challenge = ex.challenge,
            routeHint = ex.routeHint,
            requireActiveWarp = ex.requireActiveWarp
        )
        dialog.onVerified = onVerified
        dialog.onCancelled = onCancelled
        dialog.show(childFragmentManager, ProtonVerifyDialogFragment.TAG)
    }

    private fun refreshAccountCard() {
        val proto = store.getWarpProtocol()
        binding.btnRegisterWarp.isEnabled = !WarpScanCoordinator.state.value.isScanning &&
            (!proto.isMasque || VpnRuntimeState.snapshot.value.allowsTemporaryWarp)
        if (proto.isMasque) {
            binding.tvWarpAccountTitle.text = "Cloudflare WARP MASQUE 账号"
            val account: MasqueAccount? = store.getMasqueAccount()
            if (account == null || !account.isValid) {
                binding.btnRegisterWarp.text = "官方接口注册"
                binding.tvWarpAccountInfo.text = "尚未注册 MASQUE 账号"
                return
            }
            binding.btnRegisterWarp.text = "重新注册"
            binding.tvWarpAccountInfo.text = buildString {
                appendLine("设备 ID: ${account.deviceId}")
                appendLine("内网 IPv4: ${account.addressV4}")
                if (account.addressV6.isNotBlank()) {
                    appendLine("内网 IPv6: ${account.addressV6}")
                }
                append("入口 IPv4: ${account.endpointV4}")
                if (account.endpointV6.isNotBlank()) append("\n入口 IPv6: ${account.endpointV6}")
            }
            return
        }

        binding.tvWarpAccountTitle.text = "Cloudflare WARP 官方账号"
        val account: WarpAccount? = store.getWarpAccount()
        if (account == null || !account.isValid) {
            binding.btnRegisterWarp.text = "官方接口注册"
            binding.tvWarpAccountInfo.text = "尚未注册 WARP 账号"
            return
        }
        binding.btnRegisterWarp.text = "重新注册"
        val resHex = account.reserved.joinToString(",")
        binding.tvWarpAccountInfo.text = buildString {
            appendLine("设备 ID: ${account.deviceId}")
            appendLine("内网 IPv4: ${account.addressV4}")
            if (account.addressV6.isNotBlank()) {
                appendLine("内网 IPv6: ${account.addressV6}")
            }
            appendLine("公钥: ${account.publicKey.take(24)}…")
            append("Reserved: [$resHex] (${account.clientId.ifBlank { "default" }})")
        }
    }

    private fun protonAutoLabel(): String {
        val country = store.getProtonExitCountry()
        return if (country.isBlank()) "自动选择" else "${ProtonRepository.countryDisplayName(country)} · 自动选择"
    }

    private fun refreshProtonCard(
        account: ProtonGuestAccount?,
        servers: List<ProtonServerNode>,
        selected: ProtonServerNode?
    ) {
        if (account == null || !account.isValid) {
            binding.btnRegisterProton.text = "本地注册游客"
            binding.tvProtonAccountInfo.text =
                "尚未注册 Proton VPN 游客账号"
            return
        }
        binding.btnRegisterProton.text = "重新注册"
        val expireText = if (account.certExpireAt > 0L) {
            SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(account.certExpireAt * 1000L))
        } else {
            "自动续签"
        }
        val countriesCount = servers.map { it.exitCountry }.filter { it.isNotBlank() }.distinct().size
        val selDesc = selected?.let {
            val city = it.city.takeIf { c -> c.isNotBlank() }?.let { c -> " $c" }.orEmpty()
            "${it.name} (${ProtonRepository.countryDisplayName(it.exitCountry)}$city · 负载 ${it.load}%)"
        } ?: protonAutoLabel()

        binding.tvProtonAccountInfo.text = buildString {
            appendLine("游客 UID: ${account.uid.take(18)}…")
            appendLine("WG 证书: #${account.certSerial.ifBlank { "有效" }}（有效期至 $expireText，到期自动续签）")
            appendLine("免费节点: ${servers.size} 个在线（覆盖 $countriesCount 个国家/地区）")
            append("当前出口: $selDesc")
        }
    }

    private fun refreshTopologyAndPerApp() {
        val mode = store.getProxyMode()
        val proto = store.getWarpProtocol()
        val protoLabel = proto.label

        binding.rbWarpDirect.text = "WARP 直连（$protoLabel）"
        binding.rbChainWarpVpnGate.text = "链式代理（WARP $protoLabel → VPNGate OpenVPN）"
        binding.rbChainWarpProton.text = "链式代理（WARP $protoLabel → Proton VPN）"

        val scan = WarpScanCoordinator.state.value
        val runtime = VpnRuntimeState.snapshot.value
        val autoLowest = store.isAutoLowestWarp()
        val first = if (scan.isScanning) scan.firstAvailable else scan.nodes.firstOrNull() ?: store.getWarpNodes().firstOrNull()
        val best = if (autoLowest) first else store.getManualWarpNode() ?: first
        val warpDesc = when {
            runtime.hasActiveWarp && runtime.activeWarpProtocol == proto -> buildString {
                append(runtime.activeWarpEndpoint)
                if (runtime.activeMasqueTransport.isNotBlank()) append(" · ${runtime.activeMasqueTransport}")
                if (runtime.activeWarpRttMs > 0L) append(" · ${runtime.activeWarpRttMs} ms")
            }
            scan.isScanning && scan.firstAvailable == null -> "刷新中…"
            best != null -> buildString {
                append(best.displayName)
                if (best.regionDisplay.isNotBlank()) append(" · ${best.regionDisplay}")
                append(" · ${best.rttMs} ms")
                if (autoLowest) append(" · 自动最低延迟")
            }
            proto.isMasque -> "等待 MASQUE 选点"
            else -> "暂无可用节点"
        }

        val vgNode = store.getSelectedVpnGateNode()
        val vgDesc = vgNode?.let {
            "${it.ispLabel.ifBlank { it.countryLong }} (${it.displayEndpoint})"
        } ?: "未选择"

        val protonNode = store.getSelectedProtonServer()
        val protonDesc = protonNode?.let {
            "${it.name} · ${ProtonRepository.countryDisplayName(it.exitCountry)} (${it.displayEndpoint})"
        } ?: protonAutoLabel()

        binding.tvProtocolBadge.text = when (mode) {
            ProxyMode.WARP_DIRECT -> "当前协议 · $protoLabel"
            ProxyMode.CHAIN_WARP_VPNGATE -> "链式协议 · $protoLabel → OpenVPN"
            ProxyMode.CHAIN_WARP_PROTON -> "链式协议 · $protoLabel → Proton WG"
            ProxyMode.VPNGATE_DIRECT, ProxyMode.VPNGATE_SSTP -> "隧道协议 · ${mode.protocolDesc}"
        }

        binding.tvRouteTopology.text = when (mode) {
            ProxyMode.WARP_DIRECT -> "路由链路：本机 → WARP [$warpDesc] ($protoLabel)"
            ProxyMode.CHAIN_WARP_VPNGATE -> "链式路由：本机 → WARP [$warpDesc] ($protoLabel) → VPNGate [$vgDesc]"
            ProxyMode.CHAIN_WARP_PROTON -> "链式路由：本机 → WARP [$warpDesc] ($protoLabel) → Proton [$protonDesc]"
            ProxyMode.VPNGATE_DIRECT, ProxyMode.VPNGATE_SSTP ->
                "直连路由：本机 → VPNGate [$vgDesc] (${mode.protocolDesc})"
        }
    }

    private fun renderRuntimeState(snap: VpnRuntimeSnapshot) {
        val ctx = requireContext()
        val stateOrExitChanged = lastRenderedState != snap.state || lastRenderedExitNode != snap.activeExitNode
        lastRenderedState = snap.state
        lastRenderedExitNode = snap.activeExitNode
        if (stateOrExitChanged && snap.state != ConnectionState.CONNECTED) {
            refreshAccountCard()
            refreshTopologyAndPerApp()
        }

        when (snap.state) {
            ConnectionState.CONNECTED -> {
                if (stateOrExitChanged) {
                    refreshAccountCard()
                    refreshProtonCard(store.getProtonAccount(), store.getCachedProtonServers(), store.getSelectedProtonServer())
                    refreshTopologyAndPerApp()
                }
                binding.tvConnectLabel.text = "已连接 · 点击断开"
                binding.ivPowerIcon.setColorFilter(ContextCompat.getColor(ctx, R.color.accent_primary))
                binding.tvStatusText.text = buildString {
                    append(snap.statusMessage)
                    if (snap.activeExitNode.isNotBlank()) {
                        append("\n出口：").append(snap.activeExitNode)
                    }
                }
                binding.tvErrorBanner.visibility = View.GONE
            }
            ConnectionState.CONNECTING -> {
                binding.tvConnectLabel.text = "连接中 · 点击取消"
                binding.ivPowerIcon.setColorFilter(ContextCompat.getColor(ctx, R.color.accent_amber))
                binding.tvStatusText.text = snap.statusMessage
                binding.tvErrorBanner.visibility = View.GONE
            }
            ConnectionState.STOPPING -> {
                binding.tvConnectLabel.text = "断开中 · 点击强制停止"
                binding.ivPowerIcon.setColorFilter(ContextCompat.getColor(ctx, R.color.text_muted))
                binding.tvStatusText.text = snap.statusMessage
            }
            ConnectionState.ERROR -> {
                binding.tvConnectLabel.text = "重试连接"
                binding.ivPowerIcon.setColorFilter(ContextCompat.getColor(ctx, R.color.accent_danger))
                binding.tvStatusText.text = snap.statusMessage
                binding.tvErrorBanner.visibility = View.VISIBLE
                binding.tvErrorBanner.text = snap.errorDetail.ifBlank { "连接失败，请检查网络或节点状态" }
            }
            ConnectionState.DISCONNECTED -> {
                binding.tvConnectLabel.text = "点击连接"
                binding.ivPowerIcon.setColorFilter(ContextCompat.getColor(ctx, R.color.text_secondary))
                binding.tvStatusText.text = disconnectedStatusText()
                binding.tvErrorBanner.visibility = View.GONE
            }
        }

        binding.tvRxStat.text = formatBytes(snap.rxBytes)
        binding.tvTxStat.text = formatBytes(snap.txBytes)
        binding.tvAssignedIp.text = snap.assignedIp.ifBlank { "--" }
    }

    private fun formatBytes(bytes: Long): String {
        return when {
            bytes < 1024L -> "$bytes B"
            bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
            bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
            else -> String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
        }
    }

    private fun checkForUpdates() {
        if (isCheckingUpdate) return
        isCheckingUpdate = true
        binding.btnCheckUpdateHome.isEnabled = false
        binding.btnCheckUpdateHome.text = "检查中…"
        binding.tvHomeVersionInfo.text = "正在检查更新…"

        viewLifecycleOwner.lifecycleScope.launch {
            val res = UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
            isCheckingUpdate = false
            if (_binding == null) return@launch
            binding.btnCheckUpdateHome.isEnabled = true
            binding.btnCheckUpdateHome.text = "检查更新"

            res.onSuccess { info ->
                binding.tvHomeVersionInfo.text = if (info.hasUpdate) {
                    "发现新版本：v${info.latestVersion}（当前 v${info.currentVersion}）"
                } else {
                    "当前已是最新版本（v${info.currentVersion}）"
                }
                UpdateChecker.showUpdateDialog(requireContext(), info)
            }.onFailure { err ->
                val msg = err.message ?: "无法连接 GitHub"
                binding.tvHomeVersionInfo.text = "检查更新失败：$msg"
                Toast.makeText(
                    requireContext(),
                    "检查更新失败：$msg（可先开启代理后重试）",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    override fun onDestroyView() {
        guestWaitJob?.cancel()
        guestWaitJob = null
        protocolMenu?.dismiss()
        protocolMenu = null
        lastRenderedState = null
        lastRenderedExitNode = null
        super.onDestroyView()
        _binding = null
    }
}
