package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.vegsh.vpn.BuildConfig
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PerAppMode
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.UpdateChecker
import com.vegsh.vpn.data.WarpAccount
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.databinding.FragmentHomeBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeSnapshot
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.launch
import java.util.Locale

class HomeFragment : Fragment() {

    private var _binding: FragmentHomeBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository
    private var isCheckingUpdate: Boolean = false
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

        setupModeSelector()
        refreshAccountCard(store.getWarpAccount())
        refreshTopologyAndPerApp()

        binding.btnConnectContainer.setOnClickListener {
            (activity as? MainActivity)?.toggleVpnConnection()
        }

        binding.btnRegisterWarp.setOnClickListener {
            registerWarpAccount()
        }

        binding.tvHomeRepoLink.text = UpdateChecker.GITHUB_REPO_URL
        binding.tvHomeVersionInfo.text =
            "当前版本：v${BuildConfig.VERSION_NAME} · 点击上方链接访问 GitHub 开源仓库"
        binding.tvHomeRepoLink.setOnClickListener {
            UpdateChecker.openUrl(requireContext(), UpdateChecker.GITHUB_REPO_URL)
        }
        binding.btnCheckUpdateHome.setOnClickListener {
            checkForUpdates()
        }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                VpnRuntimeState.snapshot.collect { snap ->
                    renderRuntimeState(snap)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshAccountCard(store.getWarpAccount())
        refreshTopologyAndPerApp()
    }

    private fun setupModeSelector() {
        when (store.getProxyMode()) {
            ProxyMode.WARP_DIRECT -> binding.rbWarpDirect.isChecked = true
            ProxyMode.CHAIN_WARP_VPNGATE -> binding.rbChainWarpVpnGate.isChecked = true
            ProxyMode.VPNGATE_DIRECT -> binding.rbVpnGateDirect.isChecked = true
        }

        binding.rgProxyMode.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                R.id.rbChainWarpVpnGate -> ProxyMode.CHAIN_WARP_VPNGATE
                R.id.rbVpnGateDirect -> ProxyMode.VPNGATE_DIRECT
                else -> ProxyMode.WARP_DIRECT
            }
            store.setProxyMode(mode)
            refreshTopologyAndPerApp()
        }
    }

    private fun registerWarpAccount() {
        binding.btnRegisterWarp.isEnabled = false
        binding.btnRegisterWarp.text = "注册中…"
        viewLifecycleOwner.lifecycleScope.launch {
            val res = warpRepo.registerAccount()
            binding.btnRegisterWarp.isEnabled = true
            binding.btnRegisterWarp.text = "重新注册"
            res.onSuccess { acc ->
                refreshAccountCard(acc)
                Toast.makeText(requireContext(), "Cloudflare WARP 官方账号注册成功", Toast.LENGTH_SHORT).show()
            }.onFailure { err ->
                Toast.makeText(requireContext(), "注册失败: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun refreshAccountCard(account: WarpAccount?) {
        if (account == null || !account.isValid) {
            binding.btnRegisterWarp.text = "官方接口注册"
            binding.tvWarpAccountInfo.text = "尚未注册 WARP 账号，点击上方按钮通过 Cloudflare 官方接口注册（连接时也会自动注册）。"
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

    private fun refreshTopologyAndPerApp() {
        val mode = store.getProxyMode()
        val autoLowest = store.isAutoLowestWarp()
        val warpNodes = store.getWarpNodes()
        val bestWarp = if (autoLowest) {
            warpNodes.minByOrNull { it.rttMs }
        } else {
            store.getManualWarpNode() ?: warpNodes.minByOrNull { it.rttMs }
        }
        val warpDesc = when {
            bestWarp != null -> {
                val region = bestWarp.regionDisplay.takeIf { it.isNotBlank() }?.let { "$it · " }.orEmpty()
                "${bestWarp.address} ($region${bestWarp.rttMs}ms${if (autoLowest) " · 自动最低延迟" else ""})"
            }
            else -> "连接时自动扫描最低延迟节点 (含 8.x)"
        }
        val vgNode = store.getSelectedVpnGateNode()
        val vgDesc = vgNode?.let {
            "${it.ispLabel.ifBlank { it.countryLong }} (${it.displayEndpoint})"
        } ?: "未选择（请前往 VPNGate 页选择）"

        binding.tvProtocolBadge.text = when (mode) {
            ProxyMode.WARP_DIRECT -> "默认协议 · WireGuard"
            ProxyMode.CHAIN_WARP_VPNGATE -> "链式协议 · WireGuard → OpenVPN"
            ProxyMode.VPNGATE_DIRECT -> "隧道协议 · OpenVPN"
        }

        binding.tvRouteTopology.text = when (mode) {
            ProxyMode.WARP_DIRECT -> "路由链路：本机 → WARP [$warpDesc] (WireGuard)"
            ProxyMode.CHAIN_WARP_VPNGATE -> "链式路由：本机 → WARP [$warpDesc] → VPNGate [$vgDesc]"
            ProxyMode.VPNGATE_DIRECT -> "直连路由：本机 → VPNGate [$vgDesc] (OpenVPN)"
        }

        val perAppMode = store.getPerAppMode()
        val count = store.getCheckedPackages().size
        binding.tvPerAppSummary.text = when (perAppMode) {
            PerAppMode.BYPASS_CHECKED -> "分应用规则：仅勾选的 $count 个应用直连，其余应用（含系统应用）走 VPN"
            PerAppMode.PROXY_CHECKED -> "分应用规则：仅勾选的 $count 个应用走 VPN，其余应用直连"
            PerAppMode.GLOBAL_ALL -> "分应用规则：全局代理（全部应用含系统应用走 VPN）"
        }
    }

    private fun renderRuntimeState(snap: VpnRuntimeSnapshot) {
        val ctx = requireContext()
        val stateOrExitChanged = lastRenderedState != snap.state || lastRenderedExitNode != snap.activeExitNode
        lastRenderedState = snap.state
        lastRenderedExitNode = snap.activeExitNode

        when (snap.state) {
            ConnectionState.CONNECTED -> {
                if (stateOrExitChanged) {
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
                binding.tvStatusText.text = "未连接 · 默认 WireGuard 协议，自动选择最低延迟 WARP 节点"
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
        binding.tvHomeVersionInfo.text = "正在从 GitHub Releases 检查最新版本…"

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
        lastRenderedState = null
        lastRenderedExitNode = null
        super.onDestroyView()
        _binding = null
    }
}
