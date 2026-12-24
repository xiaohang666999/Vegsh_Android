package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.chip.Chip
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProtonHumanVerificationException
import com.vegsh.vpn.data.ProtonRepository
import com.vegsh.vpn.data.ProtonServerNode
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.VpnGateNode
import com.vegsh.vpn.data.VpnGateRepository
import com.vegsh.vpn.data.VpnGateTestProgress
import com.vegsh.vpn.data.WarpRouteHint
import com.vegsh.vpn.data.protonCandidates
import com.vegsh.vpn.data.sortVpnGateNodes
import com.vegsh.vpn.databinding.FragmentVpngateBinding
import com.vegsh.vpn.databinding.ItemProtonNodeBinding
import com.vegsh.vpn.databinding.ItemVpngateNodeBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.util.Locale

class VpnGateFragment : Fragment() {

    private var _binding: FragmentVpngateBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var repo: VpnGateRepository
    private lateinit var protonRepo: ProtonRepository
    private lateinit var adapter: VpnGateAdapter
    private lateinit var protonAdapter: ProtonNodeAdapter

    // VPNGate state (collapsed by default)
    private var allNodes: List<VpnGateNode> = emptyList()
    private var selectedCountryCode: String = COUNTRY_ALL
    private var isRebuildingChips: Boolean = false
    private var isLoading: Boolean = false
    private var isTesting204: Boolean = false
    private var isVpnGateExpanded: Boolean = false
    private var testJob: Job? = null

    // Proton VPN state (collapsed by default)
    private var allProtonNodes: List<ProtonServerNode> = emptyList()
    private var selectedProtonCountryCode: String = COUNTRY_ALL
    private var isRebuildingProtonChips: Boolean = false
    private var isLoadingProton: Boolean = false
    private var isProtonExpanded: Boolean = false

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentVpngateBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())
        repo = VpnGateRepository(store)
        protonRepo = ProtonRepository(store)

        setupVpnGateSection()
        setupProtonSection()

        // Load cached nodes while keeping both sections collapsed by default
        allNodes = sortVpnGateNodes(store.getCachedVpnGateNodes())
        rebuildRegionChipsAndList()
        refreshSelectedBanner()
        binding.tvVpnGateStatus.text = vpnGateSummary()
        setVpnGateExpanded(false)

        allProtonNodes = store.getCachedProtonServers()
        selectedProtonCountryCode = savedInstanceState?.getString(STATE_PROTON_REGION)
            ?: store.getProtonExitCountry().ifBlank { COUNTRY_ALL }
        rebuildProtonRegionChipsAndList()
        refreshSelectedProtonBanner()
        binding.tvProtonStatus.text = protonSummary()
        setProtonExpanded(false)

        // If navigated here from Home Proton card "去连接", auto-refresh Proton and expand its list
        val host = activity as? MainActivity
        if (host?.pendingAutoRefreshProton == true) {
            host.pendingAutoRefreshProton = false
            triggerProtonRefreshAndExpand()
        }
    }

    fun triggerProtonRefreshAndExpand() {
        if (_binding == null) return
        binding.scrollExitConnections.post {
            _binding?.let { b ->
                b.scrollExitConnections.smoothScrollTo(0, b.cardProtonHeader.top)
            }
        }
        refreshProtonFromNetwork()
    }

    // =========================================================================
    // VPNGate Section
    // =========================================================================

    private fun setupVpnGateSection() {
        adapter = VpnGateAdapter(
            onUseChain = { node ->
                if (isTesting204) {
                    stop204Test()
                }
                store.setSelectedVpnGateNode(node)
                store.setProxyMode(ProxyMode.CHAIN_WARP_VPNGATE)
                refreshSelectedBanner()
                adapter.setSelected(node)
                Toast.makeText(
                    requireContext(),
                    "正在启动链式代理 (WARP → ${formatRegionLabel(node)})…",
                    Toast.LENGTH_SHORT
                ).show()
                (activity as? MainActivity)?.apply {
                    navigateToHome()
                    connectVpnNow()
                }
            },
            onUseDirect = { node ->
                store.setSelectedVpnGateNode(node)
                if (store.getProxyMode() != ProxyMode.VPNGATE_SSTP) store.setProxyMode(ProxyMode.VPNGATE_DIRECT)
                refreshSelectedBanner()
                adapter.setSelected(node)
                Toast.makeText(
                    requireContext(),
                    "已设为直连节点 (${node.displayEndpoint})",
                    Toast.LENGTH_SHORT
                ).show()
                (activity as? MainActivity)?.navigateToHome()
            }
        )

        binding.rvVpnGateNodes.layoutManager = LinearLayoutManager(requireContext())
        binding.rvVpnGateNodes.adapter = adapter
        binding.rvVpnGateNodes.isNestedScrollingEnabled = false

        binding.chipGroupRegion.setOnCheckedStateChangeListener { group, checkedIds ->
            if (isRebuildingChips) return@setOnCheckedStateChangeListener
            val checkedId = checkedIds.firstOrNull()
            val chip = checkedId?.let { group.findViewById<Chip>(it) }
            val newCode = (chip?.tag as? String) ?: COUNTRY_ALL
            if (newCode != selectedCountryCode) {
                selectedCountryCode = newCode
                applyListOnly()
                if (!isVpnGateExpanded && allNodes.isNotEmpty()) {
                    setVpnGateExpanded(true)
                }
            }
        }

        binding.btnRefreshVpnGate.setOnClickListener { refreshFromNetwork() }
        binding.btnToggleVpnGate.setOnClickListener {
            if (!isVpnGateExpanded && allNodes.isEmpty() && !isLoading) {
                Toast.makeText(requireContext(), "暂无缓存节点，正在刷新 VPNGate…", Toast.LENGTH_SHORT).show()
                refreshFromNetwork()
            } else {
                setVpnGateExpanded(!isVpnGateExpanded)
            }
        }
        binding.btnTest204.setOnClickListener {
            if (isTesting204) {
                stop204Test()
            } else {
                start204Test()
            }
        }
    }

    private fun setVpnGateExpanded(expanded: Boolean) {
        isVpnGateExpanded = expanded
        val filteredCount = filteredNodes().size
        binding.rvVpnGateNodes.visibility = if (expanded && filteredCount > 0) View.VISIBLE else View.GONE
        updateVpnGateToggleButtonText(filteredCount)
    }

    private fun updateVpnGateToggleButtonText(count: Int = filteredNodes().size) {
        val countSuffix = if (count > 0) " ($count)" else ""
        binding.btnToggleVpnGate.text = if (isVpnGateExpanded) "收起$countSuffix" else "展开$countSuffix"
    }

    private fun vpnGateSummary(): String {
        if (allNodes.isEmpty()) return "暂无节点"
        val residential = allNodes.count { it.isHomeBroadband }
        val regions = allNodes.distinctBy { normalizeCountryKey(it) }.size
        return "${allNodes.size} 个节点 · $residential 个家宽 · $regions 个地区"
    }

    private fun refreshFromNetwork() {
        if (isLoading) return
        if (isTesting204) stop204Test()

        isLoading = true
        binding.btnRefreshVpnGate.isEnabled = false
        binding.btnTest204.isEnabled = false
        binding.progressVpnGate.isIndeterminate = true
        binding.progressVpnGate.visibility = View.VISIBLE

        binding.tvVpnGateStatus.text = "正在刷新 VPNGate…"

        viewLifecycleOwner.lifecycleScope.launch {
            val res = repo.fetchNodes(probeJpNodes = true)
            isLoading = false
            if (_binding == null) return@launch
            binding.btnRefreshVpnGate.isEnabled = true
            binding.btnTest204.isEnabled = true
            binding.progressVpnGate.visibility = View.GONE
            res.onSuccess { fetchResult ->
                allNodes = sortVpnGateNodes(fetchResult.nodes)
                binding.tvVpnGateStatus.text = vpnGateSummary()
                rebuildRegionChipsAndList()
                // Auto-expand after clicking Refresh
                setVpnGateExpanded(true)
            }.onFailure { err ->
                binding.tvVpnGateStatus.text = "拉取失败：${err.message}"
                Toast.makeText(requireContext(), "VPNGate 刷新失败: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun start204Test() {
        if (isLoading || isTesting204) return
        val targets = filteredNodes()
        if (targets.isEmpty()) {
            Toast.makeText(requireContext(), "当前列表为空，请先点击「刷新」获取节点", Toast.LENGTH_SHORT).show()
            return
        }

        val targetKeys = targets.map { it.nodeKey }.toSet()
        allNodes = allNodes.map { n ->
            if (n.nodeKey in targetKeys) n.copy(google204Ms = -1L, google204Tested = false) else n
        }
        rebuildRegionChipsAndList()
        if (!isVpnGateExpanded) {
            setVpnGateExpanded(true)
        }

        isTesting204 = true
        binding.btnRefreshVpnGate.isEnabled = false
        binding.btnTest204.text = "停止测试"
        binding.progressVpnGate.isIndeterminate = false
        binding.progressVpnGate.max = targets.size
        binding.progressVpnGate.progress = 0
        binding.progressVpnGate.visibility = View.VISIBLE
        binding.tvVpnGateStatus.text = "延迟测试 · 0/${targets.size}"

        testJob?.cancel()
        val uiScope = viewLifecycleOwner.lifecycleScope
        testJob = uiScope.launch {
            val res = repo.testNodesGoogle204(
                nodes = targets,
                concurrency = 20
            ) { prog ->
                uiScope.launch(Dispatchers.Main) update@{
                    if (_binding == null || !isTesting204) return@update
                    applyTestProgress(prog)
                }
            }

            isTesting204 = false
            if (_binding == null) return@launch
            binding.btnRefreshVpnGate.isEnabled = true
            binding.btnTest204.text = "延迟测试"
            binding.progressVpnGate.visibility = View.GONE

            res.onSuccess { finalProg ->
                applyTestProgress(finalProg)
                binding.tvVpnGateStatus.text =
                    "延迟测试 · ${finalProg.tested}/${finalProg.total} · ${finalProg.passed} 个通过"
            }.onFailure { err ->
                binding.tvVpnGateStatus.text = "延迟测试失败：${err.message}"
                Toast.makeText(requireContext(), "延迟测试失败: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun stop204Test() {
        isTesting204 = false
        testJob?.cancel()
        repo.cancel204Test()
        binding.btnRefreshVpnGate.isEnabled = true
        binding.btnTest204.text = "延迟测试"
        binding.progressVpnGate.visibility = View.GONE
        binding.tvVpnGateStatus.text = "已停止测试"
    }

    private fun applyTestProgress(prog: VpnGateTestProgress) {
        if (prog.total > 0) {
            binding.progressVpnGate.isIndeterminate = false
            binding.progressVpnGate.max = prog.total
            binding.progressVpnGate.progress = prog.tested
        }
        if (prog.testing) {
            binding.tvVpnGateStatus.text = "延迟测试 · ${prog.tested}/${prog.total} · ${prog.passed} 个通过"
        }
        val results = prog.results.orEmpty()
        if (results.isNotEmpty()) {
            val map = results.associateBy { it.key }
            allNodes = sortVpnGateNodes(
                allNodes.map { n ->
                    val r = map[n.nodeKey]
                    if (r != null) {
                        n.copy(google204Ms = r.rttMs, google204Tested = true)
                    } else {
                        n
                    }
                }
            )
            rebuildRegionChipsAndList()
        }
    }

    private fun filteredNodes(): List<VpnGateNode> {
        val base = if (selectedCountryCode == COUNTRY_ALL) {
            allNodes
        } else {
            allNodes.filter { normalizeCountryKey(it) == selectedCountryCode }
        }
        return sortVpnGateNodes(base)
    }

    private fun rebuildRegionChipsAndList() {
        val group = binding.chipGroupRegion
        val grouped = allNodes.groupBy { normalizeCountryKey(it) }
            .entries
            .sortedWith(
                compareByDescending<Map.Entry<String, List<VpnGateNode>>> { it.value.size }
                    .thenBy { it.key }
            )

        if (selectedCountryCode != COUNTRY_ALL && grouped.none { it.key == selectedCountryCode }) {
            selectedCountryCode = COUNTRY_ALL
        }

        isRebuildingChips = true
        try {
            group.removeAllViews()

            val allPass = allNodes.count { it.passedGoogle204 }
            val allLabel = if (allPass > 0) {
                "全部 ($allPass/${allNodes.size})"
            } else {
                "全部 (${allNodes.size})"
            }
            group.addView(createRegionChip(group, COUNTRY_ALL, allLabel, selectedCountryCode == COUNTRY_ALL))

            for ((code, nodes) in grouped) {
                val sample = nodes.first()
                val name = localizedCountryName(code, sample.countryLong)
                val passCount = nodes.count { it.passedGoogle204 }
                val label = if (passCount > 0) {
                    "$name ($passCount/${nodes.size})"
                } else {
                    "$name (${nodes.size})"
                }
                group.addView(createRegionChip(group, code, label, selectedCountryCode == code))
            }
        } finally {
            isRebuildingChips = false
        }

        applyListOnly()
    }

    private fun applyListOnly() {
        val list = filteredNodes()
        adapter.submitList(list, store.getSelectedVpnGateNode())
        binding.rvVpnGateNodes.visibility = if (isVpnGateExpanded && list.isNotEmpty()) View.VISIBLE else View.GONE
        updateVpnGateToggleButtonText(list.size)
    }

    private fun refreshSelectedBanner() {
        val sel = store.getSelectedVpnGateNode()
        binding.tvSelectedVpnGate.text = if (sel == null) {
            "当前未选择 VPNGate 出口节点"
        } else {
            val tagLatency = if (sel.passedGoogle204) " · ${sel.google204Ms}ms" else ""
            val home = if (sel.isHomeBroadband) " · 家宽" else ""
            "${localizedCountryName(normalizeCountryKey(sel), sel.countryLong)}$home · ${sel.displayEndpoint}$tagLatency"
        }
    }

    // =========================================================================
    // Proton VPN Section
    // =========================================================================

    private fun setupProtonSection() {
        protonAdapter = ProtonNodeAdapter { node -> connectProton(node) }
        binding.btnConnectProtonRegion.setOnClickListener { connectProton() }

        binding.rvProtonNodes.layoutManager = LinearLayoutManager(requireContext())
        binding.rvProtonNodes.adapter = protonAdapter
        binding.rvProtonNodes.isNestedScrollingEnabled = false

        binding.chipGroupProtonRegion.setOnCheckedStateChangeListener { group, checkedIds ->
            if (isRebuildingProtonChips) return@setOnCheckedStateChangeListener
            val checkedId = checkedIds.firstOrNull()
            val chip = checkedId?.let { group.findViewById<Chip>(it) }
            val newCode = (chip?.tag as? String) ?: COUNTRY_ALL
            if (newCode != selectedProtonCountryCode) {
                selectedProtonCountryCode = newCode
                applyProtonListOnly()
                if (!isProtonExpanded && allProtonNodes.isNotEmpty()) {
                    setProtonExpanded(true)
                }
            }
        }

        binding.btnRefreshProton.setOnClickListener {
            refreshProtonFromNetwork()
        }

        binding.btnToggleProton.setOnClickListener {
            if (!isProtonExpanded && allProtonNodes.isEmpty() && !isLoadingProton) {
                refreshProtonFromNetwork()
            } else {
                setProtonExpanded(!isProtonExpanded)
            }
        }
    }

    private fun connectProton(node: ProtonServerNode? = null) {
        if (isLoadingProton) return
        val country = selectedProtonCountryCode.takeUnless { it == COUNTRY_ALL }.orEmpty()
        if (node == null && filteredProtonNodes().isEmpty()) return
        if (isTesting204) stop204Test()
        store.selectProtonExit(country, node)
        (activity as? MainActivity)?.apply {
            navigateToHome()
            connectVpnNow()
        }
    }

    private fun protonSummary(): String {
        if (allProtonNodes.isEmpty()) return "暂无节点"
        val regions = allProtonNodes.map { it.countryCode }.filter { it.isNotEmpty() }.distinct().size
        return "${allProtonNodes.size} 个免费节点 · $regions 个地区"
    }

    private fun updateRegionButton() {
        val code = selectedProtonCountryCode
        val count = filteredProtonNodes().size
        binding.btnConnectProtonRegion.apply {
            isEnabled = !isLoadingProton && count > 0
            text = when {
                code == COUNTRY_ALL -> "自动连接"
                count == 0 -> "${localizedCountryName(code, code)} · 暂无节点"
                else -> "连接 · ${localizedCountryName(code, code)}"
            }
        }
    }

    private fun setProtonExpanded(expanded: Boolean) {
        isProtonExpanded = expanded
        val count = filteredProtonNodes().size
        binding.rvProtonNodes.visibility = if (expanded && count > 0) View.VISIBLE else View.GONE
        updateProtonToggleButtonText(count)
    }

    private fun updateProtonToggleButtonText(count: Int = filteredProtonNodes().size) {
        val countSuffix = if (count > 0) " ($count)" else ""
        binding.btnToggleProton.text = if (isProtonExpanded) "收起$countSuffix" else "展开$countSuffix"
    }

    private fun refreshProtonFromNetwork(
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredRoute: WarpRouteHint? = null,
        requireActiveWarp: Boolean = false,
        hvAttempt: Int = 0
    ) {
        if (isLoadingProton && hvAttempt == 0) return
        isLoadingProton = true
        updateRegionButton()
        binding.btnRefreshProton.isEnabled = false
        binding.btnRefreshProton.text = if (hvAttempt > 0) "验证中…" else "刷新中…"
        binding.progressProton.isIndeterminate = true
        binding.progressProton.visibility = View.VISIBLE

        val hasAccount = store.getProtonAccount()?.isValid == true
        binding.tvProtonStatus.text = when {
            hvAttempt > 0 -> "正在刷新 Proton 节点…"
            hasAccount -> "正在刷新 Proton 节点…"
            else -> "正在注册 Proton 游客账号…"
        }

        viewLifecycleOwner.lifecycleScope.launch {
            val res = if (hasAccount) {
                protonRepo.refreshServersAndCert(
                    forceRefreshCert = false,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredRoute = preferredRoute,
                    requireActiveWarp = requireActiveWarp
                )
            } else {
                protonRepo.registerGuestAccount(
                    forceNew = true,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredRoute = preferredRoute,
                    requireActiveWarp = requireActiveWarp
                )
            }

            if (_binding == null) {
                isLoadingProton = false
                return@launch
            }

            res.onSuccess {
                isLoadingProton = false
                binding.btnRefreshProton.isEnabled = true
                binding.btnRefreshProton.text = "刷新"
                binding.progressProton.visibility = View.GONE

                allProtonNodes = store.getCachedProtonServers()
                rebuildProtonRegionChipsAndList()
                refreshSelectedProtonBanner()
                // Auto-expand Proton node list after refresh
                setProtonExpanded(true)

                binding.tvProtonStatus.text = protonSummary()
                binding.scrollExitConnections.post {
                    _binding?.let { b ->
                        b.scrollExitConnections.smoothScrollTo(0, b.cardProtonHeader.top)
                    }
                }
            }.onFailure { err ->
                if (err is ProtonHumanVerificationException && hvAttempt < 3) {
                    showProtonHumanVerificationDialog(
                        ex = err,
                        onVerified = { solvedToken, solvedType ->
                            if (_binding == null || !isAdded) {
                                isLoadingProton = false
                                return@showProtonHumanVerificationDialog
                            }
                            refreshProtonFromNetwork(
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
                            isLoadingProton = false
                            if (_binding == null) return@showProtonHumanVerificationDialog
                            binding.btnRefreshProton.isEnabled = true
                            binding.btnRefreshProton.text = "刷新"
                            binding.progressProton.visibility = View.GONE
                            updateRegionButton()
                            binding.tvProtonStatus.text = "已取消验证"
                        }
                    )
                    return@onFailure
                }

                isLoadingProton = false
                binding.btnRefreshProton.isEnabled = true
                binding.btnRefreshProton.text = "刷新"
                binding.progressProton.visibility = View.GONE
                updateRegionButton()
                binding.tvProtonStatus.text = "刷新失败：${err.message}"
                Toast.makeText(requireContext(), "刷新 Proton 节点失败: ${err.message}", Toast.LENGTH_LONG).show()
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
        binding.tvProtonStatus.text = "等待 Proton 人机验证…"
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

    private fun filteredProtonNodes(): List<ProtonServerNode> = protonCandidates(
        allProtonNodes, selected = null,
        country = selectedProtonCountryCode.takeUnless { it == COUNTRY_ALL }.orEmpty()
    )

    private fun rebuildProtonRegionChipsAndList() {
        val group = binding.chipGroupProtonRegion
        val grouped = allProtonNodes.filter { it.countryCode.isNotBlank() }
            .groupBy { it.countryCode }.entries
            .sortedWith(
                compareByDescending<Map.Entry<String, List<ProtonServerNode>>> { it.value.size }
                    .thenBy { it.key }
            )

        isRebuildingProtonChips = true
        try {
            group.removeAllViews()
            group.addView(
                createRegionChip(
                    group,
                    COUNTRY_ALL,
                    "全部 (${allProtonNodes.size})",
                    selectedProtonCountryCode == COUNTRY_ALL
                )
            )
            // Keep a temporarily unavailable region selected, never silently change it to All.
            val current = selectedProtonCountryCode
            if (current != COUNTRY_ALL && grouped.none { it.key == current }) {
                val label = "${localizedCountryName(current, current)} (0)"
                group.addView(createRegionChip(group, current, label, true))
            }
            for ((code, nodes) in grouped) {
                val label = "${localizedCountryName(code, code)} (${nodes.size})"
                group.addView(createRegionChip(group, code, label, selectedProtonCountryCode == code))
            }
        } finally {
            isRebuildingProtonChips = false
        }

        applyProtonListOnly()
        group.post {
            val chip = group.findViewById<Chip>(group.checkedChipId) ?: return@post
            _binding?.scrollProtonRegionFilter?.scrollTo(chip.left, 0)
        }
    }

    private fun applyProtonListOnly() {
        val list = filteredProtonNodes()
        protonAdapter.submitList(list, store.getSelectedProtonServer())
        binding.rvProtonNodes.visibility = if (isProtonExpanded && list.isNotEmpty()) View.VISIBLE else View.GONE
        updateProtonToggleButtonText(list.size)
        updateRegionButton()
    }

    private fun refreshSelectedProtonBanner() {
        val sel = store.getSelectedProtonServer()
        val country = store.getProtonExitCountry()
        binding.tvSelectedProton.text = if (sel == null) {
            if (country.isBlank()) "自动选择" else "${localizedCountryName(country, country)} · 自动选择"
        } else {
            val city = sel.city.takeIf { it.isNotBlank() }?.let { " · $it" }.orEmpty()
            "当前已选：${sel.name} (${ProtonRepository.countryDisplayName(sel.exitCountry)}$city) · 负载 ${sel.load}%"
        }
    }

    // =========================================================================
    // Shared Chip Helper & Lifecycle
    // =========================================================================

    private fun createRegionChip(parent: ViewGroup, code: String, label: String, checked: Boolean): Chip {
        val chip = layoutInflater.inflate(
            R.layout.item_region_chip,
            parent,
            false
        ) as Chip
        chip.id = View.generateViewId()
        chip.tag = code
        chip.text = label
        chip.isChecked = checked
        return chip
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_PROTON_REGION, selectedProtonCountryCode)
    }

    override fun onDestroyView() {
        if (isTesting204) {
            repo.cancel204Test()
            isTesting204 = false
        }
        testJob?.cancel()
        super.onDestroyView()
        _binding = null
    }

    // =========================================================================
    // Adapters
    // =========================================================================

    private class VpnGateAdapter(
        private val onUseChain: (VpnGateNode) -> Unit,
        private val onUseDirect: (VpnGateNode) -> Unit
    ) : RecyclerView.Adapter<VpnGateAdapter.VH>() {

        private var items: List<VpnGateNode> = emptyList()
        private var selected: VpnGateNode? = null

        fun submitList(list: List<VpnGateNode>, sel: VpnGateNode?) {
            items = list
            selected = sel
            notifyDataSetChanged()
        }

        fun setSelected(sel: VpnGateNode?) {
            selected = sel
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemVpngateNodeBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            val ctx = holder.itemView.context

            holder.binding.tvVgCountryIsp.text = formatRegionLabel(item)

            when {
                item.passedGoogle204 -> {
                    holder.binding.tvVg204Badge.visibility = View.VISIBLE
                    holder.binding.tvVg204Badge.text = "${item.google204Ms}ms"
                    holder.binding.tvVg204Badge.setBackgroundColor(
                        ContextCompat.getColor(ctx, R.color.badge_green_bg)
                    )
                    holder.binding.tvVg204Badge.setTextColor(
                        ContextCompat.getColor(ctx, R.color.accent_primary)
                    )
                }
                item.google204Tested -> {
                    holder.binding.tvVg204Badge.visibility = View.VISIBLE
                    holder.binding.tvVg204Badge.text = "超时"
                    holder.binding.tvVg204Badge.setBackgroundColor(
                        ContextCompat.getColor(ctx, R.color.chip_bg)
                    )
                    holder.binding.tvVg204Badge.setTextColor(
                        ContextCompat.getColor(ctx, R.color.text_muted)
                    )
                }
                else -> {
                    holder.binding.tvVg204Badge.visibility = View.GONE
                }
            }

            holder.binding.tvVgEndpoint.text =
                "${item.displayEndpoint} (${item.protocol})"
            holder.binding.tvVgResidentialBadge.visibility =
                if (item.isHomeBroadband) View.VISIBLE else View.GONE
            if (item.hostName.isNotBlank()) {
                holder.binding.tvVgHostName.visibility = View.VISIBLE
                holder.binding.tvVgHostName.text = "· ${item.hostName}"
            } else {
                holder.binding.tvVgHostName.visibility = View.GONE
            }

            if (item.rdns.isNotBlank()) {
                holder.binding.tvVgRdns.visibility = View.VISIBLE
                holder.binding.tvVgRdns.text = "PTR: ${item.rdns}"
            } else {
                holder.binding.tvVgRdns.visibility = View.GONE
            }

            val pingPart = when {
                item.passedGoogle204 -> "延迟 ${item.google204Ms}ms"
                item.liveRttMs > 0 -> "握手 ${item.liveRttMs}ms"
                item.ping >= 0 -> "报告 ${item.ping}ms"
                else -> "延迟未知"
            }
            val speedStr = String.format(Locale.US, "%.1f Mbps", item.speedMbps)
            holder.binding.tvVgMetrics.text = "$pingPart · $speedStr · 在线 ${item.sessions}"

            val isSel = selected?.ip == item.ip && selected?.remotePort == item.remotePort
            holder.binding.cardVpnGate.strokeColor = ContextCompat.getColor(
                ctx,
                when {
                    isSel -> R.color.accent_secondary
                    item.passedGoogle204 -> R.color.accent_primary
                    else -> R.color.stroke_subtle
                }
            )
            holder.binding.cardVpnGate.strokeWidth = if (isSel) 3 else 1

            holder.binding.btnUseChain.setOnClickListener { onUseChain(item) }
            holder.binding.btnUseDirect.setOnClickListener { onUseDirect(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemVpngateNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }

    private class ProtonNodeAdapter(
        private val onUseChain: (ProtonServerNode) -> Unit
    ) : RecyclerView.Adapter<ProtonNodeAdapter.VH>() {

        private var items: List<ProtonServerNode> = emptyList()
        private var selected: ProtonServerNode? = null

        fun submitList(list: List<ProtonServerNode>, sel: ProtonServerNode?) {
            items = list
            selected = sel
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemProtonNodeBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            val ctx = holder.itemView.context

            val countryLabel = ProtonRepository.countryDisplayName(item.exitCountry)
            holder.binding.tvProtonNodeTitle.text = "${item.name} · $countryLabel"

            holder.binding.tvProtonLoadBadge.text = "负载 ${item.load}%"
            val (bgColor, textColor) = when {
                item.load < 60 -> R.color.badge_green_bg to R.color.accent_primary
                item.load < 85 -> R.color.badge_blue_bg to R.color.accent_amber
                else -> R.color.badge_rose_bg to R.color.accent_danger
            }
            holder.binding.tvProtonLoadBadge.setBackgroundColor(ContextCompat.getColor(ctx, bgColor))
            holder.binding.tvProtonLoadBadge.setTextColor(ContextCompat.getColor(ctx, textColor))

            holder.binding.tvProtonNodeEndpoint.text = "${item.displayEndpoint} (WireGuard)"
            val cityPart = item.city.takeIf { it.isNotBlank() }?.let { "$it · " }.orEmpty()
            holder.binding.tvProtonNodeMeta.text = "${cityPart}免费节点 · 双重 WireGuard 链式出口"

            val isSel = selected?.nodeKey == item.nodeKey
            holder.binding.cardProtonNode.strokeColor = ContextCompat.getColor(
                ctx,
                if (isSel) R.color.accent_secondary else R.color.stroke_subtle
            )
            holder.binding.cardProtonNode.strokeWidth = if (isSel) 3 else 1

            holder.binding.btnUseProtonChain.setOnClickListener { onUseChain(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemProtonNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }

    companion object {
        private const val COUNTRY_ALL = "__ALL__"
        private const val STATE_PROTON_REGION = "proton_region"

        private val COUNTRY_CN_NAMES = mapOf(
            "JP" to "日本",
            "KR" to "韩国",
            "US" to "美国",
            "TW" to "中国台湾",
            "HK" to "中国香港",
            "SG" to "新加坡",
            "TH" to "泰国",
            "VN" to "越南",
            "ID" to "印度尼西亚",
            "MY" to "马来西亚",
            "PH" to "菲律宾",
            "IN" to "印度",
            "GB" to "英国",
            "UK" to "英国",
            "DE" to "德国",
            "FR" to "法国",
            "NL" to "荷兰",
            "RU" to "俄罗斯",
            "CA" to "加拿大",
            "AU" to "澳大利亚",
            "NZ" to "新西兰",
            "BR" to "巴西",
            "AR" to "阿根廷",
            "MX" to "墨西哥",
            "IT" to "意大利",
            "ES" to "西班牙",
            "SE" to "瑞典",
            "CH" to "瑞士",
            "PL" to "波兰",
            "UA" to "乌克兰",
            "TR" to "土耳其",
            "ZA" to "南非",
            "IL" to "以色列",
            "AE" to "阿联酋",
            "KH" to "柬埔寨",
            "LA" to "老挝",
            "MM" to "缅甸",
            "BD" to "孟加拉国",
            "PK" to "巴基斯坦",
            "MN" to "蒙古",
            "RO" to "罗马尼亚",
            "FI" to "芬兰",
            "NO" to "挪威",
            "DK" to "丹麦",
            "AT" to "奥地利",
            "BE" to "比利时",
            "IE" to "爱尔兰",
            "PT" to "葡萄牙",
            "CZ" to "捷克",
            "GR" to "希腊",
            "CL" to "智利",
            "CO" to "哥伦比亚",
            "PE" to "秘鲁",
            "VE" to "委内瑞拉",
            "EG" to "埃及"
        )

        private fun normalizeCountryKey(node: VpnGateNode): String {
            val shortCode = node.countryShort.trim().uppercase(Locale.US)
            if (shortCode.isNotBlank()) return shortCode
            val longName = node.countryLong.trim()
            return if (longName.isNotBlank()) longName else "OTHER"
        }

        private fun localizedCountryName(code: String, countryLong: String): String {
            return COUNTRY_CN_NAMES[code]
                ?: countryLong.takeIf { it.isNotBlank() }
                ?: code
        }

        private fun formatRegionLabel(node: VpnGateNode): String {
            val code = normalizeCountryKey(node)
            val regionName = localizedCountryName(code, node.countryLong)
            return if (node.ispLabel.isNotBlank()) {
                "$regionName ($code) · ${node.ispLabel}"
            } else {
                "$regionName ($code)"
            }
        }
    }
}
