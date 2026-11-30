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
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.chip.Chip
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.VpnGateNode
import com.vegsh.vpn.data.VpnGateRepository
import com.vegsh.vpn.data.VpnGateTestProgress
import com.vegsh.vpn.databinding.FragmentVpngateBinding
import com.vegsh.vpn.databinding.ItemVpngateNodeBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import java.util.Locale

class VpnGateFragment : Fragment() {

    private var _binding: FragmentVpngateBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var repo: VpnGateRepository
    private lateinit var adapter: VpnGateAdapter

    private var allNodes: List<VpnGateNode> = emptyList()
    private var selectedCountryCode: String = COUNTRY_ALL
    private var isRebuildingChips: Boolean = false
    private var isLoading: Boolean = false
    private var isTesting204: Boolean = false
    private var testJob: Job? = null
    private var lastAutoRefreshWarpEp: String = ""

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
                store.setProxyMode(ProxyMode.VPNGATE_DIRECT)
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

        binding.chipGroupRegion.setOnCheckedStateChangeListener { group, checkedIds ->
            if (isRebuildingChips) return@setOnCheckedStateChangeListener
            val checkedId = checkedIds.firstOrNull()
            val chip = checkedId?.let { group.findViewById<Chip>(it) }
            val newCode = (chip?.tag as? String) ?: COUNTRY_ALL
            if (newCode != selectedCountryCode) {
                selectedCountryCode = newCode
                applyListOnly()
            }
        }

        binding.btnRefreshVpnGate.setOnClickListener { refreshFromNetwork() }
        binding.btnTest204.setOnClickListener {
            if (isTesting204) {
                stop204Test()
            } else {
                start204Test()
            }
        }

        refreshSelectedBanner()
        allNodes = VpnGateRepository.sortNodesWith204Priority(store.getCachedVpnGateNodes())
        if (allNodes.isNotEmpty()) {
            rebuildRegionChipsAndList()
        } else {
            rebuildRegionChipsAndList()
            refreshFromNetwork()
        }

        // If user connects WARP while list was empty/failed, automatically fetch through the connected WARP
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                VpnRuntimeState.snapshot.collectLatest { snap ->
                    if (_binding == null) return@collectLatest
                    val connectedWarp = snap.state == ConnectionState.CONNECTED && snap.activeWarpEndpoint.isNotBlank()
                    if (connectedWarp && allNodes.isEmpty() && !isLoading && lastAutoRefreshWarpEp != snap.activeWarpEndpoint) {
                        lastAutoRefreshWarpEp = snap.activeWarpEndpoint
                        refreshFromNetwork()
                    }
                }
            }
        }
    }

    private fun refreshFromNetwork() {
        if (isLoading) return
        if (isTesting204) stop204Test()

        isLoading = true
        binding.btnRefreshVpnGate.isEnabled = false
        binding.btnTest204.isEnabled = false
        binding.progressVpnGate.isIndeterminate = true
        binding.progressVpnGate.visibility = View.VISIBLE

        val snap = VpnRuntimeState.snapshot.value
        val viaActiveWarp = snap.state == ConnectionState.CONNECTED && snap.activeWarpEndpoint.isNotBlank()
        binding.tvVpnGateStatus.text = if (viaActiveWarp) {
            "正在直接通过当前连接的 WARP (${snap.activeWarpEndpoint}) 拉取全部 VPNGate 节点…"
        } else {
            "正在通过 WARP 隧道拉取全部国家/地区的 VPNGate 节点…"
        }

        viewLifecycleOwner.lifecycleScope.launch {
            val res = repo.fetchNodes(probeJpNodes = false)
            isLoading = false
            if (_binding == null) return@launch
            binding.btnRefreshVpnGate.isEnabled = true
            binding.btnTest204.isEnabled = true
            binding.progressVpnGate.visibility = View.GONE
            res.onSuccess { fetchResult ->
                val list = VpnGateRepository.sortNodesWith204Priority(fetchResult.nodes)
                allNodes = list
                val regionCount = list.map { normalizeCountryKey(it) }.distinct().size
                binding.tvVpnGateStatus.text =
                    "已通过 ${fetchResult.routeDesc} 获取 ${list.size} 个节点（覆盖 $regionCount 个国家/地区），可按国家筛选或点「延迟测试」"
                rebuildRegionChipsAndList()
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
            Toast.makeText(requireContext(), "当前列表为空，请先刷新节点", Toast.LENGTH_SHORT).show()
            return
        }

        val targetKeys = targets.map { it.nodeKey }.toSet()
        allNodes = allNodes.map { n ->
            if (n.nodeKey in targetKeys) n.copy(google204Ms = -1L, google204Tested = false) else n
        }
        rebuildRegionChipsAndList()

        isTesting204 = true
        binding.btnRefreshVpnGate.isEnabled = false
        binding.btnTest204.text = "停止测试"
        binding.progressVpnGate.isIndeterminate = false
        binding.progressVpnGate.max = targets.size
        binding.progressVpnGate.progress = 0
        binding.progressVpnGate.visibility = View.VISIBLE
        binding.tvVpnGateStatus.text = "正在通过 WARP 以 20 并发测试 ${targets.size} 个节点的 Google 204 连通性…"

        testJob?.cancel()
        testJob = viewLifecycleOwner.lifecycleScope.launch {
            val res = repo.testNodesGoogle204(
                nodes = targets,
                concurrency = 20
            ) { prog ->
                viewLifecycleOwner.lifecycleScope.launch(Dispatchers.Main) {
                    if (_binding == null) return@launch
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
                val route = finalProg.routeDesc.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
                binding.tvVpnGateStatus.text =
                    "Google 204 并发测试完成$route：共测 ${finalProg.tested}/${finalProg.total} 个，${finalProg.passed} 个通过并已置顶排序"
                if (finalProg.passed > 0) {
                    binding.rvVpnGateNodes.scrollToPosition(0)
                }
            }.onFailure { err ->
                binding.tvVpnGateStatus.text = "延迟测试失败：${err.message}"
                Toast.makeText(requireContext(), "延迟测试失败: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun stop204Test() {
        repo.cancel204Test()
        binding.tvVpnGateStatus.text = "已停止测试，当前已通过 Google 204 的节点已置顶"
    }

    private fun applyTestProgress(prog: VpnGateTestProgress) {
        if (prog.total > 0) {
            binding.progressVpnGate.isIndeterminate = false
            binding.progressVpnGate.max = prog.total
            binding.progressVpnGate.progress = prog.tested
        }
        if (prog.phase.isNotBlank()) {
            binding.tvVpnGateStatus.text = prog.phase
        }
        val results = prog.results.orEmpty()
        if (results.isNotEmpty()) {
            val map = results.associateBy { it.key }
            allNodes = VpnGateRepository.sortNodesWith204Priority(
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
        return VpnGateRepository.sortNodesWith204Priority(base)
    }

    private fun rebuildRegionChipsAndList() {
        val group = binding.chipGroupRegion
        val grouped = allNodes.groupBy { normalizeCountryKey(it) }
            .entries
            .sortedWith(
                compareByDescending<Map.Entry<String, List<VpnGateNode>>> { it.value.size }
                    .thenBy { it.key }
            )

        // If previously selected country disappeared after refresh, fall back to ALL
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
            val allChip = createRegionChip(COUNTRY_ALL, allLabel, selectedCountryCode == COUNTRY_ALL)
            group.addView(allChip)

            for ((code, nodes) in grouped) {
                val sample = nodes.first()
                val name = localizedCountryName(code, sample.countryLong)
                val passCount = nodes.count { it.passedGoogle204 }
                val label = if (passCount > 0) {
                    "$name ($passCount/${nodes.size})"
                } else {
                    "$name (${nodes.size})"
                }
                val chip = createRegionChip(code, label, selectedCountryCode == code)
                group.addView(chip)
            }
        } finally {
            isRebuildingChips = false
        }

        applyListOnly()
    }

    private fun createRegionChip(code: String, label: String, checked: Boolean): Chip {
        val chip = layoutInflater.inflate(
            R.layout.item_region_chip,
            binding.chipGroupRegion,
            false
        ) as Chip
        chip.id = View.generateViewId()
        chip.tag = code
        chip.text = label
        chip.isChecked = checked
        return chip
    }

    private fun applyListOnly() {
        adapter.submitList(filteredNodes(), store.getSelectedVpnGateNode())
    }

    private fun refreshSelectedBanner() {
        val sel = store.getSelectedVpnGateNode()
        binding.tvSelectedVpnGate.text = if (sel == null) {
            "当前未选择 VPNGate 出口节点"
        } else {
            val tagLatency = if (sel.passedGoogle204) " · ${sel.google204Ms}ms" else ""
            "当前已选：${formatRegionLabel(sel)} · ${sel.displayEndpoint}$tagLatency"
        }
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

            // Latency test badge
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
                "${item.displayEndpoint} (${item.protocol}) · ${item.hostName}"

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

    companion object {
        private const val COUNTRY_ALL = "__ALL__"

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
