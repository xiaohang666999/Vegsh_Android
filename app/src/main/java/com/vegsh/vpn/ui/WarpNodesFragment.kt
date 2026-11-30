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
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpScanProgress
import com.vegsh.vpn.databinding.FragmentWarpNodesBinding
import com.vegsh.vpn.databinding.ItemWarpNodeBinding
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

class WarpNodesFragment : Fragment() {

    private var _binding: FragmentWarpNodesBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository
    private lateinit var adapter: WarpNodeAdapter
    private var scanJob: Job? = null
    private var selectedScope: String = "all"

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View {
        _binding = FragmentWarpNodesBinding.inflate(inflater, container, false)
        return binding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        store = PrefsStore(requireContext())
        warpRepo = WarpRepository(store)

        binding.swAutoLowest.isChecked = store.isAutoLowestWarp()
        binding.swAutoLowest.setOnCheckedChangeListener { _, checked ->
            store.setAutoLowestWarp(checked)
            adapter.refreshSelection(checked, store.getManualWarpNode())
        }

        binding.chipGroupScope.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedScope = when {
                checkedIds.contains(R.id.chipScope8x) -> "only_8x"
                checkedIds.contains(R.id.chipScopeIpv6) -> "ipv6"
                checkedIds.contains(R.id.chipScopeDual) -> "dual"
                else -> "all"
            }
        }

        adapter = WarpNodeAdapter(
            onClick = { node ->
                store.setAutoLowestWarp(false)
                store.setManualWarpNode(node)
                binding.swAutoLowest.isChecked = false
                adapter.refreshSelection(false, node)
                val regionPart = node.regionDisplay.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                Toast.makeText(
                    requireContext(),
                    "已手动选择 WARP 节点: ${node.address}$regionPart (${node.rttMs}ms)",
                    Toast.LENGTH_SHORT
                ).show()
            }
        )

        binding.rvWarpNodes.layoutManager = LinearLayoutManager(requireContext())
        binding.rvWarpNodes.adapter = adapter

        val cached = store.getWarpNodes()
        adapter.submitList(cached, store.isAutoLowestWarp(), store.getManualWarpNode())
        if (cached.isNotEmpty()) {
            val count8x = cached.count { it.is8x }
            binding.tvScanSummary.text =
                "已缓存 ${cached.size} 个唯一 IP 节点（其中 8.x 节点 $count8x 个）· 最低延迟 ${cached.first().rttMs} ms"
        }

        binding.btnQuickScan.setOnClickListener { startScan(fullScan = false) }
        binding.btnFullScan.setOnClickListener { startScan(fullScan = true) }
        binding.btnStopScan.setOnClickListener {
            warpRepo.cancelScan()
            scanJob?.cancel()
            setScanningUi(false)
        }
    }

    private fun startScan(fullScan: Boolean) {
        scanJob?.cancel()
        setScanningUi(true)
        val scopeLabel = when (selectedScope) {
            "only_8x" -> "8.x 专属网段 (8 个 /24)"
            "ipv6" -> "IPv6 WARP (2606:4700:d0/d1::)"
            "dual" -> "双栈 IPv4 (14 网段含 8.x) + IPv6 WARP"
            else -> "全部 14 个活跃 IPv4 网段 (含 8.x)"
        }
        binding.tvScanSummary.text =
            if (fullScan) "正在全量扫描 $scopeLabel…" else "正在随机抽样刷新扫描 $scopeLabel…"

        scanJob = viewLifecycleOwner.lifecycleScope.launch {
            val result = warpRepo.scanEndpoints(fullScan = fullScan, scope = selectedScope) { progress ->
                view?.post { updateScanProgress(progress) }
            }
            setScanningUi(false)
            result.onSuccess { list ->
                adapter.submitList(list, store.isAutoLowestWarp(), store.getManualWarpNode())
                binding.tvScanSummary.text = if (list.isEmpty()) {
                    "未扫描到可连通 WARP 节点，请检查当前网络是否屏蔽 UDP 或切换 Wi-Fi/移动数据重试"
                } else {
                    val count8x = list.count { it.is8x }
                    "扫描完成：发现 ${list.size} 个唯一 IP 可用节点（8.x 节点 $count8x 个）· 最低延迟 ${list.first().rttMs} ms"
                }
            }.onFailure { err ->
                binding.tvScanSummary.text = "扫描失败：${err.message}"
            }
        }
    }

    private fun updateScanProgress(p: WarpScanProgress) {
        if (_binding == null) return
        val total = p.total.coerceAtLeast(1L)
        binding.progressScan.max = total.toInt()
        binding.progressScan.progress = p.scanned.toInt()
        val nodes = (p.nodes ?: emptyList()).distinctBy { it.ip }
        val count8x = nodes.count { it.is8x }
        adapter.submitList(nodes, store.isAutoLowestWarp(), store.getManualWarpNode())
        binding.tvScanSummary.text = if (p.phase == "detecting_region") {
            "UDP 扫描完成（共 ${nodes.size} 个，含 8.x 共 $count8x 个），正在实测 Cloudflare 落地地区 (SIN/NRT/LAX)…"
        } else {
            "扫描进度 ${p.scanned} / ${p.total} IP · 已发现 ${nodes.size} 个唯一 IP（8.x: $count8x 个）"
        }
    }

    private fun setScanningUi(scanning: Boolean) {
        if (_binding == null) return
        binding.btnQuickScan.isEnabled = !scanning
        binding.btnFullScan.isEnabled = !scanning
        binding.chipScopeAll.isEnabled = !scanning
        binding.chipScope8x.isEnabled = !scanning
        binding.chipScopeIpv6.isEnabled = !scanning
        binding.chipScopeDual.isEnabled = !scanning
        binding.btnStopScan.visibility = if (scanning) View.VISIBLE else View.GONE
        binding.progressScan.visibility = if (scanning) View.VISIBLE else View.GONE
    }

    override fun onDestroyView() {
        super.onDestroyView()
        _binding = null
    }

    private class WarpNodeAdapter(
        private val onClick: (WarpEndpoint) -> Unit
    ) : RecyclerView.Adapter<WarpNodeAdapter.VH>() {

        private var items: List<WarpEndpoint> = emptyList()
        private var autoLowest: Boolean = true
        private var manualSelected: WarpEndpoint? = null

        fun submitList(list: List<WarpEndpoint>, auto: Boolean, manual: WarpEndpoint?) {
            items = list.distinctBy { it.ip }
            autoLowest = auto
            manualSelected = manual
            notifyDataSetChanged()
        }

        fun refreshSelection(auto: Boolean, manual: WarpEndpoint?) {
            autoLowest = auto
            manualSelected = manual
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemWarpNodeBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            val ctx = holder.itemView.context
            holder.binding.tvEndpoint.text = item.address
            holder.binding.tvRtt.text = "${item.rttMs} ms"
            holder.binding.tvLowestBadge.visibility = if (position == 0) View.VISIBLE else View.GONE
            if (item.is8x) {
                holder.binding.tv8xBadge.visibility = View.VISIBLE
                holder.binding.tv8xBadge.text = "8.x"
            } else if (item.isIPv6) {
                holder.binding.tv8xBadge.visibility = View.VISIBLE
                holder.binding.tv8xBadge.text = "IPv6"
            } else {
                holder.binding.tv8xBadge.visibility = View.GONE
            }

            val regionText = item.regionDisplay
            if (regionText.isNotBlank()) {
                holder.binding.tvRegionBadge.visibility = View.VISIBLE
                holder.binding.tvRegionBadge.text = regionText
            } else {
                holder.binding.tvRegionBadge.visibility = View.GONE
            }

            val rttColor = when {
                item.rttMs <= 80 -> R.color.accent_primary
                item.rttMs <= 180 -> R.color.accent_amber
                else -> R.color.accent_danger
            }
            holder.binding.tvRtt.setTextColor(ContextCompat.getColor(ctx, rttColor))

            val isSelected = if (autoLowest) {
                position == 0
            } else {
                manualSelected?.ip == item.ip && manualSelected?.port == item.port
            }
            holder.binding.cardWarpNode.strokeColor = ContextCompat.getColor(
                ctx,
                if (isSelected) R.color.accent_primary else R.color.stroke_subtle
            )
            holder.binding.cardWarpNode.strokeWidth = if (isSelected) 3 else 1
            holder.binding.tvNodeSubtitle.text = when {
                isSelected && autoLowest -> "WireGuard UDP · 连接时自动首选（延迟最低）"
                isSelected -> "WireGuard UDP · 当前已手动选中"
                item.is8x -> "Cloudflare WARP 8.x 节点 · 单 IP 唯一可用端口"
                else -> "WireGuard UDP · 同一 IP 仅保留一个可连通端口"
            }

            holder.binding.cardWarpNode.setOnClickListener { onClick(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemWarpNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
