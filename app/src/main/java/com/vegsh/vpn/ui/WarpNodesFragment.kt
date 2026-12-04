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
import com.vegsh.vpn.R
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpScanCoordinator
import com.vegsh.vpn.data.WarpScanUiState
import com.vegsh.vpn.databinding.FragmentWarpNodesBinding
import com.vegsh.vpn.databinding.ItemWarpNodeBinding
import kotlinx.coroutines.launch

class WarpNodesFragment : Fragment() {

    private var _binding: FragmentWarpNodesBinding? = null
    private val binding get() = _binding!!

    private lateinit var store: PrefsStore
    private lateinit var warpRepo: WarpRepository
    private lateinit var adapter: WarpNodeAdapter
    private lateinit var layoutManager: LinearLayoutManager
    private var selectedScope: String = "all"
    private var hasRestoredScroll: Boolean = false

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
        WarpScanCoordinator.ensureLoaded(store)

        binding.swAutoLowest.isChecked = store.isAutoLowestWarp()
        binding.swAutoLowest.setOnCheckedChangeListener { _, checked ->
            store.setAutoLowestWarp(checked)
            adapter.refreshSelection(checked, store.getManualWarpNode())
        }

        selectedScope = store.getWarpScanScope()
        val initialChipId = when (selectedScope) {
            "only_8x" -> R.id.chipScope8x
            "ipv6" -> R.id.chipScopeIpv6
            "dual" -> R.id.chipScopeDual
            else -> R.id.chipScopeAll
        }
        binding.chipGroupScope.check(initialChipId)
        binding.chipGroupScope.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedScope = when {
                checkedIds.contains(R.id.chipScope8x) -> "only_8x"
                checkedIds.contains(R.id.chipScopeIpv6) -> "ipv6"
                checkedIds.contains(R.id.chipScopeDual) -> "dual"
                else -> "all"
            }
            store.setWarpScanScope(selectedScope)
        }

        adapter = WarpNodeAdapter(
            onClick = { node ->
                val prevManual = store.getManualWarpNode()
                val wasAuto = store.isAutoLowestWarp()
                store.setAutoLowestWarp(false)
                store.setManualWarpNode(node)
                binding.swAutoLowest.isChecked = false
                adapter.refreshSelection(false, node)

                val regionPart = node.regionDisplay.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
                val runtime = VpnRuntimeState.snapshot.value
                val isActive = runtime.state == ConnectionState.CONNECTED ||
                    runtime.state == ConnectionState.CONNECTING
                val usesWarp = store.getProxyMode() != ProxyMode.VPNGATE_DIRECT
                val isSameConnectedNode = !wasAuto &&
                    prevManual?.address == node.address &&
                    runtime.activeWarpEndpoint.contains(node.address)

                if (isActive && usesWarp && !isSameConnectedNode) {
                    Toast.makeText(
                        requireContext(),
                        "正在切换至 ${node.address}$regionPart…",
                        Toast.LENGTH_SHORT
                    ).show()
                    (activity as? MainActivity)?.connectVpnNow()
                } else {
                    Toast.makeText(
                        requireContext(),
                        "已手动选择 WARP 节点: ${node.address}$regionPart (${node.rttMs}ms)",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        )

        layoutManager = LinearLayoutManager(requireContext())
        binding.rvWarpNodes.layoutManager = layoutManager
        binding.rvWarpNodes.adapter = adapter

        // Immediately render current preserved state & restore scroll position before returning to screen
        hasRestoredScroll = false
        renderState(WarpScanCoordinator.state.value)

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                WarpScanCoordinator.state.collect { uiState ->
                    renderState(uiState)
                }
            }
        }

        binding.btnQuickScan.setOnClickListener {
            WarpScanCoordinator.saveScrollPosition(0, 0)
            WarpScanCoordinator.startScan(store, warpRepo, fullScan = false, scope = selectedScope)
        }
        binding.btnFullScan.setOnClickListener {
            WarpScanCoordinator.saveScrollPosition(0, 0)
            WarpScanCoordinator.startScan(store, warpRepo, fullScan = true, scope = selectedScope)
        }
        binding.btnStopScan.setOnClickListener {
            WarpScanCoordinator.stopScan(store, warpRepo, adapter.currentItems())
        }
    }

    private fun renderState(uiState: WarpScanUiState) {
        if (_binding == null) return
        setScanningUi(uiState.isScanning)
        if (uiState.isScanning) {
            binding.progressScan.max = uiState.total.coerceAtLeast(1)
            binding.progressScan.progress = uiState.scanned.coerceIn(0, uiState.total.coerceAtLeast(1))
        }
        binding.tvScanSummary.visibility = if (uiState.summaryText.isBlank()) View.GONE else View.VISIBLE
        binding.tvScanSummary.text = uiState.summaryText

        val nodes = uiState.nodes
        adapter.submitList(nodes, store.isAutoLowestWarp(), store.getManualWarpNode())

        if (!hasRestoredScroll && nodes.isNotEmpty()) {
            hasRestoredScroll = true
            val pos = WarpScanCoordinator.lastScrollPosition
            val offset = WarpScanCoordinator.lastScrollOffset
            if (pos in nodes.indices) {
                layoutManager.scrollToPositionWithOffset(pos, offset)
            }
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

    private fun persistScrollPosition() {
        if (_binding == null) return
        val firstPos = layoutManager.findFirstVisibleItemPosition()
        if (firstPos != RecyclerView.NO_POSITION) {
            val firstView = layoutManager.findViewByPosition(firstPos)
            val offset = firstView?.top ?: 0
            WarpScanCoordinator.saveScrollPosition(firstPos, offset)
        }
    }

    override fun onPause() {
        persistScrollPosition()
        super.onPause()
    }

    override fun onDestroyView() {
        persistScrollPosition()
        super.onDestroyView()
        _binding = null
    }

    private class WarpNodeAdapter(
        private val onClick: (WarpEndpoint) -> Unit
    ) : RecyclerView.Adapter<WarpNodeAdapter.VH>() {

        private var items: List<WarpEndpoint> = emptyList()
        private var autoLowest: Boolean = true
        private var manualSelected: WarpEndpoint? = null
        private var lowestIp: String? = null

        fun currentItems(): List<WarpEndpoint> = items.toList()

        fun submitList(list: List<WarpEndpoint>, auto: Boolean, manual: WarpEndpoint?) {
            // Preserve the exact order passed in (only deduplicate by IP)
            val clean = list.distinctBy { it.ip }
            if (clean == items && autoLowest == auto && manualSelected == manual) {
                return
            }
            items = clean
            autoLowest = auto
            manualSelected = manual
            lowestIp = items.minByOrNull { it.rttMs }?.ip
            notifyDataSetChanged()
        }

        fun refreshSelection(auto: Boolean, manual: WarpEndpoint?) {
            if (autoLowest == auto && manualSelected == manual) return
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
            val isLowest = lowestIp != null && item.ip == lowestIp
            holder.binding.tvLowestBadge.visibility = if (isLowest) View.VISIBLE else View.GONE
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
                isLowest
            } else {
                manualSelected?.ip == item.ip && manualSelected?.port == item.port
            }
            holder.binding.cardWarpNode.strokeColor = ContextCompat.getColor(
                ctx,
                if (isSelected) R.color.accent_primary else R.color.stroke_subtle
            )
            holder.binding.cardWarpNode.strokeWidth = if (isSelected) 3 else 1
            val parts = buildList {
                if (item.googleRttMs > 0) add("Google ${item.googleRttMs} ms")
                when {
                    isSelected && autoLowest -> add("自动首选")
                    isSelected -> add("已选中")
                }
            }
            if (parts.isEmpty()) {
                holder.binding.tvNodeSubtitle.visibility = View.GONE
            } else {
                holder.binding.tvNodeSubtitle.visibility = View.VISIBLE
                holder.binding.tvNodeSubtitle.text = parts.joinToString(" · ")
            }

            holder.binding.cardWarpNode.setOnClickListener { onClick(item) }
        }

        override fun getItemCount(): Int = items.size

        class VH(val binding: ItemWarpNodeBinding) : RecyclerView.ViewHolder(binding.root)
    }
}
