package com.vegsh.vpn.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.vegsh.vpn.R
import com.vegsh.vpn.data.MASQUE_H2
import com.vegsh.vpn.data.MASQUE_H3
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.WarpEndpoint
import com.vegsh.vpn.data.WarpRepository
import com.vegsh.vpn.data.WarpScanCoordinator
import com.vegsh.vpn.data.WarpScanUiState
import com.vegsh.vpn.data.WarpVerifyStatus
import com.vegsh.vpn.data.accepts
import com.vegsh.vpn.data.allowsWarpRefresh
import com.vegsh.vpn.databinding.FragmentWarpNodesBinding
import com.vegsh.vpn.databinding.ItemWarpNodeBinding
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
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
            if (!checked && store.getManualWarpNode() == null) {
                store.setManualWarpNode(WarpScanCoordinator.state.value.nodes.firstOrNull())
            }
            store.setAutoLowestWarp(checked)
            adapter.refreshSelection(checked, store.getManualWarpNode())
        }

        val masque = store.getWarpProtocol().isMasque
        if (masque) {
            binding.chipGroupMasque.visibility = View.VISIBLE
            val initial = when (store.masqueFilter().transport) {
                MASQUE_H3 -> R.id.chipMasqueH3
                MASQUE_H2 -> R.id.chipMasqueH2
                else -> R.id.chipMasqueAuto
            }
            binding.chipGroupMasque.check(initial)
            binding.chipGroupMasque.setOnCheckedStateChangeListener { _, ids ->
                val transport = when {
                    R.id.chipMasqueH3 in ids -> MASQUE_H3
                    R.id.chipMasqueH2 in ids -> MASQUE_H2
                    else -> ""
                }
                if (transport != store.masqueFilter().transport) {
                    store.setMasqueTransport(transport)
                    updateMasqueFilter()
                }
            }
        }
        selectedScope = store.getWarpScanScope()
        val initialChipId = when (selectedScope) {
            "ipv6" -> R.id.chipScopeIpv6
            "dual" -> R.id.chipScopeDual
            else -> R.id.chipScopeAll
        }
        binding.chipGroupScope.check(initialChipId)
        binding.chipGroupScope.setOnCheckedStateChangeListener { _, checkedIds ->
            selectedScope = when {
                checkedIds.contains(R.id.chipScopeIpv6) -> "ipv6"
                checkedIds.contains(R.id.chipScopeDual) -> "dual"
                else -> "all"
            }
            if (selectedScope != store.getWarpScanScope()) {
                store.setWarpScanScope(selectedScope)
                if (masque) updateMasqueFilter()
            }
        }

        adapter = WarpNodeAdapter { node ->
            val host = activity as? MainActivity ?: return@WarpNodeAdapter
            val runtime = VpnRuntimeState.snapshot.value
            val protocol = store.getWarpProtocol()
            if (!protocol.accepts(node) || (node.isMasque && !store.masqueFilter().accepts(node))) return@WarpNodeAdapter
            val alreadyDirect = runtime.state == ConnectionState.CONNECTED &&
                runtime.mode == ProxyMode.WARP_DIRECT && runtime.activeWarpProtocol == protocol &&
                runtime.activeWarpEndpoint == node.address && runtime.activeMasqueTransport == node.transport
            WarpScanCoordinator.stopScan(store, adapter.currentItems(), forConnection = true)
            store.selectDirectWarp(node)
            binding.swAutoLowest.isChecked = false
            adapter.refreshSelection(false, node)
            host.navigateToHome()
            if (!alreadyDirect) host.connectVpnNow()
        }

        layoutManager = LinearLayoutManager(requireContext())
        binding.rvWarpNodes.layoutManager = layoutManager
        binding.rvWarpNodes.adapter = adapter

        // Immediately render current preserved state & restore scroll position before returning to screen
        hasRestoredScroll = false
        renderState(WarpScanCoordinator.state.value)

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(
                    WarpScanCoordinator.state,
                    VpnRuntimeState.snapshot.map { it.state }.distinctUntilChanged()
                ) { scan, connection -> scan to connection }.collect { (scan, connection) ->
                    renderState(scan, connection)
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
            WarpScanCoordinator.stopScan(store, adapter.currentItems())
        }
    }

    private fun updateMasqueFilter() {
        if (store.getManualWarpNode() == null) store.resetWarpSelection()
        hasRestoredScroll = false
        WarpScanCoordinator.reloadNodes(store)
    }

    private fun renderState(
        uiState: WarpScanUiState,
        connection: ConnectionState = VpnRuntimeState.snapshot.value.state
    ) {
        if (_binding == null) return
        setScanningUi(uiState.isScanning, uiState.verifying, connection.allowsWarpRefresh(automatic = false))
        if (uiState.isScanning || uiState.verifying) {
            val done = if (uiState.isScanning) uiState.scanned else uiState.verified
            val count = (if (uiState.isScanning) uiState.total else uiState.verifyTotal).coerceAtLeast(1)
            binding.progressScan.max = count
            binding.progressScan.progress = done.coerceIn(0, count)
        }
        binding.tvScanSummary.visibility = if (uiState.summaryText.isBlank()) View.GONE else View.VISIBLE
        binding.tvScanSummary.text = uiState.summaryText

        val nodes = uiState.nodes
        val auto = store.isAutoLowestWarp()
        binding.swAutoLowest.isChecked = auto
        adapter.submitList(
            nodes,
            auto,
            if (auto) null else store.getManualWarpNode(),
            uiState.verifying,
            nodes.map(uiState::statusOf)
        )

        if (!hasRestoredScroll && nodes.isNotEmpty()) {
            hasRestoredScroll = true
            val pos = WarpScanCoordinator.lastScrollPosition
            val offset = WarpScanCoordinator.lastScrollOffset
            if (pos in nodes.indices) {
                layoutManager.scrollToPositionWithOffset(pos, offset)
            }
        }
    }

    private fun setScanningUi(scanning: Boolean, verifying: Boolean, canStart: Boolean) {
        if (_binding == null) return
        // The list is already complete during the pass, so a new refresh stays
        // available and the stop button ends the pass instead.
        val canFilter = !scanning && canStart
        binding.btnQuickScan.isEnabled = canFilter
        binding.btnFullScan.isEnabled = canFilter
        binding.chipScopeAll.isEnabled = canFilter
        binding.chipScopeIpv6.isEnabled = canFilter
        binding.chipScopeDual.isEnabled = canFilter
        binding.chipMasqueAuto.isEnabled = canFilter
        binding.chipMasqueH3.isEnabled = canFilter
        binding.chipMasqueH2.isEnabled = canFilter
        val busy = scanning || verifying
        binding.btnStopScan.visibility = if (busy) View.VISIBLE else View.GONE
        binding.progressScan.visibility = if (busy) View.VISIBLE else View.GONE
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
        private var lowestKey: String? = null
        private var verifying: Boolean = false
        private var statuses: List<WarpVerifyStatus> = emptyList()

        fun currentItems(): List<WarpEndpoint> = items.toList()

        fun submitList(
            list: List<WarpEndpoint>,
            auto: Boolean,
            manual: WarpEndpoint?,
            connectivityPass: Boolean,
            verifyStatuses: List<WarpVerifyStatus>
        ) {
            // The coordinator supplies unique, immutable snapshots. Progress
            // without node changes reuses the exact same list instance.
            if (list == items && autoLowest == auto && manualSelected == manual &&
                verifying == connectivityPass && statuses == verifyStatuses
            ) return
            items = list
            autoLowest = auto
            manualSelected = manual
            verifying = connectivityPass
            statuses = verifyStatuses
            lowestKey = items.minByOrNull { it.rttMs }?.nodeKey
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
            val isLowest = lowestKey != null && item.nodeKey == lowestKey
            holder.binding.tvLowestBadge.visibility = if (isLowest) View.VISIBLE else View.GONE
            holder.binding.tvIpv6Badge.visibility =
                if (item.isIPv6 && !item.isMasque) View.VISIBLE else View.GONE

            val rttColor = when {
                item.rttMs <= 80 -> R.color.accent_primary
                item.rttMs <= 180 -> R.color.accent_amber
                else -> R.color.accent_danger
            }
            holder.binding.tvRtt.setTextColor(ContextCompat.getColor(ctx, rttColor))

            val isSelected = if (autoLowest) {
                isLowest
            } else {
                manualSelected?.address == item.address && manualSelected?.transport == item.transport
            }
            holder.binding.cardWarpNode.strokeColor = ContextCompat.getColor(
                ctx,
                if (isSelected) R.color.accent_primary else R.color.stroke_subtle
            )
            holder.binding.cardWarpNode.strokeWidth = if (isSelected) 3 else 1
            val parts = buildList {
                if (item.isMasque) {
                    add(item.transport)
                    add(if (item.isIPv6) "IPv6" else "IPv4")
                }
                // The pass walks the list from the top, so every node without a
                // result yet is the one waiting for, or under, its test.
                when (statuses.getOrNull(position)) {
                    WarpVerifyStatus.Passed -> add("连通性 ${item.googleRttMs} ms")
                    WarpVerifyStatus.Failed -> add("连通失败")
                    WarpVerifyStatus.Pending -> if (verifying) add("测试中")
                    null -> Unit
                }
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
