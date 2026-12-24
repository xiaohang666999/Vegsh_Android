package com.vegsh.vpn.ui

import android.content.Context
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.core.view.isInvisible
import androidx.core.view.isVisible
import androidx.core.widget.doAfterTextChanged
import androidx.fragment.app.DialogFragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.ConcatAdapter
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.vegsh.vpn.R
import com.vegsh.vpn.data.GeoRules
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.databinding.DialogGeoRouteBinding
import com.vegsh.vpn.databinding.ItemGeoCountryBinding
import com.vegsh.vpn.databinding.ItemGeoHeaderBinding
import com.vegsh.vpn.ui.settings.notifyRunningVpn
import com.vegsh.vpn.vpn.VegshVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** The regional routing page: the geo data, and one switch per country. */
class GeoRouteDialogFragment : DialogFragment() {

    private var binding: DialogGeoRouteBinding? = null
    private val countries by lazy { GeoRules.countries() }
    private val query = MutableStateFlow("")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setStyle(STYLE_NO_TITLE, R.style.Theme_Vegsh_Page)
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?): View =
        DialogGeoRouteBinding.inflate(inflater, container, false).also { binding = it }.root

    override fun onStart() {
        super.onStart()
        dialog?.window?.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val views = binding ?: return
        val app = requireContext().applicationContext
        val store = PrefsStore(app)
        val dir = GeoRules.directory(app)

        views.toolbarGeo.setNavigationOnClickListener { dismiss() }
        viewLifecycleOwner.bindReconnectNotice(views.reconnectNotice.root, store)
        val header = HeaderAdapter(
            initialQuery = query.value,
            onQuery = { query.value = it },
            onUpdate = { updateAll(app, dir) }
        )
        val list = CountryAdapter(
            onToggle = { country, on -> toggle(app, store, dir, country, on) },
            onDownload = { country -> download(app, store, dir, country, enable = false) }
        )
        views.rvGeo.adapter = ConcatAdapter(header, list)
        // Rows are rebound in place; animations would take the focus from the search box.
        views.rvGeo.itemAnimator = null

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(GeoRules.Tasks.state, store.directCountryChanges(), query) { tasks, selected, text ->
                    Triple(tasks, selected, text.trim())
                }.collectLatest { (tasks, selected, text) ->
                    val state = withContext(Dispatchers.IO) { snapshot(dir, tasks, selected, text) }
                    header.render(state.first, updating = GeoRules.Tasks.ALL in tasks.busy, strictDns = isPrivateDnsForced())
                    list.submitList(state.second)
                }
            }
        }
    }

    override fun onDestroyView() {
        binding = null
        super.onDestroyView()
    }

    /** The catalog's age and the rows that match the search. Reads the disk. */
    private fun snapshot(
        dir: File,
        tasks: GeoRules.Tasks.State,
        selected: Set<String>,
        text: String
    ): Pair<String, List<Row>> {
        val site = GeoRules.siteFile(dir)
        val hasSite = site.isFile
        val files = dir.list().orEmpty().toSet()
        val format = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        val siteStatus = if (hasSite) "上次成功更新：${format.format(Date(site.lastModified()))}"
        else "尚未下载，开启地区时自动下载"
        val rows = countries
            .filter { text.isEmpty() || it.code.contains(text, ignoreCase = true) || it.name.contains(text, ignoreCase = true) }
            .map { country ->
                val file = GeoRules.ipFile(dir, country.code)
                val downloaded = file.name in files
                val busy = country.code in tasks.busy || GeoRules.Tasks.ALL in tasks.busy
                val status = when {
                    country.code in tasks.busy -> "正在下载…"
                    downloaded -> format.format(Date(file.lastModified())) +
                        if (country.hasDomains && hasSite) " · IP + 域名" else ""
                    else -> "未下载" + if (country.hasDomains) " · 含域名规则" else ""
                }
                Row(
                    country = country,
                    status = status,
                    checked = country.code in selected || country.code in tasks.enabling,
                    downloaded = downloaded,
                    busy = busy
                )
            }
        return siteStatus to rows
    }

    private fun toggle(app: Context, store: PrefsStore, dir: File, country: GeoRules.Country, on: Boolean) {
        if (on && !GeoRules.isReady(dir, country.code)) {
            download(app, store, dir, country, enable = true)
        } else {
            store.setDirectCountry(country.code, on)
            app.notifyRunningVpn(VegshVpnService.ACTION_SYNC_GEO_ROUTE)
        }
    }

    private fun download(app: Context, store: PrefsStore, dir: File, country: GeoRules.Country, enable: Boolean) {
        GeoRules.Tasks.run(country.code, enabling = enable) {
            GeoRules.download(dir, country.code)
                .onSuccess {
                    if (enable) store.setDirectCountry(country.code, true)
                    app.notifyRunningVpn(VegshVpnService.ACTION_SYNC_GEO_ROUTE)
                }
                .onFailure { toast(app, "${country.name}下载失败：${it.message}") }
        }
    }

    private fun updateAll(app: Context, dir: File) {
        GeoRules.Tasks.run(GeoRules.Tasks.ALL) {
            GeoRules.updateAll(dir)
                .onSuccess {
                    app.notifyRunningVpn(VegshVpnService.ACTION_SYNC_GEO_ROUTE)
                    toast(app, "地理数据已更新")
                }
                .onFailure { toast(app, "更新失败，继续使用现有数据：${it.message}") }
        }
    }

    private fun toast(app: Context, message: String) {
        Handler(Looper.getMainLooper()).post { Toast.makeText(app, message, Toast.LENGTH_LONG).show() }
    }

    // In strict mode Android sends lookups over TLS, where their names are hidden.
    private fun isPrivateDnsForced(): Boolean = context?.let {
        Settings.Global.getString(it.contentResolver, "private_dns_mode") == "hostname"
    } ?: false

    private data class Row(
        val country: GeoRules.Country,
        val status: String,
        val checked: Boolean,
        val downloaded: Boolean,
        val busy: Boolean
    )

    /** Everything above the list. It is one item, so it scrolls away with the rows. */
    private class HeaderAdapter(
        private val initialQuery: String,
        private val onQuery: (String) -> Unit,
        private val onUpdate: () -> Unit
    ) : RecyclerView.Adapter<HeaderAdapter.Holder>() {

        class Holder(val views: ItemGeoHeaderBinding) : RecyclerView.ViewHolder(views.root)

        private var siteStatus = ""
        private var updating = false
        private var strictDns = false

        fun render(siteStatus: String, updating: Boolean, strictDns: Boolean) {
            if (siteStatus == this.siteStatus && updating == this.updating && strictDns == this.strictDns) return
            this.siteStatus = siteStatus
            this.updating = updating
            this.strictDns = strictDns
            notifyItemChanged(0, Unit)
        }

        override fun getItemCount() = 1

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder {
            val views = ItemGeoHeaderBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            views.etGeoSearch.setText(initialQuery)
            views.etGeoSearch.doAfterTextChanged { onQuery(it?.toString().orEmpty()) }
            views.btnGeoUpdate.setOnClickListener { onUpdate() }
            return Holder(views)
        }

        override fun onBindViewHolder(holder: Holder, position: Int) {
            holder.views.tvGeoSiteUpdated.text = siteStatus
            holder.views.btnGeoUpdate.isEnabled = !updating
            holder.views.btnGeoUpdate.text = if (updating) "更新中…" else "更新地理数据"
            holder.views.tvGeoWarning.isVisible = strictDns
        }
    }

    private class CountryAdapter(
        private val onToggle: (GeoRules.Country, Boolean) -> Unit,
        private val onDownload: (GeoRules.Country) -> Unit
    ) : ListAdapter<Row, CountryAdapter.Holder>(DIFF) {

        class Holder(val views: ItemGeoCountryBinding) : RecyclerView.ViewHolder(views.root)

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int) =
            Holder(ItemGeoCountryBinding.inflate(LayoutInflater.from(parent.context), parent, false))

        override fun onBindViewHolder(holder: Holder, position: Int) {
            val row = getItem(position)
            val views = holder.views
            views.tvGeoFlag.text = row.country.flag
            views.tvGeoName.text = "${row.country.code}  ${row.country.name}"
            views.tvGeoStatus.text = row.status

            views.btnGeoDownload.isInvisible = row.busy
            views.pbGeo.isVisible = row.busy
            views.btnGeoDownload.setImageResource(if (row.downloaded) R.drawable.ic_geo_refresh else R.drawable.ic_geo_download)
            views.btnGeoDownload.contentDescription =
                (if (row.downloaded) "更新" else "下载") + row.country.name + "的地址数据"
            views.btnGeoDownload.setOnClickListener { onDownload(row.country) }

            views.swGeo.setOnCheckedChangeListener(null)
            views.swGeo.isChecked = row.checked
            views.swGeo.isEnabled = !row.busy
            views.swGeo.contentDescription = "${row.country.name}直连"
            views.swGeo.setOnCheckedChangeListener { _, checked -> onToggle(row.country, checked) }
        }

        private companion object {
            val DIFF = object : DiffUtil.ItemCallback<Row>() {
                override fun areItemsTheSame(oldItem: Row, newItem: Row) = oldItem.country.code == newItem.country.code
                override fun areContentsTheSame(oldItem: Row, newItem: Row) = oldItem == newItem
            }
        }
    }

    companion object {
        const val TAG = "geo_route"
    }
}
