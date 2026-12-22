package com.vegsh.vpn.ui.settings

import androidx.fragment.app.FragmentManager
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.vegsh.vpn.data.GeoRules
import com.vegsh.vpn.data.PrefsStore
import com.vegsh.vpn.databinding.SettingsSectionProtectionBinding
import com.vegsh.vpn.ui.GeoRouteDialogFragment
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/** Entry to regional routing; the countries are chosen on their own page. */
class GeoRouteSection(
    private val binding: SettingsSectionProtectionBinding,
    private val store: PrefsStore,
    private val fragments: FragmentManager
) : SettingsSection {

    override fun bind(owner: LifecycleOwner) {
        binding.rowGeoRoute.setOnClickListener {
            if (fragments.findFragmentByTag(GeoRouteDialogFragment.TAG) == null && !fragments.isStateSaved) {
                GeoRouteDialogFragment().show(fragments, GeoRouteDialogFragment.TAG)
            }
        }
        val names = GeoRules.countries().associate { it.code to it.name }
        owner.lifecycleScope.launch {
            owner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                combine(
                    store.directCountryChanges(),
                    VpnRuntimeState.snapshot
                        .map { it.state == ConnectionState.CONNECTED && !it.dnsFilterAttached }
                        .distinctUntilChanged()
                ) { selected, lookupsHidden ->
                    val codes = selected.sorted()
                    geoRouteSummary(
                        codes.map { names[it] ?: it },
                        reconnect = lookupsHidden && codes.any { it in GeoRules.DOMAIN_CATEGORIES }
                    )
                }.collect { binding.tvGeoRouteSummary.text = it }
            }
        }
    }
}

/** [reconnect] is true when the running tunnel cannot see lookups yet. */
internal fun geoRouteSummary(names: List<String>, reconnect: Boolean): String {
    val summary = when {
        names.isEmpty() -> return "未开启 · 所选地区的网站和应用不经过 VPN，直接连接"
        names.size <= 3 -> "直连：" + names.joinToString("、")
        else -> "直连：${names.take(2).joinToString("、")}等 ${names.size} 个地区"
    }
    return if (reconnect) "$summary\n重新连接 VPN 后域名规则生效" else summary
}
