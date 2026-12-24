package com.vegsh.vpn.data

import android.content.Context
import android.content.SharedPreferences
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map

class PrefsStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("vegsh_prefs", Context.MODE_PRIVATE)
    private val gson = Gson()

    fun getWarpAccount(): WarpAccount? {
        val raw = prefs.getString(KEY_WARP_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, WarpAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveWarpAccount(account: WarpAccount) {
        prefs.edit().putString(KEY_WARP_ACCOUNT, gson.toJson(account)).apply()
    }

    fun getMasqueAccount(helper: Boolean = false): MasqueAccount? {
        val key = if (helper) KEY_MASQUE_HELPER_ACCOUNT else KEY_MASQUE_ACCOUNT
        val raw = prefs.getString(key, null) ?: return null
        return try {
            gson.fromJson(raw, MasqueAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveMasqueAccount(account: MasqueAccount, helper: Boolean = false) {
        val key = if (helper) KEY_MASQUE_HELPER_ACCOUNT else KEY_MASQUE_ACCOUNT
        prefs.edit().putString(key, gson.toJson(account)).apply()
    }

    fun getWarpProtocol(): WarpTransportProtocol {
        val name = prefs.getString(KEY_WARP_PROTOCOL, WarpTransportProtocol.WIREGUARD.name)
        return try {
            WarpTransportProtocol.valueOf(name ?: WarpTransportProtocol.WIREGUARD.name)
        } catch (_: Throwable) {
            WarpTransportProtocol.WIREGUARD
        }
    }

    fun setWarpProtocol(protocol: WarpTransportProtocol) {
        prefs.edit().putString(KEY_WARP_PROTOCOL, protocol.name).apply()
    }

    fun getWarpHelperAccount(): WarpAccount? {
        val raw = prefs.getString(KEY_WARP_HELPER_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, WarpAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveWarpHelperAccount(account: WarpAccount) {
        prefs.edit().putString(KEY_WARP_HELPER_ACCOUNT, gson.toJson(account)).apply()
    }

    private fun warpKey(key: String, protocol: WarpTransportProtocol = getWarpProtocol()): String =
        if (protocol.isMasque) "masque_$key" else key

    fun getWarpNodes(protocol: WarpTransportProtocol = getWarpProtocol()): List<WarpEndpoint> {
        val raw = prefs.getString(warpKey(KEY_WARP_NODES, protocol), null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<WarpEndpoint>>() {}.type
            val list: List<WarpEndpoint> = gson.fromJson(raw, type) ?: emptyList()
            val filter = if (protocol.isMasque) masqueFilter() else null
            list.filter { filter?.accepts(it) ?: protocol.accepts(it) }.distinctBy { it.nodeKey }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveWarpNodes(nodes: List<WarpEndpoint>, protocol: WarpTransportProtocol = getWarpProtocol()) {
        val clean = nodes.filter(protocol::accepts).distinctBy { it.nodeKey }
        prefs.edit().putString(warpKey(KEY_WARP_NODES, protocol), gson.toJson(clean)).apply()
    }

    fun getWarpScanScope(protocol: WarpTransportProtocol = getWarpProtocol()): String {
        val scope = prefs.getString(warpKey(KEY_WARP_SCAN_SCOPE, protocol), null)
        return scope?.takeIf { it in WARP_SCOPES } ?: if (protocol.isMasque) "dual" else "all"
    }

    fun setWarpScanScope(scope: String) {
        if (scope in WARP_SCOPES) prefs.edit().putString(warpKey(KEY_WARP_SCAN_SCOPE), scope).apply()
    }

    internal fun masqueFilter(): MasqueFilter {
        val transport = prefs.getString(KEY_MASQUE_TRANSPORT, null)
        return MasqueFilter(
            getWarpScanScope(WarpTransportProtocol.MASQUE),
            transport?.takeIf { it == MASQUE_H3 || it == MASQUE_H2 }.orEmpty()
        )
    }

    internal fun setMasqueTransport(transport: String) {
        require(transport.isEmpty() || transport == MASQUE_H3 || transport == MASQUE_H2)
        prefs.edit().putString(KEY_MASQUE_TRANSPORT, transport).apply()
    }

    // Controls the connectivity test of WARP node refreshes. Connecting never runs it.
    fun isConnectivityCheckEnabled(): Boolean = prefs.getBoolean(KEY_CONNECTIVITY_CHECK, true)

    fun setConnectivityCheckEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_CONNECTIVITY_CHECK, enabled).apply()
    }

    fun getConnectivityUrl(): String = prefs.getString(KEY_CONNECTIVITY_URL, null) ?: DEFAULT_CONNECTIVITY_URL

    fun applyConnectivityUrl(input: String): String? {
        val url = normalizeConnectivityUrl(input) ?: return null
        prefs.edit().putString(KEY_CONNECTIVITY_URL, url).apply()
        return url
    }

    // The home page status dot probes this URL whether or not the switch is on.
    // A new URL applies without reconnecting.
    fun connectivityUrlChanges(): Flow<String> = changes(setOf(KEY_CONNECTIVITY_URL), ::getConnectivityUrl)

    fun isAutoLowestWarp(protocol: WarpTransportProtocol = getWarpProtocol()): Boolean =
        prefs.getBoolean(warpKey(KEY_AUTO_LOWEST_WARP, protocol), true)

    fun setAutoLowestWarp(enabled: Boolean) {
        prefs.edit().putBoolean(warpKey(KEY_AUTO_LOWEST_WARP), enabled).apply()
    }

    fun resetWarpSelection() {
        val protocol = getWarpProtocol()
        prefs.edit()
            .putBoolean(warpKey(KEY_AUTO_LOWEST_WARP, protocol), true)
            .remove(warpKey(KEY_MANUAL_WARP_NODE, protocol))
            .apply()
    }

    fun selectDirectWarp(node: WarpEndpoint) {
        val protocol = getWarpProtocol()
        if (!protocol.accepts(node)) return
        prefs.edit()
            .putString(KEY_PROXY_MODE, ProxyMode.WARP_DIRECT.name)
            .putBoolean(warpKey(KEY_AUTO_LOWEST_WARP, protocol), false)
            .putString(warpKey(KEY_MANUAL_WARP_NODE, protocol), gson.toJson(node))
            .apply()
    }

    fun getManualWarpNode(protocol: WarpTransportProtocol = getWarpProtocol()): WarpEndpoint? {
        val raw = prefs.getString(warpKey(KEY_MANUAL_WARP_NODE, protocol), null) ?: return null
        return try {
            gson.fromJson(raw, WarpEndpoint::class.java)?.takeIf {
                protocol.accepts(it) && (!it.isMasque || masqueFilter().accepts(it))
            }
        } catch (_: Exception) {
            null
        }
    }

    fun setManualWarpNode(node: WarpEndpoint?) {
        val protocol = getWarpProtocol()
        if (node != null && !protocol.accepts(node)) return
        prefs.edit().putString(warpKey(KEY_MANUAL_WARP_NODE, protocol), node?.let { gson.toJson(it) }).apply()
    }

    fun getProxyMode(): ProxyMode {
        val name = prefs.getString(KEY_PROXY_MODE, ProxyMode.WARP_DIRECT.name)
        return try {
            ProxyMode.valueOf(name ?: ProxyMode.WARP_DIRECT.name)
        } catch (_: Throwable) {
            ProxyMode.WARP_DIRECT
        }
    }

    fun setProxyMode(mode: ProxyMode) {
        prefs.edit().putString(KEY_PROXY_MODE, mode.name).apply()
    }

    fun getSelectedVpnGateNode(): VpnGateNode? {
        val raw = prefs.getString(KEY_SELECTED_VPNGATE, null) ?: return null
        return try {
            gson.fromJson(raw, VpnGateNode::class.java)
        } catch (_: Throwable) {
            null
        }
    }

    fun setSelectedVpnGateNode(node: VpnGateNode?) {
        if (node == null) {
            prefs.edit().remove(KEY_SELECTED_VPNGATE).apply()
        } else {
            prefs.edit().putString(KEY_SELECTED_VPNGATE, gson.toJson(node)).apply()
        }
    }

    fun getCachedVpnGateNodes(): List<VpnGateNode> {
        val raw = prefs.getString(KEY_CACHED_VPNGATE, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<VpnGateNode>>() {}.type
            gson.fromJson(raw, type) ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun saveCachedVpnGateNodes(nodes: List<VpnGateNode>) {
        prefs.edit().putString(KEY_CACHED_VPNGATE, gson.toJson(nodes)).apply()
    }

    fun getProtonAccount(): ProtonGuestAccount? {
        val raw = prefs.getString(KEY_PROTON_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, ProtonGuestAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveProtonAccount(account: ProtonGuestAccount) {
        prefs.edit().putString(KEY_PROTON_ACCOUNT, gson.toJson(account)).apply()
    }

    fun getProtonExitCountry(): String = prefs.getString(KEY_PROTON_EXIT_COUNTRY, null).orEmpty()

    // A region is a routing constraint, not the last server that happened to work.
    fun selectProtonExit(country: String, server: ProtonServerNode? = null) {
        prefs.edit()
            .putString(KEY_PROXY_MODE, ProxyMode.CHAIN_WARP_PROTON.name)
            .putString(KEY_PROTON_EXIT_COUNTRY, country.trim().uppercase())
            .putString(KEY_SELECTED_PROTON, server?.let { gson.toJson(it) })
            .apply()
    }

    fun getSelectedProtonServer(): ProtonServerNode? {
        val raw = prefs.getString(KEY_SELECTED_PROTON, null) ?: return null
        return try {
            gson.fromJson(raw, ProtonServerNode::class.java)?.takeIf { it.entryIp.isNotBlank() }
        } catch (_: Throwable) {
            null
        }
    }

    fun setSelectedProtonServer(node: ProtonServerNode?) {
        if (node == null) {
            prefs.edit().remove(KEY_SELECTED_PROTON).apply()
        } else {
            prefs.edit().putString(KEY_SELECTED_PROTON, gson.toJson(node)).apply()
        }
    }

    fun getCachedProtonServers(): List<ProtonServerNode> {
        val raw = prefs.getString(KEY_CACHED_PROTON, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<ProtonServerNode>>() {}.type
            gson.fromJson(raw, type) ?: emptyList()
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun getProtonServersFetchedAt(): Long = prefs.getLong(KEY_PROTON_FETCHED_AT, 0L)

    fun saveCachedProtonServers(nodes: List<ProtonServerNode>) {
        prefs.edit()
            .putString(KEY_CACHED_PROTON, gson.toJson(nodes))
            .putLong(KEY_PROTON_FETCHED_AT, System.currentTimeMillis() / 1000L)
            .apply()
    }

    fun getPerAppMode(): PerAppMode {
        val name = prefs.getString(KEY_PER_APP_MODE, PerAppMode.BYPASS_CHECKED.name)
        return try {
            PerAppMode.valueOf(name ?: PerAppMode.BYPASS_CHECKED.name)
        } catch (_: Throwable) {
            PerAppMode.BYPASS_CHECKED
        }
    }

    fun setPerAppMode(mode: PerAppMode) {
        prefs.edit().putString(KEY_PER_APP_MODE, mode.name).apply()
    }

    fun getCheckedPackages(): Set<String> {
        return prefs.getStringSet(KEY_CHECKED_PACKAGES, emptySet())?.toSet() ?: emptySet()
    }

    fun setCheckedPackages(packages: Set<String>) {
        prefs.edit().putStringSet(KEY_CHECKED_PACKAGES, packages.toSet()).apply()
    }

    fun isLanProxyEnabled(): Boolean = prefs.getBoolean(KEY_LAN_PROXY_ENABLED, false)

    fun setLanProxyEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_LAN_PROXY_ENABLED, enabled).apply()
    }

    fun isAdBlockEnabled(): Boolean = prefs.getBoolean(KEY_AD_BLOCK_ENABLED, false)

    fun setAdBlockEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AD_BLOCK_ENABLED, enabled).apply()
    }

    /** Upper case codes of the countries whose traffic bypasses the tunnel. */
    fun getDirectCountries(): Set<String> =
        prefs.getStringSet(KEY_DIRECT_COUNTRIES, emptySet())?.toSet() ?: emptySet()

    // Called by the page and by finishing downloads.
    fun setDirectCountry(code: String, enabled: Boolean) = synchronized(PrefsStore::class.java) {
        val codes = getDirectCountries().let { if (enabled) it + code else it - code }
        prefs.edit().putStringSet(KEY_DIRECT_COUNTRIES, codes).apply()
    }

    fun directCountryChanges(): Flow<Set<String>> = changes(setOf(KEY_DIRECT_COUNTRIES), ::getDirectCountries)

    fun getPerAppRules(): PerAppRules = perAppRules(getPerAppMode(), getCheckedPackages())

    fun getTunnelSettings(mode: ProxyMode = getProxyMode()) = TunnelSettings(
        mode = mode,
        warp = if (mode.usesWarpNodes()) getWarpChoice() else null,
        vpnGateNode = if (mode.usesVpnGateNode()) getSelectedVpnGateNode()?.nodeKey else null,
        perApp = getPerAppRules(),
        filtersDns = isAdBlockEnabled() || getDirectCountries().any { it in GeoRules.DOMAIN_CATEGORIES }
    )

    private fun getWarpChoice(): WarpChoice {
        val protocol = getWarpProtocol()
        val pinned = if (isAutoLowestWarp(protocol)) null else getManualWarpNode(protocol)?.displayName
        return WarpChoice(protocol, pinned, if (protocol.isMasque && pinned == null) masqueFilter() else null)
    }

    // Reads stored nodes, so it stays off the main thread.
    fun tunnelSettingsChanges(): Flow<TunnelSettings> =
        changes(TUNNEL_SETTING_KEYS) { getTunnelSettings() }.flowOn(Dispatchers.Default)

    private fun <T> changes(keys: Set<String>, read: () -> T): Flow<T> = callbackFlow {
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == null || key in keys) trySend(Unit)
        }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        trySend(Unit)
        awaitClose { prefs.unregisterOnSharedPreferenceChangeListener(listener) }
    }.conflate().map { read() }.distinctUntilChanged()

    fun getLanProxyPort(): Int {
        val p = prefs.getInt(KEY_LAN_PROXY_PORT, DEFAULT_LAN_PROXY_PORT)
        return if (p in 1024..65535) p else DEFAULT_LAN_PROXY_PORT
    }

    fun setLanProxyPort(port: Int) {
        val safe = if (port in 1024..65535) port else DEFAULT_LAN_PROXY_PORT
        prefs.edit().putInt(KEY_LAN_PROXY_PORT, safe).apply()
    }

    companion object {
        const val DEFAULT_LAN_PROXY_PORT = 10808
        private const val KEY_WARP_ACCOUNT = "warp_account"
        private const val KEY_MASQUE_ACCOUNT = "masque_account"
        private const val KEY_MASQUE_HELPER_ACCOUNT = "masque_helper_account"
        private const val KEY_MASQUE_TRANSPORT = "masque_transport"
        private const val KEY_WARP_PROTOCOL = "warp_transport_protocol"
        private const val KEY_WARP_HELPER_ACCOUNT = "warp_helper_account"
        private const val KEY_WARP_NODES = "warp_nodes"
        private const val KEY_WARP_SCAN_SCOPE = "warp_scan_scope"
        private val WARP_SCOPES = setOf("all", "ipv6", "dual")
        private const val KEY_CONNECTIVITY_CHECK = "google_connectivity_check_enabled"
        private const val KEY_CONNECTIVITY_URL = "connectivity_url"
        private const val KEY_AUTO_LOWEST_WARP = "auto_lowest_warp"
        private const val KEY_MANUAL_WARP_NODE = "manual_warp_node"
        private const val KEY_PROXY_MODE = "proxy_mode"
        private const val KEY_SELECTED_VPNGATE = "selected_vpngate"
        private const val KEY_CACHED_VPNGATE = "cached_vpngate"
        private const val KEY_PROTON_ACCOUNT = "proton_guest_account"
        private const val KEY_PROTON_EXIT_COUNTRY = "proton_exit_country"
        private const val KEY_SELECTED_PROTON = "selected_proton_server"
        private const val KEY_CACHED_PROTON = "cached_proton_servers"
        private const val KEY_PROTON_FETCHED_AT = "proton_servers_fetched_at"
        private const val KEY_PER_APP_MODE = "per_app_mode"
        private const val KEY_CHECKED_PACKAGES = "checked_packages"
        private const val KEY_LAN_PROXY_ENABLED = "lan_proxy_enabled"
        private const val KEY_LAN_PROXY_PORT = "lan_proxy_port"
        private const val KEY_AD_BLOCK_ENABLED = "ad_block_enabled"
        private const val KEY_DIRECT_COUNTRIES = "direct_countries"

        /** Everything [getTunnelSettings] reads. */
        private val TUNNEL_SETTING_KEYS = setOf(
            KEY_PROXY_MODE, KEY_WARP_PROTOCOL,
            KEY_AUTO_LOWEST_WARP, "masque_$KEY_AUTO_LOWEST_WARP",
            KEY_MANUAL_WARP_NODE, "masque_$KEY_MANUAL_WARP_NODE",
            "masque_$KEY_WARP_SCAN_SCOPE", KEY_MASQUE_TRANSPORT,
            KEY_SELECTED_VPNGATE, KEY_PER_APP_MODE, KEY_CHECKED_PACKAGES,
            KEY_AD_BLOCK_ENABLED, KEY_DIRECT_COUNTRIES
        )
    }
}
