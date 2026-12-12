package com.vegsh.vpn.data

import android.content.Context
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken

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

    fun getMasqueAccount(): MasqueAccount? {
        val raw = prefs.getString(KEY_MASQUE_ACCOUNT, null) ?: return null
        return try {
            gson.fromJson(raw, MasqueAccount::class.java)?.takeIf { it.isValid }
        } catch (_: Throwable) {
            null
        }
    }

    fun saveMasqueAccount(account: MasqueAccount) {
        prefs.edit().putString(KEY_MASQUE_ACCOUNT, gson.toJson(account)).apply()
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

    fun getWarpNodes(): List<WarpEndpoint> {
        val raw = prefs.getString(KEY_WARP_NODES, null) ?: return emptyList()
        return try {
            val type = object : TypeToken<List<WarpEndpoint>>() {}.type
            val list: List<WarpEndpoint> = gson.fromJson(raw, type) ?: emptyList()
            // Preserve the exact saved order without re-sorting
            list.distinctBy { it.ip }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun saveWarpNodes(nodes: List<WarpEndpoint>) {
        // Preserve the exact display/stop order when persisting
        val clean = nodes.distinctBy { it.ip }
        prefs.edit().putString(KEY_WARP_NODES, gson.toJson(clean)).apply()
    }

    fun getWarpScanScope(): String = prefs.getString(KEY_WARP_SCAN_SCOPE, "all") ?: "all"

    fun setWarpScanScope(scope: String) {
        prefs.edit().putString(KEY_WARP_SCAN_SCOPE, scope).apply()
    }

    /**
     * Global toggle for Google connectivity check (enabled by default).
     * Controls both WARP node scan concurrent Google 204 filtering and pre-connect probing.
     */
    fun isGoogleConnectivityCheckEnabled(): Boolean =
        prefs.getBoolean(KEY_GOOGLE_CONNECTIVITY_CHECK, true)

    fun setGoogleConnectivityCheckEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_GOOGLE_CONNECTIVITY_CHECK, enabled).apply()
    }

    fun isAutoLowestWarp(): Boolean = prefs.getBoolean(KEY_AUTO_LOWEST_WARP, true)

    fun setAutoLowestWarp(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_LOWEST_WARP, enabled).apply()
    }

    fun resetWarpSelection() {
        prefs.edit()
            .putBoolean(KEY_AUTO_LOWEST_WARP, true)
            .remove(KEY_MANUAL_WARP_NODE)
            .apply()
    }

    fun selectDirectWarp(node: WarpEndpoint) {
        prefs.edit()
            .putString(KEY_PROXY_MODE, ProxyMode.WARP_DIRECT.name)
            .putString(KEY_WARP_PROTOCOL, getWarpProtocol().forScannedNode().name)
            .putBoolean(KEY_AUTO_LOWEST_WARP, false)
            .putString(KEY_MANUAL_WARP_NODE, gson.toJson(node))
            .apply()
    }

    fun getManualWarpNode(): WarpEndpoint? {
        val raw = prefs.getString(KEY_MANUAL_WARP_NODE, null) ?: return null
        return try {
            gson.fromJson(raw, WarpEndpoint::class.java)
        } catch (_: Throwable) {
            null
        }
    }

    fun setManualWarpNode(node: WarpEndpoint?) {
        if (node == null) {
            prefs.edit().remove(KEY_MANUAL_WARP_NODE).apply()
        } else {
            prefs.edit().putString(KEY_MANUAL_WARP_NODE, gson.toJson(node)).apply()
        }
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

    fun saveCachedProtonServers(nodes: List<ProtonServerNode>) {
        prefs.edit().putString(KEY_CACHED_PROTON, gson.toJson(nodes)).apply()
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
        private const val KEY_WARP_PROTOCOL = "warp_transport_protocol"
        private const val KEY_WARP_HELPER_ACCOUNT = "warp_helper_account"
        private const val KEY_WARP_NODES = "warp_nodes"
        private const val KEY_WARP_SCAN_SCOPE = "warp_scan_scope"
        private const val KEY_GOOGLE_CONNECTIVITY_CHECK = "google_connectivity_check_enabled"
        private const val KEY_AUTO_LOWEST_WARP = "auto_lowest_warp"
        private const val KEY_MANUAL_WARP_NODE = "manual_warp_node"
        private const val KEY_PROXY_MODE = "proxy_mode"
        private const val KEY_SELECTED_VPNGATE = "selected_vpngate"
        private const val KEY_CACHED_VPNGATE = "cached_vpngate"
        private const val KEY_PROTON_ACCOUNT = "proton_guest_account"
        private const val KEY_PROTON_EXIT_COUNTRY = "proton_exit_country"
        private const val KEY_SELECTED_PROTON = "selected_proton_server"
        private const val KEY_CACHED_PROTON = "cached_proton_servers"
        private const val KEY_PER_APP_MODE = "per_app_mode"
        private const val KEY_CHECKED_PACKAGES = "checked_packages"
        private const val KEY_LAN_PROXY_ENABLED = "lan_proxy_enabled"
        private const val KEY_LAN_PROXY_PORT = "lan_proxy_port"
    }
}
