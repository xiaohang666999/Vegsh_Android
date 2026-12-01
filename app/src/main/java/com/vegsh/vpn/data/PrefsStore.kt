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
            list.distinctBy { it.ip }.sortedWith(compareBy<WarpEndpoint> { it.rttMs }.thenBy { it.ip })
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun saveWarpNodes(nodes: List<WarpEndpoint>) {
        val clean = nodes.distinctBy { it.ip }.sortedWith(compareBy<WarpEndpoint> { it.rttMs }.thenBy { it.ip })
        prefs.edit().putString(KEY_WARP_NODES, gson.toJson(clean)).apply()
    }

    fun isAutoLowestWarp(): Boolean = prefs.getBoolean(KEY_AUTO_LOWEST_WARP, true)

    fun setAutoLowestWarp(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_LOWEST_WARP, enabled).apply()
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

    companion object {
        private const val KEY_WARP_ACCOUNT = "warp_account"
        private const val KEY_WARP_HELPER_ACCOUNT = "warp_helper_account"
        private const val KEY_WARP_NODES = "warp_nodes"
        private const val KEY_AUTO_LOWEST_WARP = "auto_lowest_warp"
        private const val KEY_MANUAL_WARP_NODE = "manual_warp_node"
        private const val KEY_PROXY_MODE = "proxy_mode"
        private const val KEY_SELECTED_VPNGATE = "selected_vpngate"
        private const val KEY_CACHED_VPNGATE = "cached_vpngate"
        private const val KEY_PROTON_ACCOUNT = "proton_guest_account"
        private const val KEY_SELECTED_PROTON = "selected_proton_server"
        private const val KEY_CACHED_PROTON = "cached_proton_servers"
        private const val KEY_PER_APP_MODE = "per_app_mode"
        private const val KEY_CHECKED_PACKAGES = "checked_packages"
    }
}
