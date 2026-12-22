package com.vegsh.vpn.vpn

import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.WarpTransportProtocol
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.update

enum class ConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    STOPPING,
    ERROR
}

data class VpnRuntimeSnapshot(
    val state: ConnectionState = ConnectionState.DISCONNECTED,
    val statusMessage: String = "未连接",
    val mode: ProxyMode = ProxyMode.WARP_DIRECT,
    val activeWarpEndpoint: String = "",
    val activeWarpProtocol: WarpTransportProtocol? = null,
    val activeMasqueTransport: String = "",
    val activeWarpRttMs: Long = -1L,
    val activeExitNode: String = "",
    val assignedIp: String = "",
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val rxSpeedBps: Long = 0L,
    val txSpeedBps: Long = 0L,
    val connectedSinceMs: Long = 0L,
    val errorDetail: String = "",
    /** Latest answer of the in-tunnel connectivity check; null while unknown. */
    val reachable: Boolean? = null,
    /** This tunnel was established with the ad filtering DNS servers. */
    val dnsFilterAttached: Boolean = false
) {
    val hasActiveWarp: Boolean
        get() = state == ConnectionState.CONNECTED && activeWarpEndpoint.isNotBlank()

    val allowsTemporaryWarp: Boolean
        get() = state == ConnectionState.DISCONNECTED || state == ConnectionState.ERROR ||
            (state == ConnectionState.CONNECTED && mode == ProxyMode.VPNGATE_DIRECT)
}

/** Colour of the status dot on the home page. */
enum class ConnectivityDot { GRAY, GREEN, RED }

/** Gray without a tunnel (or before the first answer); any failed check is red. */
fun connectivityDot(snapshot: VpnRuntimeSnapshot): ConnectivityDot = when {
    snapshot.state != ConnectionState.CONNECTED -> ConnectivityDot.GRAY
    else -> when (snapshot.reachable) {
        true -> ConnectivityDot.GREEN
        false -> ConnectivityDot.RED
        null -> ConnectivityDot.GRAY
    }
}

object VpnRuntimeState {
    private val _snapshot = MutableStateFlow(VpnRuntimeSnapshot())
    val snapshot: StateFlow<VpnRuntimeSnapshot> = _snapshot.asStateFlow()

    private val foreground = MutableStateFlow(false)
    val uiInForeground = foreground.asStateFlow()
    var isUiInForeground: Boolean
        get() = foreground.value
        set(value) { foreground.value = value }

    private val homeVisible = MutableStateFlow(false)
    val trafficVisible = combine(foreground, homeVisible) { active, home -> active && home }
        .distinctUntilChanged()

    fun setHomeVisible(visible: Boolean) {
        homeVisible.value = visible
    }

    fun update(transform: (VpnRuntimeSnapshot) -> VpnRuntimeSnapshot) {
        _snapshot.update(transform)
    }
}
