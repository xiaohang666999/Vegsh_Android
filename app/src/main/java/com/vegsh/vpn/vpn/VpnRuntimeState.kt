package com.vegsh.vpn.vpn

import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.TunnelSettings
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.data.usesWarpNodes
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
    val dnsFilterAttached: Boolean = false,
    /** What this tunnel was set up with; null while there is none. */
    val settings: TunnelSettings? = null
) {
    val hasActiveWarp: Boolean
        get() = state == ConnectionState.CONNECTED && activeWarpEndpoint.isNotBlank()

    val allowsTemporaryWarp: Boolean
        get() = state == ConnectionState.DISCONNECTED || state == ConnectionState.ERROR ||
            (state == ConnectionState.CONNECTED && !mode.usesWarpNodes())

    private val activeWarpNode: String
        get() = if (activeMasqueTransport.isEmpty()) activeWarpEndpoint
        else "$activeWarpEndpoint · $activeMasqueTransport"

    /** True when [saved] differs from the running tunnel in a way only a new connection can apply. */
    fun needsReconnect(saved: TunnelSettings): Boolean {
        val used = settings
        if (state != ConnectionState.CONNECTED || used == null) return false
        // Pinning the node that is already in use changes nothing.
        val sameWarp = saved.warp == used.warp ||
            (saved.warp?.protocol == used.warp?.protocol && saved.warp?.pinned == activeWarpNode)
        return saved.mode != used.mode || !sameWarp || saved.vpnGateNode != used.vpnGateNode ||
            saved.perApp != used.perApp || (saved.filtersDns && !used.filtersDns && !dnsFilterAttached)
    }
}

/** Colour of the status dot on the home page. */
enum class ConnectivityDot { GRAY, GREEN, RED }

/** Gray without a tunnel or before the first answer, otherwise the latest answer. */
fun connectivityDot(snapshot: VpnRuntimeSnapshot): ConnectivityDot = when {
    snapshot.state != ConnectionState.CONNECTED -> ConnectivityDot.GRAY
    else -> when (snapshot.reachable) {
        true -> ConnectivityDot.GREEN
        false -> ConnectivityDot.RED
        null -> ConnectivityDot.GRAY
    }
}

/**
 * Turns single checks into the answer shown to the user. A lost packet is not
 * an outage, so only the second failure in a row counts as one. The first asks
 * for another check at once and leaves the current answer in place.
 */
internal class ReachabilityFilter {
    private var failures = 0

    /** The new answer, or null when the check has to be repeated first. */
    fun accept(ok: Boolean): Boolean? {
        failures = if (ok) 0 else failures + 1
        return when (failures) {
            0 -> true
            1 -> null
            else -> false
        }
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
