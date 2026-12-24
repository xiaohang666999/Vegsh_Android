package com.vegsh.vpn.data

/**
 * The saved options that a tunnel reads only while it is being set up. Parts
 * that the mode does not use are null, so that changing them makes no difference.
 *
 * Choosing a WARP, chained VPNGate or Proton exit node reconnects at once. The
 * Proton exit is therefore not listed.
 */
data class TunnelSettings(
    val mode: ProxyMode,
    val warp: WarpChoice?,
    val vpnGateNode: String?,
    val perApp: PerAppRules,
    /** Ad blocking or regional domain rules are on; both need the virtual resolvers. */
    val filtersDns: Boolean
)

data class WarpChoice(
    val protocol: WarpTransportProtocol,
    /** Display name of the pinned node; null picks the fastest one while connecting. */
    val pinned: String?,
    /** Limits the automatic choice of a MASQUE node. */
    val filter: MasqueFilter? = null
)

/** Which apps use the tunnel. */
data class PerAppRules(val mode: PerAppMode, val packages: Set<String>)

/** Rules with the same effect are equal: without a checked app every mode covers all apps. */
fun perAppRules(mode: PerAppMode, packages: Set<String>): PerAppRules =
    if (mode == PerAppMode.GLOBAL_ALL || packages.isEmpty()) PerAppRules(PerAppMode.GLOBAL_ALL, emptySet())
    else PerAppRules(mode, packages)
