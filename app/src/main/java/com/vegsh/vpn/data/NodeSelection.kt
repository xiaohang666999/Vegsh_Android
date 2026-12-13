package com.vegsh.vpn.data

// MASQUE has a separate set of TLS endpoints; the scanner returns WireGuard peers.
fun WarpTransportProtocol.forScannedNode(): WarpTransportProtocol =
    if (this == WarpTransportProtocol.MASQUE) WarpTransportProtocol.WIREGUARD else this

fun ProxyMode.usesWarpNodes(protocol: WarpTransportProtocol): Boolean =
    this != ProxyMode.VPNGATE_DIRECT && protocol != WarpTransportProtocol.MASQUE

fun warpCandidates(
    nodes: List<WarpEndpoint>,
    manual: WarpEndpoint?,
    fresh: WarpEndpoint?,
    direct: Boolean
): List<WarpEndpoint> {
    if (direct && manual != null && fresh == null) return listOf(manual)
    return buildList {
        (fresh ?: manual)?.let { add(it) }
        addAll(nodes.sortedBy { if (it.rttMs > 0) it.rttMs else Long.MAX_VALUE })
        add(WarpEndpoint("162.159.192.1", 2408, -1L))
        add(WarpEndpoint("162.159.193.10", 2408, -1L))
        add(WarpEndpoint("162.159.195.1", 2408, -1L))
        add(WarpEndpoint("188.114.96.1", 2408, -1L))
    }.filter { it.ip.isNotBlank() && it.port in 1..65535 }.distinctBy { it.address }.take(15)
}

fun sortVpnGateNodes(nodes: List<VpnGateNode>): List<VpnGateNode> = nodes.sortedWith(
    compareByDescending<VpnGateNode> { it.isHomeBroadband }
        .thenByDescending { it.passedGoogle204 }
        .thenBy { if (it.passedGoogle204) it.google204Ms else Long.MAX_VALUE }
        .thenBy { it.google204Tested }
        .thenBy { if (it.liveRttMs > 0) it.liveRttMs else Long.MAX_VALUE }
        .thenByDescending { it.score }
)

// List order and offline fallback only. Send every region to the core; only
// the live first-hop WARP tunnel can measure latency to Proton gateways.
fun protonCandidates(
    nodes: List<ProtonServerNode>,
    selected: ProtonServerNode?,
    country: String
): List<ProtonServerNode> {
    val code = country.trim().uppercase()
    val eligible = nodes.filter { code.isEmpty() || it.countryCode == code }
    val pinned = selected?.takeIf { code.isEmpty() || it.countryCode == code }
    val order = compareByDescending<ProtonServerNode> { pinned != null && it.countryCode == pinned.countryCode }
        .thenBy { it.load }.thenBy { it.score }.thenBy { it.name }
    return (listOfNotNull(pinned) + eligible.sortedWith(order)).distinctBy { it.nodeKey }
}
