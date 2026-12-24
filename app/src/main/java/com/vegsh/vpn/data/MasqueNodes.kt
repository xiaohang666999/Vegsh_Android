package com.vegsh.vpn.data

internal const val MASQUE_H3 = "H3/QUIC"
internal const val MASQUE_H2 = "H2/TCP"
internal const val MASQUE_V4 = "162.159.198.1"
internal val MASQUE_PORTS = listOf(443, 8443, 4443, 500, 1701, 4500, 8095)

data class MasqueFilter(val scope: String = "dual", val transport: String = "") {
    fun accepts(node: WarpEndpoint): Boolean = WarpTransportProtocol.MASQUE.accepts(node) &&
        (transport.isEmpty() || transport == node.transport) && when (scope) {
            "ipv6" -> node.isIPv6
            "all" -> !node.isIPv6
            else -> true
        }
}

// Prefer the device profile. The consumer WARP ingress is separate from both
// Zero Trust and WireGuard; TCP and QUIC may have different ingress addresses.
internal fun masqueScanNodes(
    account: MasqueAccount,
    filter: MasqueFilter,
    full: Boolean
): List<WarpEndpoint> {
    val quicHosts = listOf(
        account.endpointV4.ifBlank { MASQUE_V4 },
        account.endpointV6.ifBlank { "2606:4700:103::1" },
        MASQUE_V4, "2606:4700:103::1", "162.159.198.2", "2606:4700:103::2", "2606:4700:103::"
    ).distinct()
    val tcpHosts = listOf(
        account.endpointH2V4.ifBlank { "162.159.198.2" },
        account.endpointH2V6.ifBlank { "2606:4700:103::2" },
        "162.159.198.2", "2606:4700:103::2"
    ).plus(quicHosts.filterNot { it.endsWith("::") }).distinct()
    val ports = (listOf(443) + account.ports + MASQUE_PORTS).filter { it in 1..65535 }.distinct()
    val result = linkedMapOf<String, WarpEndpoint>()
    fun add(host: String, port: Int, transport: String) {
        val node = WarpEndpoint(host, port, -1L, transport = transport)
        if (filter.accepts(node)) result[node.nodeKey] = node
    }
    quicHosts.take(2).forEach { add(it, 443, MASQUE_H3) }
    tcpHosts.forEach { add(it, 443, MASQUE_H2) }
    for (port in if (full) ports else ports.take(2)) {
        val hosts = if (full || port == 443) quicHosts else quicHosts.take(2)
        for (host in hosts) add(host, port, MASQUE_H3)
    }
    return result.values.take(64)
}

internal fun masqueCandidates(
    account: MasqueAccount,
    filter: MasqueFilter,
    nodes: List<WarpEndpoint>,
    manual: WarpEndpoint?,
    fresh: WarpEndpoint?,
    direct: Boolean = true
): List<WarpEndpoint> {
    val pinned = manual?.takeIf { fresh == null && filter.accepts(it) }
    if (direct && pinned != null) return listOf(pinned)
    // A chain starts with the pinned node and moves on when that one fails.
    val choices = (listOfNotNull(fresh ?: pinned) + nodes.sortedBy { it.rttMs } + masqueScanNodes(account, filter, false))
        .filter(filter::accepts).distinctBy { it.nodeKey }
    val first = choices.firstOrNull() ?: error("当前范围没有 MASQUE 端点")
    // Reserve early attempts for the other transport and address family, even
    // when the cache contains many measured UDP ports for the same host.
    val fallback = choices.firstOrNull { it.transport != first.transport && it.isIPv6 == first.isIPv6 }
        ?: choices.firstOrNull { it.transport != first.transport }
    val otherFamily = choices.firstOrNull { it.isIPv6 != first.isIPv6 && it.transport == first.transport }
    val alternate = choices.firstOrNull { it.isIPv6 != first.isIPv6 && it.transport != first.transport }
    return (listOfNotNull(first, fallback, otherFamily, alternate) + choices).distinctBy { it.nodeKey }.take(12)
}

internal fun MasqueAccount.configFor(nodes: List<WarpEndpoint>): MasqueNativeConfig {
    require(nodes.isNotEmpty() && nodes.all(WarpTransportProtocol.MASQUE::accepts)) { "MASQUE 节点无效" }
    return MasqueNativeConfig(
        privateKey = privateKey,
        endpointPublicKey = endpointPublicKey,
        endpoint = nodes.first().address,
        addressV4 = addressV4.ifBlank { "172.16.0.2" },
        addressV6 = addressV6,
        transport = nodes.first().transport,
        alternatives = nodes.drop(1).map { MasqueTarget(it.address, it.transport) }
    )
}

// Only a route hint is kept in the verification dialog's saved state. Device
// private keys are read from the account store when the user resumes the flow.
data class WarpRouteHint(val endpoint: String = "", val transport: String = "") {
    val isMasque: Boolean get() = transport == MASQUE_H3 || transport == MASQUE_H2

    fun masqueConfig(account: MasqueAccount): MasqueNativeConfig {
        require(isMasque && endpoint.isNotBlank()) { "无效的 MASQUE 验证通道" }
        return MasqueNativeConfig(
            privateKey = account.privateKey,
            endpointPublicKey = account.endpointPublicKey,
            endpoint = endpoint,
            transport = transport,
            addressV4 = account.addressV4,
            addressV6 = account.addressV6
        )
    }
}

/** The hidden handshake sends no server name of its own; the core picks one. */
internal fun MasqueNativeConfig.disguisedFor(protocol: WarpTransportProtocol): MasqueNativeConfig =
    if (protocol == WarpTransportProtocol.MASQUE_STEALTH) copy(sni = "", stealth = true) else this

internal fun WarpAccount.forRequest(endpoint: String, protocol: WarpTransportProtocol) = WireGuardNativeConfig(
    privateKey = privateKey,
    peerPublicKey = peerPublicKey,
    endpoint = endpoint,
    addressV4 = addressV4.ifBlank { "172.16.0.2" },
    addressV6 = addressV6,
    reserved = reserved,
    awgEnabled = protocol.usesAwg,
    awgQuic = protocol == WarpTransportProtocol.AWG_QUIC
)
