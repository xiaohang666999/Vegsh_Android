package com.vegsh.vpn.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.net.Inet6Address
import java.net.InetAddress

/**
 * Reports the DNS servers and IPv6 reachability of the network below the VPN,
 * which regional routing sends matched traffic to. The app is excluded from its
 * own VPN, so its default network is that one.
 */
internal class PhysicalNetwork(
    context: Context,
    private val onChange: (dnsServers: List<String>, hasIPv6: Boolean) -> Unit
) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private var registered = false

    private val changes = MutableStateFlow(Link())

    /** Changes with every switch of the network, so that a running check can start over. */
    val link: StateFlow<Link> = changes.asStateFlow()

    /** [generation] grows with each network; [available] is false while there is none. */
    data class Link(val generation: Int = 0, val available: Boolean = true)

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = changes.update { Link(it.generation + 1, true) }

        override fun onLost(network: Network) = changes.update { Link(it.generation + 1, false) }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (isPhysical(network)) report(linkProperties)
        }
    }

    fun start() {
        if (registered) return
        registered = runCatching { connectivity.registerDefaultNetworkCallback(callback) }.isSuccess
    }

    fun stop() {
        if (!registered) return
        registered = false
        runCatching { connectivity.unregisterNetworkCallback(callback) }
        changes.value = Link()
    }

    /** Reports the current network at once, before a tunnel starts using it. */
    @Suppress("DEPRECATION")
    fun refresh() {
        runCatching {
            val candidates = listOfNotNull(connectivity.activeNetwork) + connectivity.allNetworks
            candidates.firstOrNull { isPhysical(it) }
                ?.let { connectivity.getLinkProperties(it) }
                ?.let(::report)
        }
    }

    private fun isPhysical(network: Network): Boolean {
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return false
        return capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
    }

    private fun report(link: LinkProperties) {
        val hasIPv6 = link.linkAddresses.any { isPublicIPv6(it.address) } &&
            link.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address }
        onChange(link.dnsServers.mapNotNull { it.hostAddress }, hasIPv6)
    }

    companion object {
        /** Global unicast: not link local, and not a unique local (fc00::/7) address. */
        fun isPublicIPv6(address: InetAddress): Boolean =
            address is Inet6Address && !address.isLinkLocalAddress && !address.isLoopbackAddress &&
                !address.isSiteLocalAddress && (address.address[0].toInt() and 0xfe) != 0xfc
    }
}
