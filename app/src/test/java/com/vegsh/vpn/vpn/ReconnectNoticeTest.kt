package com.vegsh.vpn.vpn

import com.vegsh.vpn.data.MASQUE_H2
import com.vegsh.vpn.data.MASQUE_H3
import com.vegsh.vpn.data.MasqueFilter
import com.vegsh.vpn.data.PerAppMode
import com.vegsh.vpn.data.ProxyMode
import com.vegsh.vpn.data.TunnelSettings
import com.vegsh.vpn.data.WarpChoice
import com.vegsh.vpn.data.WarpTransportProtocol
import com.vegsh.vpn.data.perAppRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReconnectNoticeTest {
    private val warp = WarpChoice(WarpTransportProtocol.WIREGUARD, pinned = null)
    private val used = TunnelSettings(
        mode = ProxyMode.WARP_DIRECT,
        warp = warp,
        vpnGateNode = null,
        perApp = perAppRules(PerAppMode.BYPASS_CHECKED, setOf("a")),
        filtersDns = false
    )
    private val connected = VpnRuntimeSnapshot(
        state = ConnectionState.CONNECTED,
        activeWarpEndpoint = "162.159.192.1:2408",
        settings = used
    )

    @Test
    fun onlyARunningTunnelNeedsReconnecting() {
        val changed = used.copy(mode = ProxyMode.VPNGATE_SSTP, warp = null)
        assertFalse(connected.needsReconnect(used))
        assertTrue(connected.needsReconnect(changed))
        for (state in ConnectionState.entries - ConnectionState.CONNECTED) {
            assertFalse(connected.copy(state = state).needsReconnect(changed))
        }
        assertFalse(connected.copy(settings = null).needsReconnect(changed))
    }

    @Test
    fun protocolAndNodeChoicesNeedReconnecting() {
        assertTrue(connected.needsReconnect(used.copy(warp = warp.copy(protocol = WarpTransportProtocol.AWG_QUIC))))
        assertTrue(connected.needsReconnect(used.copy(warp = warp.copy(pinned = "188.114.97.1:500"))))
        assertFalse(connected.needsReconnect(used.copy(warp = warp.copy(pinned = "162.159.192.1:2408"))))

        val pinned = connected.copy(settings = used.copy(warp = warp.copy(pinned = "162.159.192.1:2408")))
        assertTrue(pinned.needsReconnect(used))

        val vpnGate = used.copy(mode = ProxyMode.VPNGATE_DIRECT, warp = null, vpnGateNode = "1.2.3.4:443")
        assertFalse(connected.copy(settings = vpnGate).needsReconnect(vpnGate))
        assertTrue(connected.copy(settings = vpnGate).needsReconnect(vpnGate.copy(vpnGateNode = "5.6.7.8:443")))
    }

    @Test
    fun masqueTransportNeedsReconnectingUnlessItsNodeIsInUse() {
        val auto = WarpChoice(WarpTransportProtocol.MASQUE, pinned = null, filter = MasqueFilter())
        val tunnel = connected.copy(
            activeWarpEndpoint = "162.159.198.2:443",
            activeMasqueTransport = MASQUE_H2,
            settings = used.copy(warp = auto)
        )
        assertTrue(tunnel.needsReconnect(used.copy(warp = auto.copy(filter = MasqueFilter(transport = MASQUE_H3)))))
        val same = WarpChoice(WarpTransportProtocol.MASQUE, pinned = "162.159.198.2:443 · $MASQUE_H2")
        assertFalse(tunnel.needsReconnect(used.copy(warp = same)))
    }

    @Test
    fun appRulesCompareByEffect() {
        assertTrue(connected.needsReconnect(used.copy(perApp = perAppRules(PerAppMode.BYPASS_CHECKED, setOf("a", "b")))))
        assertTrue(connected.needsReconnect(used.copy(perApp = perAppRules(PerAppMode.PROXY_CHECKED, setOf("a")))))
        assertEquals(
            perAppRules(PerAppMode.GLOBAL_ALL, setOf("a")),
            perAppRules(PerAppMode.BYPASS_CHECKED, emptySet())
        )
    }

    @Test
    fun dnsRulesNeedReconnectingOnlyWithoutTheVirtualResolvers() {
        val filtering = used.copy(filtersDns = true)
        assertTrue(connected.needsReconnect(filtering))
        assertFalse(connected.copy(dnsFilterAttached = true).needsReconnect(filtering))
        // Switching the rules off applies to the running tunnel.
        assertFalse(connected.copy(settings = filtering, dnsFilterAttached = true).needsReconnect(used))
        // Rules that failed to load while connecting would fail again.
        assertFalse(connected.copy(settings = filtering).needsReconnect(filtering))
    }
}
