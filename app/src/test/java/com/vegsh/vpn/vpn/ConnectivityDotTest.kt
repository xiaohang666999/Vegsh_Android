package com.vegsh.vpn.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectivityDotTest {

    private fun dot(state: ConnectionState, reachable: Boolean?) =
        connectivityDot(VpnRuntimeSnapshot(state = state, reachable = reachable))

    @Test fun grayWheneverTheTunnelIsNotUp() {
        ConnectionState.entries.filter { it != ConnectionState.CONNECTED }.forEach { state ->
            // A leftover answer must not colour the dot.
            listOf(true, false, null).forEach { assertEquals(ConnectivityDot.GRAY, dot(state, it)) }
        }
    }

    @Test fun greenOnlyForASuccessfulCheck() {
        assertEquals(ConnectivityDot.GREEN, dot(ConnectionState.CONNECTED, true))
        assertEquals(ConnectivityDot.RED, dot(ConnectionState.CONNECTED, false))
        assertEquals(ConnectivityDot.GRAY, dot(ConnectionState.CONNECTED, null))
    }

    @Test fun oneFailureIsCheckedAgainBeforeItCounts() {
        val filter = ReachabilityFilter()
        assertEquals(true, filter.accept(true))
        assertEquals(null, filter.accept(false))
        assertEquals(true, filter.accept(true))
        assertEquals(null, filter.accept(false))
        assertEquals(false, filter.accept(false))
        assertEquals(false, filter.accept(false))
        assertEquals(true, filter.accept(true))
        assertEquals(null, filter.accept(false))
    }
}
