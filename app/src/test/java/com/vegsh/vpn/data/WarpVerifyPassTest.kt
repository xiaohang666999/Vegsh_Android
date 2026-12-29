package com.vegsh.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class WarpVerifyPassTest {

    private fun node(ip: String, rttMs: Long, transport: String = "") =
        WarpEndpoint(ip, 2408, rttMs, transport = transport)

    @Test fun aFreshPassTreatsEveryNodeAsUntested() {
        val cached = listOf(node("8.6.112.5", 40).copy(googleRttMs = 777L))
        val order = WarpVerifyPass(cached)

        assertEquals(cached.first().nodeKey, order.current()?.nodeKey)
        assertEquals(0L, order.current()?.googleRttMs)
        assertEquals(WarpVerifyStatus.Pending, order.statusOf(cached.first()))
        assertEquals(1, order.total)
        assertEquals(0, order.tested)
    }

    @Test fun passingNodesHeadTheListSortedByConnectivityLatency() {
        val nodes = listOf(node("a.example", 30), node("b.example", 10), node("c.example", 20))
        val order = WarpVerifyPass(nodes)

        order.pass(nodes[0], 500L)
        order.pass(nodes[1], 120L)
        order.pass(nodes[2], 300L)

        assertEquals(
            listOf("b.example", "c.example", "a.example"),
            order.snapshot().map { it.ip }
        )
        assertEquals(listOf(120L, 300L, 500L), order.snapshot().map { it.googleRttMs })
        assertEquals(WarpVerifyStatus.Passed, order.statusOf(nodes[1]))
        assertNull(order.current())
    }

    @Test fun failuresStayAtTheBottomInTestOrder() {
        val nodes = listOf(node("a.example", 30), node("b.example", 10), node("c.example", 20))
        val order = WarpVerifyPass(nodes)

        order.fail(nodes[0])
        order.pass(nodes[1], 80L)
        order.fail(nodes[2])

        assertEquals(listOf("b.example", "a.example", "c.example"), order.snapshot().map { it.ip })
        assertEquals(setOf("a.example", "c.example"), order.failedKeys())
        assertEquals(2, order.failedCount)
        assertEquals(1, order.passedCount)
        assertEquals(3, order.tested)
    }

    @Test fun theUntestedTailKeepsTheRefreshOrder() {
        val nodes = (1..5).map { node("n$it.example", it * 10L) }
        val order = WarpVerifyPass(nodes)

        order.pass(nodes[0], 90L)
        order.fail(nodes[1])

        assertEquals(listOf("n1.example", "n3.example", "n4.example", "n5.example", "n2.example"),
            order.snapshot().map { it.ip })
        assertEquals("n3.example", order.current()?.ip)
    }

    @Test fun aLateResultCannotMoveTheSameNodeTwice() {
        val nodes = listOf(node("a.example", 30), node("b.example", 10))
        val order = WarpVerifyPass(nodes)

        order.pass(nodes[0], 200L)
        val repeated = order.pass(nodes[0], 900L)

        assertEquals(listOf("a.example", "b.example"), order.snapshot().map { it.ip })
        assertEquals(200L, order.snapshot().first().googleRttMs)
        assertEquals(1, order.tested)
        assertEquals("b.example", repeated?.ip)
    }
}
