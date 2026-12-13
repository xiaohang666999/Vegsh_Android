package com.vegsh.vpn.data

import com.google.gson.Gson
import com.google.gson.JsonParser
import com.vegsh.vpn.vpn.ConnectionState
import com.vegsh.vpn.vpn.VpnRuntimeSnapshot
import java.net.InetAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.SocketException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.Assert.*
import org.junit.Test

class WarpScanRunnerTest {
    @Test fun relaunchDoesNotStartAScanOrResetAnActiveSelection() {
        assertTrue(ConnectionState.DISCONNECTED.allowsWarpRefresh(automatic = true))
        assertTrue(ConnectionState.ERROR.allowsWarpRefresh(automatic = true))
        assertFalse(ConnectionState.CONNECTED.allowsWarpRefresh(automatic = true))
        assertTrue(ConnectionState.CONNECTED.allowsWarpRefresh(automatic = false))
        for (automatic in listOf(true, false)) {
            assertFalse(ConnectionState.CONNECTING.allowsWarpRefresh(automatic))
            assertFalse(ConnectionState.STOPPING.allowsWarpRefresh(automatic))
        }
    }

    @Test fun activeOrChangingWarpCannotUseATemporaryTunnel() {
        val idle = VpnRuntimeSnapshot()
        assertTrue(idle.allowsTemporaryWarp)
        assertFalse(idle.copy(state = ConnectionState.CONNECTING).allowsTemporaryWarp)
        assertFalse(idle.copy(state = ConnectionState.STOPPING).allowsTemporaryWarp)
        val up = idle.copy(state = ConnectionState.CONNECTED)
        assertFalse(up.allowsTemporaryWarp)
        for (mode in listOf(ProxyMode.WARP_DIRECT, ProxyMode.CHAIN_WARP_PROTON, ProxyMode.CHAIN_WARP_VPNGATE)) {
            val live = up.copy(mode = mode, activeWarpEndpoint = "192.0.2.5:2408")
            assertTrue(live.hasActiveWarp)
            assertFalse(live.allowsTemporaryWarp)
        }
        assertTrue(up.copy(mode = ProxyMode.VPNGATE_DIRECT).allowsTemporaryWarp)
    }

    @Test fun activeRefreshDoesNotSerializeCredentials() {
        val gson = Gson()
        val requests = listOf(
            ProtonGuestRequest(preferActiveTunnel = true),
            WarpWebProxyRequest(id = 1L, preferActiveTunnel = true),
            VpnGateFetchRequest(preferActiveTunnel = true),
            VpnGateTestRequest(preferActiveTunnel = true)
        )
        for (request in requests) {
            val json = JsonParser.parseString(gson.toJson(request)).asJsonObject
            assertTrue(json["preferActiveTunnel"].asBoolean)
            assertFalse(json.has("warpConfig"))
            assertFalse(json.has("masqueConfig"))
            assertFalse(json.has("reusedPrimaryKey"))
        }
    }

    @Test fun scannerIdSurvivesJsonSerialization() {
        val id = 1L shl 35
        val req = WarpScanRequest("", "", reserved = emptyList(), scanId = id)
        assertEquals(id, JsonParser.parseString(Gson().toJson(req)).asJsonObject["scanId"].asLong)
    }

    @Test fun manualOrAutomaticHandoffWaitsForNativeExitNotJustCancellation() = runBlocking {
        val runner = WarpScanRunner()
        val started = CompletableDeferred<Long>()
        val stopped = CompletableDeferred<Long>()
        val exit = CountDownLatch(1)
        val scan = launch(Dispatchers.IO) {
            runner.run(poll = {}, cancelNative = { stopped.complete(it) }) { id ->
                started.complete(id)
                // Simulate the blocking part of JNI even after cancellation is acknowledged.
                check(exit.await(5, TimeUnit.SECONDS))
            }
        }
        try {
            val id = withTimeout(2500) { started.await() }
            scan.cancel()
            assertEquals(id, withTimeout(2500) { stopped.await() })
            val connection = async(start = CoroutineStart.UNDISPATCHED) { runner.awaitIdle() }
            assertFalse(connection.isCompleted)
            exit.countDown()
            withTimeout(2500) { connection.await() }
            scan.join()
            val next = runner.run(poll = {}, cancelNative = { fail("normal completion canceled") }) { it }
            assertTrue(next > id)
        } finally {
            exit.countDown()
        }
    }

    @Test fun cancelingAQueuedScanOrConnectionDoesNotInterruptAnotherScan() = runBlocking {
        val runner = WarpScanRunner()
        val started = CompletableDeferred<Unit>()
        val exit = CountDownLatch(1)
        val scan = launch(Dispatchers.IO) {
            runner.run(poll = {}, cancelNative = { fail("wrong scan canceled") }) {
                started.complete(Unit)
                check(exit.await(5, TimeUnit.SECONDS))
            }
        }
        try {
            withTimeout(2500) { started.await() }
            val queued = launch(start = CoroutineStart.UNDISPATCHED) {
                runner.run(poll = {}, cancelNative = { fail("no native scan started") }) { fail("stale scan started") }
            }
            val connection = launch(start = CoroutineStart.UNDISPATCHED) {
                runner.awaitIdle()
                fail("canceled connection started")
            }
            queued.cancelAndJoin()
            connection.cancelAndJoin()
            assertTrue(scan.isActive)
        } finally {
            exit.countDown()
        }
        scan.join()
    }

    @Test fun stoppingDuringAccountPreparationReleasesTheSocket() = runBlocking {
        val client = OkHttpClient.Builder().proxy(Proxy.NO_PROXY).build()
        try {
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
                server.soTimeout = 3000
                val request = Request.Builder().url("http://127.0.0.1:${server.localPort}/test").build()
                val call = client.newCall(request)
                val scan = launch(start = CoroutineStart.UNDISPATCHED) {
                    call.useWarpReply { it.code }
                    fail("canceled registration started a scan")
                }
                server.accept().use { socket ->
                    socket.soTimeout = 2000
                    val reader = socket.getInputStream().bufferedReader()
                    while (reader.readLine()?.isNotBlank() == true) { /* wait for the request */ }
                    withTimeout(1000) { scan.cancelAndJoin() }
                    assertTrue(call.isCanceled())
                    // A peer can observe either EOF or a reset when the call is canceled.
                    try {
                        assertEquals(-1, reader.read())
                    } catch (_: SocketException) {
                        // Connection reset by peer.
                    }
                }
            }
        } finally {
            client.connectionPool.evictAll()
            client.dispatcher.executorService.shutdown()
        }
    }

    @Test fun progressAddsOnlyChangesAndKeepsPreviousSnapshotsImmutable() {
        val updates = WarpScanUpdates()
        val a = WarpEndpoint("192.0.2.1", rttMs = 15)
        val b = WarpEndpoint("192.0.2.2", rttMs = 15)
        val c = WarpEndpoint("192.0.2.3", rttMs = 6)
        val d = WarpEndpoint("192.0.2.4", rttMs = 30)
        val first = WarpScanProgress(scanning = true, scanned = 3, total = 6, found = 2,
            nodes = listOf(b, d), revision = 2)
        val snapshot = updates.accept(first)!!
        val labeled = b.copy(colo = "SIN", region = "新加坡")
        val delta = first.copy(scanned = 5, found = 4, nodes = listOf(c, a, labeled), revision = 5)
        val merged = updates.accept(delta)!!
        assertEquals(listOf(c, a, labeled, d), merged.nodes)
        assertEquals(listOf(b, d), snapshot.nodes)
        assertEquals(5L, updates.revision)
        assertNull(updates.accept(delta.copy(nodes = emptyList())))
        val tick = delta.copy(scanned = 6, nodes = emptyList())
        assertSame(merged.nodes, updates.accept(tick)!!.nodes)
        assertNull(updates.accept(first))
        assertNull(updates.accept(tick.copy(scanning = false)))
    }

    @Test fun masqueProgressMergesByAddressPortAndTransport() {
        val updates = WarpScanUpdates()
        val a = WarpEndpoint("192.0.2.1", 443, 24, transport = MASQUE_H2)
        val b = a.copy(transport = MASQUE_H3)
        val c = b.copy(port = 4443)
        val first = WarpScanProgress(scanning = true, found = 2, revision = 2, nodes = listOf(a, c))
        updates.accept(first)
        assertEquals(listOf(a, b, c), updates.accept(first.copy(found = 3, revision = 3, nodes = listOf(b)))!!.nodes)
        val labeled = b.copy(colo = "SIN")
        val enriched = updates.accept(first.copy(found = 3, revision = 4, nodes = listOf(labeled)))!!
        assertEquals(listOf(a, labeled, c), enriched.nodes)
    }

    @Test fun freshResultIsNotInferredFromHandshakeCountsOrGaps() {
        val updates = WarpScanUpdates()
        val countOnly = WarpScanProgress(scanning = true, scanned = 1, handshakeFound = 1)
        assertTrue(updates.accept(countOnly)!!.nodes.orEmpty().isEmpty())
        val node = WarpEndpoint("192.0.2.1", rttMs = 35, googleRttMs = 71)
        val verified = countOnly.copy(found = 1, nodes = listOf(node), revision = 1)
        assertEquals(listOf(node), updates.accept(verified)!!.nodes)
        assertNull(updates.accept(verified.copy(found = 2, revision = 2, nodes = emptyList())))
        assertEquals(0L, updates.revision)
        assertEquals(listOf(node), updates.accept(verified)!!.nodes)
        assertEquals(0L, WarpScanUpdates().revision)
    }

    @Test fun quickEarlyPollsBackOffAfterFirstUsableResult() {
        val updates = WarpScanUpdates()
        val initial = updates.delayMs()
        val pending = WarpScanProgress(scanning = true, found = 0)
        repeat(6) { updates.accept(pending) }
        assertTrue(initial < updates.delayMs())
        assertTrue(updates.delayMs() < 200L)
        val nodes = List(201) { WarpEndpoint("192.0.2.${it + 1}") }
        updates.accept(pending.copy(nodes = nodes.take(1), found = 1, revision = 1))
        assertTrue(updates.delayMs() > 200L)
        updates.accept(pending.copy(nodes = nodes.drop(1), found = 201, revision = 201))
        assertTrue(updates.delayMs() >= 500L)
    }
}
