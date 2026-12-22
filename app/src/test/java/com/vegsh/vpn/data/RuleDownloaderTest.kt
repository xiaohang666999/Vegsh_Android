package com.vegsh.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class RuleDownloaderTest {

    @get:Rule
    val folder = TemporaryFolder()

    private val urls = listOf("https://a.example/f", "https://b.example/f")
    private val asked = mutableListOf<String>()

    /** Answers from [replies] by host; a missing entry is a failed connection. */
    private fun route(name: String, vararg replies: Pair<String, Int>) = RuleDownloader.Route { url, into, _ ->
        val host = url.removePrefix("https://").substringBefore('.')
        asked += "$name $host"
        val status = replies.toMap()[host] ?: throw IOException("$name failed")
        if (status == 200) into.writeText("$name $host")
        status
    }

    private val offline = RuleDownloader.Route { _, _, _ -> null }

    private fun fetch(tunnel: RuleDownloader.Route, network: RuleDownloader.Route) =
        runCatching { RuleDownloader.fetch(urls, folder.root, 1024, tunnel, network, File::readText) }

    @Test
    fun aConnectedTunnelIsUsedFirst() {
        val result = fetch(route("vpn", "a" to 200), route("net", "a" to 200))
        assertEquals("vpn a", result.getOrThrow())
        assertEquals(listOf("vpn a"), asked)
        assertEquals(emptyList<String>(), folder.root.list().orEmpty().toList())
    }

    @Test
    fun theOtherSourceAndThenThePhysicalNetworkAreFallbacks() {
        assertEquals("vpn b", fetch(route("vpn", "b" to 200), route("net", "a" to 200)).getOrThrow())
        asked.clear()
        assertEquals("net a", fetch(route("vpn"), route("net", "a" to 200)).getOrThrow())
        assertEquals(listOf("vpn a", "vpn b", "net a"), asked)
    }

    @Test
    fun withoutAVpnThePhysicalNetworkIsUsed() {
        assertEquals("net b", fetch(offline, route("net", "b" to 200)).getOrThrow())
        val message = fetch(offline, route("net")).exceptionOrNull()!!.message!!
        assertTrue(message, message.startsWith("net failed") && "请连接后重试" in message)
    }

    @Test
    fun failuresThroughTheTunnelAreReported() {
        val message = fetch(route("vpn", "a" to 500), route("net")).exceptionOrNull()!!.message!!
        assertTrue(message, message.startsWith("vpn failed") && "经 VPN" in message)
    }

    @Test
    fun aMissingFileIsNotRetriedOutsideTheTunnel() {
        val result = fetch(route("vpn", "a" to 404, "b" to 404), route("net", "a" to 200))
        assertTrue(result.exceptionOrNull() is RuleDownloader.NotFound)
        assertEquals(listOf("vpn a", "vpn b"), asked)
    }

    @Test
    fun aRejectedDownloadMovesOnToTheNextSource() {
        val result = RuleDownloader.fetch(urls, folder.root, 1024, route("vpn", "a" to 200, "b" to 200), offline) {
            val text = it.readText()
            require(text == "vpn b")
            text
        }
        assertEquals("vpn b", result)
    }
}
