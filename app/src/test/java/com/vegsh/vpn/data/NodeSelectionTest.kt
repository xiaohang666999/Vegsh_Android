package com.vegsh.vpn.data

import com.google.gson.Gson
import com.google.gson.JsonParser
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class NodeSelectionTest {
    private val old = WarpEndpoint("192.0.2.1", 2408, 4)
    private val fresh = WarpEndpoint("192.0.2.2", 500, 32, 63)
    private val ipv6 = WarpEndpoint("2001:db8::1", 4500, 84)
    private val jp = ProtonServerNode(name = "JP-1", exitCountry = "JP", load = 42, entryIp = "192.0.2.10")
    private val jp2 = jp.copy(name = "JP-2", exitCountry = " jp ", load = 10, entryIp = "192.0.2.11")
    private val us = jp.copy(name = "US-1", exitCountry = "US", load = 1, entryIp = "192.0.2.12")

    @Test fun manualDirectPinsAddressAndPort() {
        val candidates = warpCandidates(listOf(old, fresh), ipv6, null, direct = true)
        assertEquals(listOf("[2001:db8::1]:4500"), candidates.map { it.address })
        assertTrue(WarpTransportProtocol.AWG.accepts(ipv6))
        assertFalse(WarpTransportProtocol.MASQUE.accepts(ipv6))
    }

    @Test fun everyWarpModeUsesItsOwnScannedNodes() {
        assertTrue(ProxyMode.WARP_DIRECT.usesWarpNodes())
        assertTrue(ProxyMode.CHAIN_WARP_PROTON.usesWarpNodes())
        assertTrue(ProxyMode.CHAIN_WARP_VPNGATE.usesWarpNodes())
        assertFalse(ProxyMode.VPNGATE_DIRECT.usesWarpNodes())
        assertFalse(ProxyMode.VPNGATE_SSTP.usesWarpNodes())
    }

    @Test fun disguisedProtocolsShareNodesAndSetTheirCoreOptions() {
        val masqueNode = ipv6.copy(transport = MASQUE_H2)
        for (protocol in WarpTransportProtocol.entries) {
            assertEquals(protocol.isMasque, protocol.accepts(masqueNode))
            assertEquals(!protocol.isMasque, protocol.accepts(ipv6))
        }
        fun json(value: Any) = JsonParser.parseString(Gson().toJson(value)).asJsonObject

        val wireGuard = WarpTransportProtocol.entries.filterNot { it.isMasque }.associateWith {
            json(WarpAccount(privateKey = "k").forRequest("192.0.2.1:2408", it))
        }
        assertFalse(wireGuard.getValue(WarpTransportProtocol.WIREGUARD)["awgEnabled"].asBoolean)
        assertTrue(wireGuard.getValue(WarpTransportProtocol.AWG)["awgEnabled"].asBoolean)
        assertFalse(wireGuard.getValue(WarpTransportProtocol.AWG)["awgQuic"].asBoolean)
        assertTrue(wireGuard.getValue(WarpTransportProtocol.AWG_QUIC)["awgEnabled"].asBoolean)
        assertTrue(wireGuard.getValue(WarpTransportProtocol.AWG_QUIC)["awgQuic"].asBoolean)

        val config = MasqueAccount().configFor(listOf(masqueNode))
        assertEquals(config, config.disguisedFor(WarpTransportProtocol.MASQUE))
        val hidden = json(config.disguisedFor(WarpTransportProtocol.MASQUE_STEALTH))
        assertTrue(hidden["stealth"].asBoolean)
        assertEquals("", hidden["sni"].asString)
    }

    @Test fun masqueFiltersPreserveRegisteredPeersAndSeparateTransports() {
        val profile = MasqueAccount(endpointV6 = "2001:db8::4", endpointH2V6 = "2001:db8::5", ports = listOf(8443))
        val h3 = masqueScanNodes(profile, MasqueFilter("ipv6", MASQUE_H3), full = true)
        assertTrue(h3.all { it.isIPv6 && it.transport == MASQUE_H3 })
        assertTrue(h3.any { it.address == "[2001:db8::4]:8443" })
        val h2 = masqueScanNodes(profile, MasqueFilter("ipv6", MASQUE_H2), full = false)
        assertTrue(h2.all { it.isIPv6 && it.transport == MASQUE_H2 && it.port == 443 })
        assertEquals("[2001:db8::5]:443", h2.first().address)
        val all = masqueScanNodes(profile, MasqueFilter(), full = true)
        assertTrue(all.all(WarpTransportProtocol.MASQUE::accepts))
        assertTrue(all.none(WarpTransportProtocol.WIREGUARD::accepts))
        assertEquals(all.size, all.distinctBy { it.nodeKey }.size)
    }

    @Test fun pinDoesNotBecomeAnAutomaticFallback() {
        val profile = MasqueAccount()
        val pin = ipv6.copy(transport = MASQUE_H3)
        val cache = (1..8).map { pin.copy(port = 1200 + it, rttMs = it.toLong()) }
        val pinned = masqueCandidates(profile, MasqueFilter(), cache, pin, null)
        assertEquals(listOf(pin), pinned)
        assertTrue(profile.configFor(pinned).alternatives.isEmpty())
        val auto = masqueCandidates(profile, MasqueFilter(), cache + old, null, pin)
        assertEquals(pin, auto.first())
        assertEquals(MASQUE_H2, auto[1].transport)
        assertTrue(auto.take(4).any { !it.isIPv6 })
        assertTrue(auto.none { it == old })
    }

    @Test fun chainStartsWithThePinnedNodeAndHasFallbacks() {
        val wireGuard = warpCandidates(listOf(fresh, old), ipv6, null, direct = false)
        assertEquals(listOf(ipv6, old, fresh), wireGuard.take(3))
        assertTrue(wireGuard.size > 3)

        val pin = ipv6.copy(transport = MASQUE_H3)
        val cached = pin.copy(port = 1201, rttMs = 1)
        val masque = masqueCandidates(MasqueAccount(), MasqueFilter(), listOf(cached), pin, null, direct = false)
        assertEquals(pin, masque.first())
        assertTrue(cached in masque)
        assertTrue(masque.any { it.transport == MASQUE_H2 })

        // The filter still limits the fallbacks.
        val filter = MasqueFilter("ipv6", MASQUE_H3)
        val limited = masqueCandidates(MasqueAccount(), filter, listOf(cached), pin, null, direct = false)
        assertEquals(pin, limited.first())
        assertTrue(limited.size > 1 && limited.all(filter::accepts))
    }

    @Test fun masqueHelpersNeverIncludeAWireGuardConfig() {
        val config = MasqueAccount().configFor(listOf(ipv6.copy(transport = MASQUE_H3)))
        val requests = listOf(
            VpnGateFetchRequest(preferActiveTunnel = false, masqueConfig = config),
            VpnGateTestRequest(preferActiveTunnel = false, masqueConfig = config),
            ProtonGuestRequest(preferActiveTunnel = false, masqueConfig = config),
            WarpWebProxyRequest(id = 7L, masqueConfig = config)
        )
        for (request in requests) {
            val json = JsonParser.parseString(Gson().toJson(request)).asJsonObject
            assertEquals(MASQUE_H3, json["masqueConfig"].asJsonObject["transport"].asString)
            assertFalse(json.has("warpConfig"))
        }
    }

    @Test fun earlyConnectionIgnoresCacheAndStartsBeforeScanEnds() = runBlocking {
        val updates = MutableStateFlow(WarpScanUiState(isScanning = true, nodes = listOf(old)))
        val result = async(start = CoroutineStart.UNDISPATCHED) { updates.awaitFreshWarpNode() }
        assertFalse(result.isCompleted)
        updates.value = WarpScanUiState(isScanning = true, nodes = listOf(fresh, ipv6), hasFreshNodes = true)
        val first = withTimeout(1500) { result.await() }
        assertEquals(fresh, first)
        assertTrue(updates.value.isScanning)
        val candidates = warpCandidates(listOf(old, fresh), old, first, direct = true)
        assertEquals(fresh, candidates.first())
        assertEquals(1, candidates.count { it == fresh })
    }

    @Test fun finalResultIsUsableAfterPermissionDialog() = runBlocking {
        val state = MutableStateFlow(WarpScanUiState(nodes = listOf(fresh), hasFreshNodes = true))
        assertEquals(fresh, state.awaitFreshWarpNode())
    }

    @Test fun failedOrStoppedScanDoesNotFallBackToCache() = runBlocking {
        val state = MutableStateFlow(WarpScanUiState(isScanning = true))
        val result = async(start = CoroutineStart.UNDISPATCHED) { runCatching { state.awaitFreshWarpNode() } }
        state.value = WarpScanUiState(nodes = listOf(old), summaryText = "刷新失败")
        assertEquals("刷新失败", withTimeout(1500) { result.await() }.exceptionOrNull()?.message)
    }

    @Test fun cancellingWaitDoesNotConnectLater() = runBlocking {
        val state = MutableStateFlow(WarpScanUiState(isScanning = true))
        val wait = async(start = CoroutineStart.UNDISPATCHED) { state.awaitFreshWarpNode() }
        wait.cancelAndJoin()
        state.value = WarpScanUiState(nodes = listOf(fresh), hasFreshNodes = true)
        assertTrue(wait.isCancelled)
    }

    @Test fun homeBroadbandComesFirstThenPassingRttUntestedAndTimeouts() {
        val dataCenter = VpnGateNode(score = 99999, google204Tested = true, google204Ms = 1)
        val home = VpnGateNode(isResidential = true)
        val jpHome = VpnGateNode(isJapanResidential = true, google204Tested = true, google204Ms = 130)
        val labeled = VpnGateNode(ispLabel = "家庭宽带", google204Tested = true, google204Ms = 45)
        val failed = home.copy(google204Tested = true)
        assertEquals(listOf(labeled, jpHome, home, failed, dataCenter),
            sortVpnGateNodes(listOf(dataCenter, failed, home, jpHome, labeled)))
        assertFalse(dataCenter.isHomeBroadband)
        assertTrue(labeled.isHomeBroadband)
    }

    @Test fun protonRegionExcludesEarlierPinAndEveryOtherRegion() {
        assertEquals(listOf(jp2, jp), protonCandidates(listOf(jp, us, jp2, jp), us, "jp"))
        assertEquals(emptyList<ProtonServerNode>(), protonCandidates(listOf(jp, us), us, "NL"))
        assertEquals(listOf(jp, jp2), protonCandidates(listOf(jp2, jp, us), jp, "JP"))
        assertEquals(us, protonCandidates(listOf(jp, us, jp2), null, "").first())
    }

    @Test fun allRegionsReachTheCoreBeforeTheRetryLimitAndManualSelectionIsExplicit() {
        val usNodes = (1..7).map { us.copy(name = "US-$it", entryIp = "192.0.2.${it + 20}") }
        val list = usNodes + jp
        val automatic = ChainProtonRequest(
            warpConfig = WireGuardNativeConfig("", "", "", "", "", emptyList()),
            account = ProtonGuestAccount(), candidates = protonCandidates(list, null, ""),
            serversFetchedAt = 1700000000L
        )
        val json = JsonParser.parseString(Gson().toJson(automatic)).asJsonObject
        assertFalse(json["serverPinned"].asBoolean)
        assertEquals("", json["exitCountry"].asString)
        assertEquals(1700000000L, json["serversFetchedAt"].asLong)
        assertEquals(8, json["candidates"].asJsonArray.size())
        assertEquals("JP", json["candidates"].asJsonArray[7].asJsonObject["exitCountry"].asString)
        val pin = automatic.copy(candidates = protonCandidates(list, jp, ""), serverPinned = true)
        val pinJson = JsonParser.parseString(Gson().toJson(pin)).asJsonObject
        assertTrue(pinJson["serverPinned"].asBoolean)
        assertEquals(jp, pin.candidates.first())
    }

    @Test fun regionLatencyIsIndependentOfFinalConnectivityCheck() {
        val result = Gson().fromJson(
            """{"ok":true,"regionRttMs":29,"google204Ms":260}""", ChainProtonResponse::class.java
        )
        assertEquals(29L, result.regionRttMs)
        assertEquals(260L, result.google204Ms)
        assertEquals(0L, Gson().fromJson("{}", ChainProtonResponse::class.java).regionRttMs)
    }

    @Test fun connectionRequestsNeverAskForConnectivityTest() {
        fun json(value: Any) = JsonParser.parseString(Gson().toJson(value)).asJsonObject
        val vpnGate = json(ChainConnectRequest(candidates = emptyList()))
        val proton = json(ChainProtonRequest(account = ProtonGuestAccount(), candidates = emptyList()))
        val masque = json(MasqueNativeConfig("", "", "192.0.2.1:443", transport = MASQUE_H3))
        assertTrue(vpnGate["skipConnectivity"].asBoolean)
        assertTrue(proton["skipConnectivity"].asBoolean)
        listOf(vpnGate, proton, masque).forEach { assertFalse(it.has("connectivityUrl")) }
    }

    @Test fun regionSurvivesRequestSerializationEvenWhenCacheIsEmpty() {
        val request = ChainProtonRequest(
            warpConfig = WireGuardNativeConfig("", "", "", "", "", emptyList()),
            account = ProtonGuestAccount(), candidates = emptyList(), exitCountry = "NL"
        )
        val json = JsonParser.parseString(Gson().toJson(request)).asJsonObject
        assertEquals("NL", json["exitCountry"].asString)
        assertEquals(0, json["candidates"].asJsonArray.size())
    }
}
