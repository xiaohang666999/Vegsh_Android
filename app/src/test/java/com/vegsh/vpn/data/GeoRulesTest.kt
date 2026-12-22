package com.vegsh.vpn.data

import com.google.gson.JsonParser
import com.vegsh.vpn.ui.settings.geoRouteSummary
import com.vegsh.vpn.vpn.PhysicalNetwork
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.net.InetAddress

class GeoRulesTest {

    @get:Rule
    val folder = TemporaryFolder()

    private fun write(file: File, text: String) = file.apply { writeText(text) }

    @Test
    fun countriesHaveNamesAndFlags() {
        val countries = GeoRules.countries()
        val china = countries.first { it.code == "CN" }
        assertEquals("中国", china.name)
        assertEquals("\uD83C\uDDE8\uD83C\uDDF3", china.flag)
        assertTrue(china.hasDomains)
        assertFalse(countries.first { it.code == "PT" }.hasDomains)
        assertEquals(countries.map { it.code }.sorted(), countries.map { it.code })
    }

    @Test
    fun configListsOnlyDownloadedCountries() {
        val dir = folder.root
        assertEquals("", GeoRules.config(dir, setOf("CN")))
        write(GeoRules.ipFile(dir, "CN"), "1.0.1.0/24\n")
        write(GeoRules.ipFile(dir, "JP"), "1.0.16.0/20\n")
        assertFalse(GeoRules.isReady(dir, "CN")) // the domain catalog is still missing
        assertTrue(GeoRules.isReady(dir, "JP"))

        fun parse(text: String) = JsonParser.parseString(text).asJsonObject
        var config = parse(GeoRules.config(dir, setOf("JP", "CN", "US")))
        assertEquals(2, config.getAsJsonArray("ipFiles").size())
        assertEquals("", config.get("geosite").asString)
        assertEquals(0, config.getAsJsonArray("categories").size())

        write(GeoRules.siteFile(dir), "site")
        assertTrue(GeoRules.isReady(dir, "CN"))
        config = parse(GeoRules.config(dir, setOf("JP", "CN")))
        assertEquals(listOf("cn"), config.getAsJsonArray("categories").map { it.asString })
        assertEquals(GeoRules.siteFile(dir).absolutePath, config.get("geosite").asString)
        assertEquals("", parse(GeoRules.config(dir, setOf("CN"), withDomains = false)).get("geosite").asString)
        assertEquals("", GeoRules.config(dir, emptySet()))
    }

    @Test
    fun onlyAddressListsAndCatalogsAreAccepted() {
        assertTrue(GeoRules.isIpList(write(folder.newFile(), "# c\n1.0.1.0/24\n2001:250::/35\n\n")))
        assertFalse(GeoRules.isIpList(write(folder.newFile(), "")))
        assertFalse(GeoRules.isIpList(write(folder.newFile(), "<html>\n<body>404</body>\n")))
        assertFalse(GeoRules.isSiteCatalog(write(folder.newFile(), "\nshort")))
        assertTrue(GeoRules.isSiteCatalog(write(folder.newFile(), "\n" + "x".repeat(70_000))))
        assertFalse(GeoRules.isSiteCatalog(write(folder.newFile(), "<" + "x".repeat(70_000))))
    }

    @Test
    fun aBadDownloadKeepsTheOldFile() {
        val target = write(folder.newFile("geoip-cn.txt"), "1.0.1.0/24\n")
        val result = runCatching { GeoRules.replace(target, "oops".byteInputStream(), GeoRules::isIpList) }
        assertTrue(result.isFailure)
        assertEquals("1.0.1.0/24\n", target.readText())
        GeoRules.replace(target, "2.0.0.0/8\n".byteInputStream(), GeoRules::isIpList)
        assertEquals("2.0.0.0/8\n", target.readText())
        assertEquals(listOf("geoip-cn.txt"), folder.root.list().orEmpty().toList())
    }

    @Test
    fun summaryNamesTheCountries() {
        assertTrue(geoRouteSummary(emptyList(), reconnect = true).startsWith("未开启"))
        assertEquals("直连：中国", geoRouteSummary(listOf("中国"), reconnect = false))
        assertEquals("直连：中国、日本等 4 个地区", geoRouteSummary(listOf("中国", "日本", "美国", "法国"), false))
        assertTrue(geoRouteSummary(listOf("中国"), reconnect = true).endsWith("域名规则生效"))
    }

    @Test
    fun onlyGlobalUnicastCountsAsIPv6() {
        fun public(address: String) = PhysicalNetwork.isPublicIPv6(InetAddress.getByName(address))
        assertTrue(public("2408:8207::1"))
        assertFalse(public("fe80::1"))
        assertFalse(public("fd00::1"))
        assertFalse(public("::1"))
        assertFalse(public("192.0.2.1"))
    }
}
