package com.vegsh.vpn.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class AdBlockRulesTest {

    @get:Rule val folder = TemporaryFolder()

    private val list = "#TITLE=anti-AD\n#VER=20261220053225\nads.example.com\n\ntracker.example.net\n"

    @Test fun countsDomainsAndReadsTheVersion() {
        val info = AdBlockRules.inspect(list.byteInputStream())
        assertEquals(AdBlockRules.Info("20261220053225", 2), info)
        assertEquals("2026-12-20", AdBlockRules.formatVersion(info.version))
        assertEquals("未知", AdBlockRules.formatVersion(""))
    }

    @Test fun replacesTheListOnlyWithAValidOne() {
        val target = File(folder.root, "adblock/domains.txt")
        assertEquals(2, AdBlockRules.replace(target, list.byteInputStream(), minRules = 2).count)
        assertEquals(list, target.readText())

        val errorPage = "<html>\n<head><title>502 Bad Gateway.</title></head>\n</html>\n"
        val rejected = runCatching {
            AdBlockRules.replace(target, errorPage.byteInputStream(), minRules = 2)
        }
        assertTrue(rejected.isFailure)
        assertEquals(list, target.readText())
        assertEquals(listOf("domains.txt"), target.parentFile!!.list()!!.toList())
    }

    @Test fun bundledListIsUsable() {
        // Gradle runs unit tests from the app module directory.
        val info = File("src/main/assets/adblock/anti-ad-domains.txt").inputStream().use {
            AdBlockRules.inspect(it)
        }
        assertTrue(info.count > 50_000)
        assertEquals(14, info.version.length)
    }

    @Test fun defaultConnectivityUrlIsAlreadyCanonical() {
        assertEquals("http://cp.cloudflare.com/generate_204", DEFAULT_CONNECTIVITY_URL)
        assertEquals(DEFAULT_CONNECTIVITY_URL, normalizeConnectivityUrl(DEFAULT_CONNECTIVITY_URL))
    }
}
