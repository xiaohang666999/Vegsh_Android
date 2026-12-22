package com.vegsh.vpn.data

import android.content.Context
import com.google.gson.Gson
import com.vegsh.vpn.core.NativeVpnCore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale

/**
 * Data for regional routing (按地区分流): an address list per country and one
 * domain catalog shared by all of them. Nothing ships in the APK; files are
 * downloaded on request. Call everything that touches files or the network off
 * the main thread.
 */
object GeoRules {
    /** [code] is an upper case ISO 3166-1 alpha-2 code. */
    data class Country(val code: String, val name: String) {
        /** The two regional indicator letters that render as a flag. */
        val flag: String
            get() = code.map { String(Character.toChars(0x1F1E6 + (it - 'A'))) }.joinToString("")
        val hasDomains: Boolean get() = code in DOMAIN_CATEGORIES
    }

    /** The only countries the domain catalog has lists for. */
    val DOMAIN_CATEGORIES = mapOf(
        "CN" to "cn",
        "RU" to "category-ru",
        "IR" to "category-ir",
        "TM" to "category-tm"
    )

    private const val MAX_BYTES = 32L * 1024 * 1024
    private const val MIN_SITE_BYTES = 64 * 1024

    private val SITE_SOURCES = listOf(
        "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@release/dlc.dat",
        "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
    )

    private fun ipSources(code: String): List<String> {
        val name = code.lowercase(Locale.US)
        return listOf(
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/$name.txt",
            "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/$name.txt"
        )
    }

    private val CIDR_LINE = Regex("[0-9a-fA-F:.]+(/\\d{1,3})?")

    fun countries(locale: Locale = Locale.SIMPLIFIED_CHINESE): List<Country> =
        Locale.getISOCountries()
            .map { Country(it, Locale("", it).getDisplayCountry(locale)) }
            .sortedBy { it.code }

    fun directory(context: Context) = File(context.filesDir, "geo")
    fun siteFile(dir: File) = File(dir, "geosite.dat")
    fun ipFile(dir: File, code: String) = File(dir, "geoip-${code.lowercase(Locale.US)}.txt")

    /** Whether [code] has everything it needs to be switched on. */
    fun isReady(dir: File, code: String): Boolean =
        ipFile(dir, code).isFile && (code !in DOMAIN_CATEGORIES || siteFile(dir).isFile)

    private fun downloadedCodes(dir: File): List<String> =
        dir.list().orEmpty()
            .filter { it.startsWith("geoip-") && it.endsWith(".txt") }
            .map { it.removePrefix("geoip-").removeSuffix(".txt").uppercase(Locale.US) }
            .sorted()

    /** Fetches the address list of one country, plus the catalog when it has domain rules. */
    fun download(dir: File, code: String): Result<Unit> = runCatching {
        if (code in DOMAIN_CATEGORIES) downloadSite(dir).getOrThrow()
        fetch(ipSources(code), ipFile(dir, code), ::isIpList).getOrThrow()
    }

    private fun downloadSite(dir: File): Result<Unit> = fetch(SITE_SOURCES, siteFile(dir), ::isSiteCatalog)

    /** Refreshes the catalog and every address list on disk. */
    fun updateAll(dir: File): Result<Unit> = runCatching {
        downloadSite(dir).getOrThrow()
        for (code in downloadedCodes(dir)) fetch(ipSources(code), ipFile(dir, code), ::isIpList).getOrThrow()
    }

    internal fun isIpList(file: File): Boolean {
        var count = 0
        file.bufferedReader().useLines { lines ->
            for (raw in lines) {
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) continue
                // Rejects HTML error pages and anything else that is not an address.
                if (!CIDR_LINE.matches(line)) return false
                count++
            }
        }
        return count > 0
    }

    // A protobuf list starts with its first entry: field 1, length delimited.
    internal fun isSiteCatalog(file: File): Boolean =
        file.length() >= MIN_SITE_BYTES && file.inputStream().use { it.read() } == 0x0A

    /** The first source that delivers a valid file replaces [target]; otherwise it stays. */
    private fun fetch(urls: List<String>, target: File, valid: (File) -> Boolean): Result<Unit> = runCatching {
        try {
            RuleDownloader.fetch(urls, checkNotNull(target.parentFile), MAX_BYTES) { download ->
                download.inputStream().use { replace(target, it, valid) }
            }
        } catch (e: RuleDownloader.NotFound) {
            throw IllegalStateException("该地区暂无地址数据", e)
        }
    }

    internal fun replace(target: File, input: java.io.InputStream, valid: (File) -> Boolean) {
        target.parentFile?.mkdirs()
        val temp = File.createTempFile("geo", ".tmp", target.parentFile)
        try {
            temp.outputStream().use { out ->
                val buffer = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read
                    check(total <= MAX_BYTES) { "规则文件过大" }
                    out.write(buffer, 0, read)
                }
            }
            check(valid(temp)) { "下载的内容不是有效的规则文件" }
            check(temp.renameTo(target)) { "无法保存规则文件" }
        } finally {
            temp.delete()
        }
    }

    /**
     * The native core's configuration for [selected], or "" when nothing can be
     * routed. Countries whose list is missing are left out.
     */
    fun config(dir: File, selected: Set<String>, withDomains: Boolean = true): String {
        val ready = selected.sorted().filter { ipFile(dir, it).isFile }
        if (ready.isEmpty()) return ""
        val site = siteFile(dir).takeIf { withDomains && it.isFile }
        val categories = if (site == null) emptyList() else ready.mapNotNull { DOMAIN_CATEGORIES[it] }
        return Gson().toJson(
            mapOf(
                "ipFiles" to ready.map { ipFile(dir, it).absolutePath },
                "geosite" to site?.absolutePath.orEmpty(),
                "categories" to categories
            )
        )
    }

    /** Makes [selected] live in the native core. Returns true when routing is on. */
    @Synchronized
    fun apply(context: Context, selected: Set<String>): Boolean {
        val dir = directory(context)
        fun send(config: String): Boolean {
            val reply = NativeVpnCore.setGeoRouteSafe(config)
            return config.isNotEmpty() && reply.startsWith("OK:")
        }
        if (send(config(dir, selected))) return true
        // A damaged catalog must not disable the address rules.
        if (send(config(dir, selected, withDomains = false))) return true
        NativeVpnCore.setGeoRouteSafe("")
        return false
    }

    /**
     * Downloads run in the process rather than in a page, so that leaving the
     * page does not cancel them.
     */
    object Tasks {
        data class State(
            val busy: Set<String> = emptySet(),
            /** Countries that switch on as soon as their download succeeds. */
            val enabling: Set<String> = emptySet(),
            val revision: Int = 0
        )

        const val ALL = "*"

        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        private val mutableState = MutableStateFlow(State())
        val state = mutableState.asStateFlow()

        /** Runs [work] once per [key]; a second request while it runs is ignored. */
        fun run(key: String, enabling: Boolean = false, work: () -> Unit) {
            val before = mutableState.getAndUpdate {
                it.copy(busy = it.busy + key, enabling = if (enabling) it.enabling + key else it.enabling)
            }
            if (key in before.busy) return
            scope.launch {
                try {
                    work()
                } finally {
                    mutableState.update { State(it.busy - key, it.enabling - key, it.revision + 1) }
                }
            }
        }
    }
}
