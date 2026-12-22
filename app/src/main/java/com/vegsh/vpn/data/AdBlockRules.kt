package com.vegsh.vpn.data

import android.content.Context
import com.vegsh.vpn.core.NativeVpnCore
import java.io.File
import java.io.InputStream

/**
 * The ad and tracker domain list used by DNS filtering. A copy of anti-AD ships
 * in the APK, so blocking works without a download; "更新规则" replaces it.
 * Everything here does file or network I/O: call it off the main thread.
 */
object AdBlockRules {
    /**
     * Resolvers Android is given while blocking is on. The native core answers
     * blocked names and forwards the rest. Must match adBlockVirtualDNS in core/adblock.go.
     */
    val FILTER_DNS = listOf("198.18.0.53", "198.18.0.54")

    private const val ASSET = "adblock/anti-ad-domains.txt"
    private val SOURCES = listOf(
        "https://anti-ad.net/domains.txt",
        "https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-domains.txt"
    )
    private const val MAX_BYTES = 16L * 1024 * 1024
    internal const val MIN_RULES = 1000

    /** [version] is the list's "#VER=" timestamp, such as 20261220053225. */
    data class Info(val version: String, val count: Int)

    private val lock = Any()

    private fun installedFile(context: Context) = File(context.filesDir, "adblock/domains.txt")

    /** Installs the bundled list unless the installed one is at least as new. */
    private fun ensureInstalled(context: Context): File = synchronized(lock) {
        val target = installedFile(context)
        val bundled = context.assets.open(ASSET).use { readVersion(it) }
        if (!target.isFile || target.inputStream().use { readVersion(it) } < bundled) {
            context.assets.open(ASSET).use { replace(target, it, minRules = 1) }
        }
        target
    }

    /** Makes the rules live in the native core. Returns their number, or -1. */
    fun load(context: Context): Int {
        fun attempt() = runCatching {
            NativeVpnCore.loadAdBlockRulesSafe(ensureInstalled(context).absolutePath)
        }.getOrDefault(-1)

        val count = attempt()
        if (count > 0) return count
        // A damaged download must not disable blocking for good.
        synchronized(lock) { installedFile(context).delete() }
        return attempt()
    }

    fun info(context: Context): Info = ensureInstalled(context).inputStream().use { inspect(it) }

    /** Downloads the newest list. The current one stays if anything is wrong. */
    fun update(context: Context): Result<Info> = runCatching {
        val target = installedFile(context)
        RuleDownloader.fetch(SOURCES, checkNotNull(target.parentFile), MAX_BYTES) { download ->
            download.inputStream().use { replace(target, it, MIN_RULES) }
        }
    }

    /**
     * Writes a new list next to the target and swaps it in only when it looks
     * right. The lock covers the swap alone: a slow download must not delay a
     * connection that is loading the current list.
     */
    internal fun replace(target: File, input: InputStream, minRules: Int): Info {
        target.parentFile?.mkdirs()
        val temp = File.createTempFile("domains", ".tmp", target.parentFile)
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
            val info = temp.inputStream().use { inspect(it) }
            check(info.count >= minRules) { "下载的内容不是有效的规则列表" }
            synchronized(lock) { check(temp.renameTo(target)) { "无法保存规则文件" } }
            return info
        } finally {
            temp.delete()
        }
    }

    internal fun inspect(input: InputStream): Info {
        var version = ""
        var count = 0
        input.bufferedReader().forEachLine { raw ->
            val line = raw.trim()
            when {
                line.startsWith("#VER=") -> version = line.removePrefix("#VER=").trim()
                line.isEmpty() || line.startsWith("#") || line.startsWith("!") -> Unit
                // Rejects HTML error pages and anything else that is not a domain.
                '.' in line && line.none { it == '<' || it == '>' || it == ' ' } -> count++
            }
        }
        return Info(version, count)
    }

    private fun readVersion(input: InputStream): String =
        input.bufferedReader().useLines { lines ->
            lines.takeWhile { it.startsWith("#") }
                .firstOrNull { it.startsWith("#VER=") }
                ?.removePrefix("#VER=")?.trim().orEmpty()
        }

    fun formatVersion(version: String): String =
        if (version.length >= 8 && version.take(8).all { it.isDigit() }) {
            "${version.substring(0, 4)}-${version.substring(4, 6)}-${version.substring(6, 8)}"
        } else version.ifBlank { "未知" }
}
