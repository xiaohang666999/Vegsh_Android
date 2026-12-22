package com.vegsh.vpn.data

import com.vegsh.vpn.core.NativeVpnCore
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Downloads rule files. The app is excluded from its own VPN, so its own sockets
 * stay on the physical network, where the rule hosts may be blocked. While a VPN
 * is connected the native core therefore fetches through the tunnel. The physical
 * network is the fallback, and the only way without a VPN. Blocks the caller.
 */
internal object RuleDownloader {

    /**
     * One way of reaching a server. Returns the HTTP status, with the body in
     * [into] when it is 200, or null when this way is not available now.
     */
    fun interface Route {
        fun fetch(url: String, into: File, maxBytes: Long): Int?
    }

    /** Every source answered 404. */
    class NotFound : IOException("服务器上没有这个文件")

    private val client by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .callTimeout(90, TimeUnit.SECONDS)
            .build()
    }

    private val tunnel = Route { url, into, maxBytes ->
        val reply = NativeVpnCore.downloadViaTunnelSafe(url, into.absolutePath, maxBytes)
        if (reply.noTunnel) return@Route null
        // A 404 is an answer from the server, not a failed connection.
        if (reply.error != null && reply.status != 404) throw IOException(reply.error)
        reply.status
    }

    private val network = Route { url, into, maxBytes ->
        client.newCall(Request.Builder().url(url).build()).execute().use { response ->
            if (response.isSuccessful) {
                val body = checkNotNull(response.body) { "服务器返回空内容" }
                into.outputStream().use { out ->
                    val input = body.byteStream()
                    val buffer = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        total += read
                        check(total <= maxBytes) { "规则文件过大" }
                        out.write(buffer, 0, read)
                    }
                }
            }
            response.code
        }
    }

    /**
     * Returns what [install] makes of the first download it accepts; it throws
     * to reject one. When no source works, the message says why the tunnel
     * failed, or asks for a connection if there is none.
     */
    fun <T> fetch(
        urls: List<String>,
        workDir: File,
        maxBytes: Long,
        viaTunnel: Route = tunnel,
        viaNetwork: Route = network,
        install: (File) -> T
    ): T {
        workDir.mkdirs()
        var tunnelFailure: Throwable? = null
        var networkFailure: Throwable? = null
        for (route in listOf(viaTunnel, viaNetwork)) {
            var missing = 0
            for (url in urls) {
                val temp = File.createTempFile("download", ".tmp", workDir)
                try {
                    val status = route.fetch(url, temp, maxBytes) ?: break
                    if (status == 404) missing++
                    check(status == 200) { "HTTP $status" }
                    return install(temp)
                } catch (e: Exception) {
                    if (route === viaTunnel) tunnelFailure = e else networkFailure = e
                } finally {
                    temp.delete()
                }
            }
            if (missing == urls.size) throw NotFound()
        }
        throw IOException(
            tunnelFailure?.let { "${it.message}（经 VPN 下载）" }
                ?: "${networkFailure?.message ?: "没有可用的下载源"}（当前未连接 VPN，请连接后重试）",
            tunnelFailure ?: networkFailure
        )
    }
}
