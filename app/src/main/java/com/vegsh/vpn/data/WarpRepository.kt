package com.vegsh.vpn.data

import android.os.Build
import android.util.Base64
import com.google.gson.JsonParser
import com.vegsh.vpn.core.NativeVpnCore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

class WarpRepository(private val store: PrefsStore) {

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()

    private val regEndpoints = listOf(
        "https://api.cloudflareclient.com/v0a2158/reg",
        "https://api.cloudflareclient.com/v0a2483/reg",
        "https://api.cloudflareclient.com/v0a4005/reg"
    )

    /**
     * Registers a new primary device account directly via Cloudflare WARP's official API.
     */
    suspend fun registerAccount(): Result<WarpAccount> = registerAccountInternal().onSuccess {
        store.saveWarpAccount(it)
    }

    /**
     * Returns a cached secondary WARP account (or registers one) for in-app helper tunnels
     * such as fetching VPNGate through the currently connected WARP endpoint without ever
     * conflicting with the primary WireGuard session key.
     */
    suspend fun getOrRegisterHelperAccount(): Result<WarpAccount> {
        store.getWarpHelperAccount()?.let { return Result.success(it) }
        return registerAccountInternal().onSuccess {
            store.saveWarpHelperAccount(it)
        }
    }

    private suspend fun registerAccountInternal(): Result<WarpAccount> = withContext(Dispatchers.IO) {
        try {
            val kp = NativeVpnCore.generateKeyPairParsed()
            if (kp.privateKey.isBlank() || kp.publicKey.isBlank()) {
                return@withContext Result.failure(IllegalStateException("无法生成 WireGuard Curve25519 密钥对"))
            }

            val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            val tos = sdf.format(Date())

            val payload = JSONObject().apply {
                put("key", kp.publicKey)
                put("install_id", "")
                put("fcm_token", "")
                put("tos", tos)
                put("model", Build.MODEL ?: "Android")
                put("type", "Android")
                put("locale", "zh_CN")
            }.toString()

            val mediaType = "application/json; charset=UTF-8".toMediaType()
            var lastErr: Exception? = null

            for (url in regEndpoints) {
                try {
                    val req = Request.Builder()
                        .url(url)
                        .post(payload.toRequestBody(mediaType))
                        .header("Content-Type", "application/json; charset=UTF-8")
                        .header("User-Agent", "okhttp/3.12.1")
                        .header("CF-Client-Version", "a-6.11-2223")
                        .build()

                    client.newCall(req).execute().use { resp ->
                        val bodyStr = resp.body?.string().orEmpty()
                        if (!resp.isSuccessful) {
                            lastErr = IllegalStateException("HTTP ${resp.code}: ${bodyStr.take(180)}")
                            return@use
                        }
                        val root = JsonParser.parseString(bodyStr).asJsonObject
                        val id = root.get("id")?.asString.orEmpty()
                        val token = root.get("token")?.asString.orEmpty()
                        val cfg = root.getAsJsonObject("config")
                        val clientId = cfg?.get("client_id")?.asString.orEmpty()

                        val addresses = cfg?.getAsJsonObject("interface")?.getAsJsonObject("addresses")
                        val v4 = addresses?.get("v4")?.asString?.ifBlank { "172.16.0.2" } ?: "172.16.0.2"
                        val v6 = addresses?.get("v6")?.asString.orEmpty()

                        val peers = cfg?.getAsJsonArray("peers")
                        val peerPub = if (peers != null && peers.size() > 0) {
                            peers[0].asJsonObject.get("public_key")?.asString
                                ?: WarpAccount.DEFAULT_WARP_PEER_PUBKEY
                        } else {
                            WarpAccount.DEFAULT_WARP_PEER_PUBKEY
                        }

                        val reserved = decodeReserved(clientId)
                        val account = WarpAccount(
                            deviceId = id,
                            token = token,
                            privateKey = kp.privateKey,
                            publicKey = kp.publicKey,
                            peerPublicKey = peerPub,
                            addressV4 = v4,
                            addressV6 = v6,
                            clientId = clientId,
                            reserved = reserved,
                            registeredAt = System.currentTimeMillis()
                        )
                        if (!account.isValid) {
                            lastErr = IllegalStateException("WARP 返回数据缺少必要字段")
                            return@use
                        }

                        // Best-effort enable WARP flag on the newly registered device
                        enableWarpFlag(url, id, token)

                        return@withContext Result.success(account)
                    }
                } catch (e: Exception) {
                    lastErr = e
                }
            }

            Result.failure(lastErr ?: IllegalStateException("WARP 官方接口注册失败"))
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private fun enableWarpFlag(regBaseUrl: String, deviceId: String, token: String) {
        if (deviceId.isBlank() || token.isBlank()) return
        try {
            val mediaType = "application/json; charset=UTF-8".toMediaType()
            val req = Request.Builder()
                .url("$regBaseUrl/$deviceId")
                .patch("""{"warp_enabled":true}""".toRequestBody(mediaType))
                .header("Authorization", "Bearer $token")
                .header("User-Agent", "okhttp/3.12.1")
                .build()
            client.newCall(req).execute().close()
        } catch (_: Throwable) {
            // Optional step; registration already enables WireGuard peer
        }
    }

    private fun decodeReserved(clientId: String): List<Int> {
        if (clientId.isBlank()) return listOf(0, 0, 0)
        return try {
            val bytes = Base64.decode(clientId, Base64.DEFAULT)
            if (bytes.size >= 3) {
                listOf(
                    bytes[0].toInt() and 0xFF,
                    bytes[1].toInt() and 0xFF,
                    bytes[2].toInt() and 0xFF
                )
            } else listOf(0, 0, 0)
        } catch (_: Throwable) {
            listOf(0, 0, 0)
        }
    }

    /**
     * Scans Cloudflare WARP WireGuard endpoints (including all verified 8.x.x.x subnets
     * and 162.159.x / 188.114.x subnets) using real WireGuard Noise_IKpsk2 handshake
     * packets. Guarantees at most ONE reachable port per unique IP and detects real PoP region.
     */
    suspend fun scanEndpoints(
        fullScan: Boolean,
        scope: String = "all",
        onProgress: (WarpScanProgress) -> Unit
    ): Result<List<WarpEndpoint>> = withContext(Dispatchers.IO) {
        try {
            val account = store.getWarpAccount() ?: registerAccount().getOrElse {
                return@withContext Result.failure(it)
            }

            val maxIps = when {
                fullScan -> if (scope == "ipv6") 300 else 0
                scope == "only_8x" -> 160
                scope == "ipv6" -> 140
                scope == "dual" -> 210
                else -> 180
            }

            val req = WarpScanRequest(
                privateKey = account.privateKey,
                peerPublicKey = account.peerPublicKey,
                addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
                reserved = account.reserved,
                scope = scope,
                fastPorts = !fullScan,
                probeColo = true,
                concurrency = if (fullScan) 40 else 32,
                timeoutMs = if (fullScan) 1050 else 1200,
                maxIps = maxIps
            )

            var finalResult = WarpScanProgress()
            coroutineScope {
                val poller = launch {
                    while (isActive) {
                        delay(300)
                        val p = NativeVpnCore.getScanProgressParsed()
                        onProgress(p)
                    }
                }
                try {
                    finalResult = NativeVpnCore.scanWarpEndpointsParsed(req)
                } finally {
                    poller.cancel()
                }
            }

            val deduped = (finalResult.nodes ?: emptyList())
                .distinctBy { it.ip }
                .sortedWith(compareBy<WarpEndpoint> { it.rttMs }.thenBy { it.ip })

            if (deduped.isNotEmpty()) {
                store.saveWarpNodes(deduped)
            }
            onProgress(finalResult.copy(scanning = false, nodes = deduped, found = deduped.size.toLong()))
            Result.success(deduped)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    fun cancelScan() {
        NativeVpnCore.cancelWarpScan()
    }
}
