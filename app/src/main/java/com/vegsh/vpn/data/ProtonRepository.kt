package com.vegsh.vpn.data

import com.vegsh.vpn.core.NativeVpnCore
import com.vegsh.vpn.vpn.VpnRuntimeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

class ProtonHumanVerificationException(
    val challenge: ProtonHumanVerificationChallenge,
    val routeDesc: String,
    val warpConfigUsed: WireGuardNativeConfig?,
    val requireActiveWarp: Boolean
) : IllegalStateException(
    challenge.errorMessage.ifBlank { "Proton 要求完成人机验证 (Code 9001)" }
)

class ProtonRepository(private val store: PrefsStore) {

    private val warpRepo = WarpRepository(store)

    suspend fun registerGuestAccount(
        forceNew: Boolean = true,
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredWarpConfig: WireGuardNativeConfig? = null,
        requireActiveWarp: Boolean = false
    ): Result<ProtonGuestResponse> =
        withContext(Dispatchers.IO) {
            runCatching {
                executeNativeRequest(
                    forceNewAccount = forceNew,
                    forceRefreshCert = forceNew,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredWarpConfig = preferredWarpConfig,
                    requireActiveWarp = requireActiveWarp
                )
            }
        }

    suspend fun refreshServersAndCert(
        forceRefreshCert: Boolean = false,
        hvToken: String = "",
        hvType: String = "",
        pendingUid: String = "",
        pendingToken: String = "",
        preferredWarpConfig: WireGuardNativeConfig? = null,
        requireActiveWarp: Boolean = false
    ): Result<ProtonGuestResponse> =
        withContext(Dispatchers.IO) {
            runCatching {
                executeNativeRequest(
                    forceNewAccount = false,
                    forceRefreshCert = forceRefreshCert,
                    hvToken = hvToken,
                    hvType = hvType,
                    pendingUid = pendingUid,
                    pendingToken = pendingToken,
                    preferredWarpConfig = preferredWarpConfig,
                    requireActiveWarp = requireActiveWarp
                )
            }
        }

    private suspend fun executeNativeRequest(
        forceNewAccount: Boolean,
        forceRefreshCert: Boolean,
        hvToken: String,
        hvType: String,
        pendingUid: String,
        pendingToken: String,
        preferredWarpConfig: WireGuardNativeConfig?,
        requireActiveWarp: Boolean
    ): ProtonGuestResponse {
        // A refresh and a human-verification retry share the current WARP hop.
        // Never give an active request the primary private key as a fallback.
        val snap = VpnRuntimeState.snapshot.value
        val active = requireActiveWarp || snap.hasActiveWarp
        check(active || snap.allowsTemporaryWarp) { "VPN 连接切换中" }
        val request = ProtonGuestRequest(
            useWarp = true,
            preferActiveTunnel = active,
            account = if (forceNewAccount) null else store.getProtonAccount(),
            forceNewAccount = forceNewAccount,
            forceRefreshCert = forceRefreshCert,
            humanVerificationToken = hvToken,
            humanVerificationType = hvType,
            pendingSessionUid = pendingUid,
            pendingSessionToken = pendingToken
        )

        val configs: List<WireGuardNativeConfig?> = when {
            active -> listOf(null)
            preferredWarpConfig != null -> listOf(preferredWarpConfig)
            else -> {
                if (WarpScanCoordinator.state.value.isScanning) {
                    WarpScanCoordinator.state.awaitFreshWarpNode()
                }
                val account = store.getWarpAccount() ?: warpRepo.registerAccount().getOrNull()
                if (account == null) listOf(null) // Offline, no usable WARP account.
                else collectCandidateWarpEndpoints().map { toNativeConfig(account, it) }
            }
        }
        var lastError = ""
        for (config in configs) {
            currentCoroutineContext().ensureActive()
            check(active || VpnRuntimeState.snapshot.value.allowsTemporaryWarp) { "VPN 连接已变更" }
            val req = request.copy(
                useWarp = active || config != null,
                warpConfig = config,
                timeoutSec = when {
                    active || preferredWarpConfig != null -> 45
                    config != null -> 35
                    else -> 30
                }
            )
            val resp = NativeVpnCore.registerOrRefreshProtonGuestParsed(req)
            currentCoroutineContext().ensureActive()
            check(active || VpnRuntimeState.snapshot.value.allowsTemporaryWarp) { "VPN 连接已变更" }
            resp.humanVerification?.takeIf { it.token.isNotBlank() }?.let { ch ->
                throw ProtonHumanVerificationException(
                    challenge = ch,
                    routeDesc = resp.routeDesc,
                    warpConfigUsed = config,
                    requireActiveWarp = active
                )
            }
            if (resp.ok && resp.account != null) return persistAndReturn(resp)
            val routeHint = resp.routeDesc.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
            lastError = "${resp.error.ifBlank { "Proton VPN 游客注册失败" }}$routeHint"
        }
        throw IllegalStateException(lastError.ifBlank { "通过 WARP 注册 Proton 游客账号失败" })
    }

    private fun persistAndReturn(resp: ProtonGuestResponse): ProtonGuestResponse {
        val account = resp.account ?: return resp
        store.saveProtonAccount(account)
        val servers = resp.servers.orEmpty()
        store.saveCachedProtonServers(servers)
        // Refresh a pinned server in place. Auto mode must not turn into a pin
        // on the first server in the global list, particularly on region changes.
        store.getSelectedProtonServer()?.let { pinned ->
            val country = store.getProtonExitCountry()
            store.setSelectedProtonServer(servers.firstOrNull {
                it.nodeKey == pinned.nodeKey && (country.isBlank() || it.countryCode == country)
            })
        }
        return resp
    }

    private fun toNativeConfig(account: WarpAccount, endpointAddr: String): WireGuardNativeConfig {
        return WireGuardNativeConfig(
            privateKey = account.privateKey,
            peerPublicKey = account.peerPublicKey,
            endpoint = endpointAddr,
            addressV4 = account.addressV4.ifBlank { "172.16.0.2" },
            addressV6 = account.addressV6,
            reserved = account.reserved,
            mtu = 1280
        )
    }

    private suspend fun collectCandidateWarpEndpoints(): List<String> {
        val result = LinkedHashSet<String>()
        if (!store.isAutoLowestWarp()) {
            store.getManualWarpNode()?.let { result.add(it.address) }
        }
        val cached = store.getWarpNodes().sortedBy { if (it.rttMs > 0) it.rttMs else Long.MAX_VALUE }
        cached.take(3).forEach { result.add(it.address) }

        if (result.isEmpty()) {
            WarpScanCoordinator.takeForConnection(store, warpRepo, requireFresh = false)
                ?.let { result.add(it.address) }
            store.getWarpNodes().take(3).forEach { result.add(it.address) }
        }
        if (result.size < 2) {
            result.add("162.159.192.1:2408")
            result.add("162.159.193.10:2408")
        }
        return result.take(3)
    }

    companion object {
        fun countryDisplayName(code: String): String {
            return when (code.uppercase()) {
                "JP" -> "日本 (JP)"
                "US" -> "美国 (US)"
                "NL" -> "荷兰 (NL)"
                "SG" -> "新加坡 (SG)"
                "CA" -> "加拿大 (CA)"
                "RO" -> "罗马尼亚 (RO)"
                "NO" -> "挪威 (NO)"
                "MX" -> "墨西哥 (MX)"
                "CH" -> "瑞士 (CH)"
                "PL" -> "波兰 (PL)"
                "DE" -> "德国 (DE)"
                "GB", "UK" -> "英国 (GB)"
                "FR" -> "法国 (FR)"
                else -> code.uppercase().ifBlank { "未知" }
            }
        }
    }
}
