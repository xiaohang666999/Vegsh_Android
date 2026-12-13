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
    val routeHint: WarpRouteHint?,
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
        preferredRoute: WarpRouteHint? = null,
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
                    preferredRoute = preferredRoute,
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
        preferredRoute: WarpRouteHint? = null,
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
                    preferredRoute = preferredRoute,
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
        preferredRoute: WarpRouteHint?,
        requireActiveWarp: Boolean
    ): ProtonGuestResponse {
        val protocol = store.getWarpProtocol()
        val snap = VpnRuntimeState.snapshot.value
        val active = requireActiveWarp || snap.hasActiveWarp
        check(if (active) snap.hasActiveWarp else snap.allowsTemporaryWarp) { "VPN 连接已变更" }
        check(preferredRoute == null || preferredRoute.isMasque == (protocol == WarpTransportProtocol.MASQUE)) {
            "WARP 协议已变更，请重新验证"
        }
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
        if (active) {
            val resp = NativeVpnCore.registerOrRefreshProtonGuestParsed(request)
            currentCoroutineContext().ensureActive()
            return finishRequest(resp, null, true)
        }
        if (protocol == WarpTransportProtocol.MASQUE) {
            val resp = warpRepo.withTemporaryMasque(preferredRoute) { config ->
                NativeVpnCore.registerOrRefreshProtonGuestParsed(request.copy(masqueConfig = config))
            }
            val hint = resp.masque?.let { WarpRouteHint(it.endpoint, it.transport) }
            if (resp.humanVerification != null) check(hint?.isMasque == true) { "缺少 MASQUE 验证端点" }
            return finishRequest(resp, hint, false)
        }

        if (WarpScanCoordinator.state.value.isScanning && preferredRoute == null) {
            WarpScanCoordinator.state.awaitFreshWarpNode()
        }
        val account = store.getWarpAccount() ?: warpRepo.registerAccount().getOrNull()
        val configs: List<WireGuardNativeConfig?> = when {
            preferredRoute != null -> listOf(checkNotNull(account) { "WARP 账号已失效" }.forRequest(preferredRoute.endpoint))
            account == null -> listOf(null)
            else -> collectCandidateWarpEndpoints(protocol).map { account.forRequest(it) }
        }
        var lastError = ""
        for (config in configs) {
            currentCoroutineContext().ensureActive()
            check(store.getWarpProtocol() == protocol && VpnRuntimeState.snapshot.value.allowsTemporaryWarp) { "VPN 连接已变更" }
            val req = request.copy(
                useWarp = config != null,
                warpConfig = config,
                timeoutSec = when {
                    preferredRoute != null -> 45
                    config != null -> 35
                    else -> 30
                }
            )
            val resp = NativeVpnCore.registerOrRefreshProtonGuestParsed(req)
            currentCoroutineContext().ensureActive()
            check(VpnRuntimeState.snapshot.value.allowsTemporaryWarp) { "VPN 连接已变更" }
            if (resp.ok || resp.humanVerification != null) {
                return finishRequest(resp, config?.let { WarpRouteHint(it.endpoint) }, false)
            }
            lastError = responseError(resp)
        }
        throw IllegalStateException(lastError.ifBlank { "通过 WARP 注册 Proton 游客账号失败" })
    }

    private fun responseError(resp: ProtonGuestResponse): String {
        val route = resp.routeDesc.takeIf { it.isNotBlank() }?.let { " [$it]" }.orEmpty()
        return "${resp.error.ifBlank { "Proton VPN 游客注册失败" }}$route"
    }

    private fun finishRequest(
        resp: ProtonGuestResponse,
        hint: WarpRouteHint?,
        active: Boolean
    ): ProtonGuestResponse {
        resp.humanVerification?.takeIf { it.token.isNotBlank() }?.let { challenge ->
            throw ProtonHumanVerificationException(challenge, resp.routeDesc, hint, active)
        }
        check(resp.ok && resp.account != null) { responseError(resp) }
        return persistAndReturn(resp)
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

    private suspend fun collectCandidateWarpEndpoints(protocol: WarpTransportProtocol): List<String> {
        val result = LinkedHashSet<String>()
        if (!store.isAutoLowestWarp(protocol)) {
            store.getManualWarpNode(protocol)?.let { result.add(it.address) }
        }
        val cached = store.getWarpNodes(protocol).sortedBy { if (it.rttMs > 0) it.rttMs else Long.MAX_VALUE }
        cached.take(3).forEach { result.add(it.address) }

        if (result.isEmpty()) {
            WarpScanCoordinator.takeForConnection(store, warpRepo, requireFresh = false)
                ?.takeIf(protocol::accepts)?.let { result.add(it.address) }
            store.getWarpNodes(protocol).take(3).forEach { result.add(it.address) }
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
