//go:build android

#include <jni.h>
#include <stdlib.h>

extern char* VegshGenerateKeyPair(void);
extern char* VegshScanWarpEndpoints(char* req);
extern char* VegshGetScanProgress(long long since);
extern void VegshCancelWarpScan(long long scanID);
extern char* VegshVerifyWarpNode(char* req);
extern void VegshCancelWarpVerify(long long id);
extern void VegshCancelWarpProbe(void);
extern char* VegshStartWireGuard(int tunFd, char* cfg);
extern char* VegshPrepareChainWarpVpnGate(char* wgCfg, char* ovpn);
extern char* VegshPrepareDirectVpnGate(char* ovpn, char* sstpHost);
extern char* VegshAttachTunToOpenVPN(int tunFd);
extern char* VegshStopVpn(void);
extern char* VegshGetStats(int traffic);
extern char* VegshFetchVpnGateNodes(char* req);
extern char* VegshPrepareChainWarpVpnGateAuto(char* req);
extern char* VegshTestVpnGate204(char* req);
extern char* VegshGetVpnGateTestProgress(void);
extern void VegshCancelVpnGateTest(void);
extern char* VegshRegisterOrRefreshProtonGuest(char* req);
extern char* VegshPrepareChainWarpProton(char* req);
extern char* VegshAttachTunToProton(int tunFd, char* req);
extern char* VegshStartWarpWebProxy(char* req);
extern void VegshStopWarpWebProxy(long long id);
extern char* VegshRegisterMasqueAccount(long long id);
extern void VegshCancelMasqueRegistration(long long id);
extern char* VegshProbeMasqueGoogle204(char* req);
extern char* VegshStartMasque(int tunFd, char* cfg);
extern char* VegshStartLanProxy(int port);
extern void VegshStopLanProxy(void);
extern char* VegshDownloadViaTunnel(char* url, char* path, long long maxBytes, int timeoutMs);
extern char* VegshPingActiveConnectivity(char* url, int timeoutMs);
extern void VegshCancelActivePing(void);
extern int VegshLoadAdBlockRules(char* path);
extern void VegshSetAdBlockDNS(char* upstreams);
extern char* VegshSetGeoRoute(char* config);
extern void VegshSetGeoNetwork(char* servers, int hasIPv6);

static jstring cstr_to_jstring_and_free(JNIEnv* env, char* s) {
    if (s == NULL) {
        return (*env)->NewStringUTF(env, "");
    }
    jstring js = (*env)->NewStringUTF(env, s);
    free(s);
    return js;
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_generateKeyPair(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGenerateKeyPair());
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_scanWarpEndpoints(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshScanWarpEndpoints((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_getScanProgress(JNIEnv* env, jobject thiz, jlong since) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGetScanProgress((long long)since));
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelWarpScan(JNIEnv* env, jobject thiz, jlong scanID) {
    (void)env;
    (void)thiz;
    VegshCancelWarpScan((long long)scanID);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_verifyWarpNode(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshVerifyWarpNode((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelWarpVerify(JNIEnv* env, jobject thiz, jlong id) {
    (void)env;
    (void)thiz;
    VegshCancelWarpVerify((long long)id);
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelWarpProbe(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshCancelWarpProbe();
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startWireGuard(JNIEnv* env, jobject thiz, jint tunFd, jstring cfgJson) {
    (void)thiz;
    const char* cfg = (*env)->GetStringUTFChars(env, cfgJson, NULL);
    char* res = VegshStartWireGuard((int)tunFd, (char*)cfg);
    (*env)->ReleaseStringUTFChars(env, cfgJson, cfg);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareChainWarpVpnGate(JNIEnv* env, jobject thiz, jstring wgCfgJson, jstring ovpnCfg) {
    (void)thiz;
    const char* wg = (*env)->GetStringUTFChars(env, wgCfgJson, NULL);
    const char* ovpn = (*env)->GetStringUTFChars(env, ovpnCfg, NULL);
    char* res = VegshPrepareChainWarpVpnGate((char*)wg, (char*)ovpn);
    (*env)->ReleaseStringUTFChars(env, wgCfgJson, wg);
    (*env)->ReleaseStringUTFChars(env, ovpnCfg, ovpn);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareDirectVpnGate(JNIEnv* env, jobject thiz, jstring ovpnCfg, jstring sstpHost) {
    (void)thiz;
    const char* ovpn = (*env)->GetStringUTFChars(env, ovpnCfg, NULL);
    const char* host = (*env)->GetStringUTFChars(env, sstpHost, NULL);
    char* res = VegshPrepareDirectVpnGate((char*)ovpn, (char*)host);
    (*env)->ReleaseStringUTFChars(env, ovpnCfg, ovpn);
    (*env)->ReleaseStringUTFChars(env, sstpHost, host);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_attachTunToOpenVPN(JNIEnv* env, jobject thiz, jint tunFd) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshAttachTunToOpenVPN((int)tunFd));
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_stopVpn(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshStopVpn());
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_getStats(JNIEnv* env, jobject thiz, jboolean traffic) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGetStats((int)traffic));
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_fetchVpnGateNodes(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshFetchVpnGateNodes((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareChainWarpVpnGateAuto(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshPrepareChainWarpVpnGateAuto((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_testVpnGate204(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshTestVpnGate204((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_getVpnGateTestProgress(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGetVpnGateTestProgress());
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelVpnGateTest(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshCancelVpnGateTest();
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_registerOrRefreshProtonGuest(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshRegisterOrRefreshProtonGuest((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareChainWarpProton(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshPrepareChainWarpProton((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_attachTunToProton(JNIEnv* env, jobject thiz, jint tunFd, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshAttachTunToProton((int)tunFd, (char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startWarpWebProxy(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshStartWarpWebProxy((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_stopWarpWebProxy(JNIEnv* env, jobject thiz, jlong id) {
    (void)env;
    (void)thiz;
    VegshStopWarpWebProxy((long long)id);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_registerMasqueAccount(JNIEnv* env, jobject thiz, jlong id) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshRegisterMasqueAccount((long long)id));
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelMasqueRegistration(JNIEnv* env, jobject thiz, jlong id) {
    (void)env;
    (void)thiz;
    VegshCancelMasqueRegistration((long long)id);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_probeMasqueGoogle204(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshProbeMasqueGoogle204((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startMasque(JNIEnv* env, jobject thiz, jint tunFd, jstring cfgJson) {
    (void)thiz;
    const char* cfg = (*env)->GetStringUTFChars(env, cfgJson, NULL);
    char* res = VegshStartMasque((int)tunFd, (char*)cfg);
    (*env)->ReleaseStringUTFChars(env, cfgJson, cfg);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startLanProxy(JNIEnv* env, jobject thiz, jint port) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshStartLanProxy((int)port));
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_stopLanProxy(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshStopLanProxy();
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_pingActiveConnectivity(JNIEnv* env, jobject thiz, jstring url, jint timeoutMs) {
    (void)thiz;
    const char* address = (*env)->GetStringUTFChars(env, url, NULL);
    if (address == NULL) return NULL;
    char* result = VegshPingActiveConnectivity((char*)address, (int)timeoutMs);
    (*env)->ReleaseStringUTFChars(env, url, address);
    return cstr_to_jstring_and_free(env, result);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_downloadViaTunnel(JNIEnv* env, jobject thiz, jstring url, jstring path, jlong maxBytes, jint timeoutMs) {
    (void)thiz;
    const char* address = (*env)->GetStringUTFChars(env, url, NULL);
    if (address == NULL) return NULL;
    const char* target = (*env)->GetStringUTFChars(env, path, NULL);
    if (target == NULL) {
        (*env)->ReleaseStringUTFChars(env, url, address);
        return NULL;
    }
    char* result = VegshDownloadViaTunnel((char*)address, (char*)target, (long long)maxBytes, (int)timeoutMs);
    (*env)->ReleaseStringUTFChars(env, url, address);
    (*env)->ReleaseStringUTFChars(env, path, target);
    return cstr_to_jstring_and_free(env, result);
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelActivePing(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshCancelActivePing();
}

JNIEXPORT jint JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_loadAdBlockRules(JNIEnv* env, jobject thiz, jstring path) {
    (void)thiz;
    const char* p = (*env)->GetStringUTFChars(env, path, NULL);
    if (p == NULL) return -1;
    int count = VegshLoadAdBlockRules((char*)p);
    (*env)->ReleaseStringUTFChars(env, path, p);
    return (jint)count;
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_setAdBlockDns(JNIEnv* env, jobject thiz, jstring upstreams) {
    (void)thiz;
    const char* list = (*env)->GetStringUTFChars(env, upstreams, NULL);
    if (list == NULL) return;
    VegshSetAdBlockDNS((char*)list);
    (*env)->ReleaseStringUTFChars(env, upstreams, list);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_setGeoRoute(JNIEnv* env, jobject thiz, jstring config) {
    (void)thiz;
    const char* json = (*env)->GetStringUTFChars(env, config, NULL);
    if (json == NULL) return (*env)->NewStringUTF(env, "");
    char* result = VegshSetGeoRoute((char*)json);
    (*env)->ReleaseStringUTFChars(env, config, json);
    return cstr_to_jstring_and_free(env, result);
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_setGeoNetwork(JNIEnv* env, jobject thiz, jstring servers, jboolean hasIPv6) {
    (void)thiz;
    const char* list = (*env)->GetStringUTFChars(env, servers, NULL);
    if (list == NULL) return;
    VegshSetGeoNetwork((char*)list, hasIPv6 ? 1 : 0);
    (*env)->ReleaseStringUTFChars(env, servers, list);
}
