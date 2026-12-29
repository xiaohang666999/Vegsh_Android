//go:build android

package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"fmt"
)

func main() {}

//export VegshGenerateKeyPair
func VegshGenerateKeyPair() *C.char {
	return C.CString(GenerateWireGuardKeyPairJSON())
}

//export VegshScanWarpEndpoints
func VegshScanWarpEndpoints(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(RunWarpScan(req))
}

//export VegshGetScanProgress
func VegshGetScanProgress(since C.longlong) *C.char {
	return C.CString(warpScanProgressSince(int64(since)))
}

//export VegshCancelWarpScan
func VegshCancelWarpScan(scanID C.longlong) {
	CancelWarpScan(int64(scanID))
}

//export VegshVerifyWarpNode
func VegshVerifyWarpNode(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(VerifyWarpNode(req))
}

//export VegshCancelWarpVerify
func VegshCancelWarpVerify(id C.longlong) {
	CancelWarpVerify(int64(id))
}

//export VegshCancelWarpProbe
func VegshCancelWarpProbe() {
	CancelWarpGoogleProbe()
}

//export VegshStartWireGuard
func VegshStartWireGuard(tunFd C.int, cfgCStr *C.char) *C.char {
	var cfg WireGuardConfig
	if err := json.Unmarshal([]byte(C.GoString(cfgCStr)), &cfg); err != nil {
		return C.CString("ERROR:invalid wg config: " + err.Error())
	}
	if err := globalEngine.StartWireGuard(int(tunFd), cfg); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshPrepareChainWarpVpnGate
func VegshPrepareChainWarpVpnGate(wgCfgCStr *C.char, ovpnCStr *C.char) *C.char {
	var cfg WireGuardConfig
	if err := json.Unmarshal([]byte(C.GoString(wgCfgCStr)), &cfg); err != nil {
		return C.CString("ERROR:invalid wg config: " + err.Error())
	}
	ip, err := globalEngine.PrepareChainWarpVpnGate(cfg, C.GoString(ovpnCStr))
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("OK:" + ip)
}

//export VegshPrepareDirectVpnGate
func VegshPrepareDirectVpnGate(ovpnCStr *C.char, sstpHostCStr *C.char) *C.char {
	ip, err := globalEngine.PrepareDirectVpnGate(C.GoString(ovpnCStr), C.GoString(sstpHostCStr))
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("OK:" + ip)
}

//export VegshAttachTunToOpenVPN
func VegshAttachTunToOpenVPN(tunFd C.int) *C.char {
	if err := globalEngine.AttachTunToOpenVPN(int(tunFd)); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshStopVpn
func VegshStopVpn() *C.char {
	if err := globalEngine.Stop(); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshGetStats
func VegshGetStats(traffic C.int) *C.char {
	return C.CString(GetStatsJSON(traffic != 0))
}

//export VegshFetchVpnGateNodes
func VegshFetchVpnGateNodes(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(FetchVpnGateNodes(req))
}

//export VegshPrepareChainWarpVpnGateAuto
func VegshPrepareChainWarpVpnGateAuto(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(globalEngine.PrepareChainWarpVpnGateAuto(req))
}

//export VegshTestVpnGate204
func VegshTestVpnGate204(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(RunVpnGate204Tests(req))
}

//export VegshGetVpnGateTestProgress
func VegshGetVpnGateTestProgress() *C.char {
	return C.CString(GetVpnGateTestProgressJSON())
}

//export VegshCancelVpnGateTest
func VegshCancelVpnGateTest() {
	CancelVpnGateTest()
}

//export VegshRegisterOrRefreshProtonGuest
func VegshRegisterOrRefreshProtonGuest(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(RegisterOrRefreshProtonGuest(req))
}

//export VegshPrepareChainWarpProton
func VegshPrepareChainWarpProton(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(globalEngine.PrepareChainWarpProton(req))
}

//export VegshAttachTunToProton
func VegshAttachTunToProton(tunFd C.int, reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	if err := globalEngine.AttachTunToProton(int(tunFd), req); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshStartWarpWebProxy
func VegshStartWarpWebProxy(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(StartWarpWebProxy(req))
}

//export VegshStopWarpWebProxy
func VegshStopWarpWebProxy(id C.longlong) {
	StopWarpWebProxy(int64(id))
}

//export VegshRegisterMasqueAccount
func VegshRegisterMasqueAccount(id C.longlong) *C.char {
	return C.CString(RegisterMasqueAccountJSON(int64(id)))
}

//export VegshCancelMasqueRegistration
func VegshCancelMasqueRegistration(id C.longlong) {
	cancelMasqueRegistration(int64(id))
}

//export VegshProbeMasqueGoogle204
func VegshProbeMasqueGoogle204(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(ProbeMasqueGoogle204(req))
}

//export VegshStartMasque
func VegshStartMasque(tunFd C.int, cfgCStr *C.char) *C.char {
	return C.CString(globalEngine.startMasqueJSON(int(tunFd), C.GoString(cfgCStr)))
}

//export VegshStartLanProxy
func VegshStartLanProxy(port C.int) *C.char {
	actualPort, err := globalLanProxy.Start(int(port))
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString(fmt.Sprintf("OK:%d", actualPort))
}

//export VegshStopLanProxy
func VegshStopLanProxy() {
	globalLanProxy.Stop()
}

//export VegshLoadAdBlockRules
func VegshLoadAdBlockRules(path *C.char) C.int {
	count, err := LoadAdBlockRules(C.GoString(path))
	if err != nil {
		return -1
	}
	return C.int(count)
}

//export VegshSetAdBlockDNS
func VegshSetAdBlockDNS(upstreams *C.char) {
	SetAdBlockDNS(C.GoString(upstreams))
}

//export VegshSetGeoRoute
func VegshSetGeoRoute(config *C.char) *C.char {
	ipRules, domainRules, err := LoadGeoRoute(C.GoString(config))
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString(fmt.Sprintf("OK:%d,%d", ipRules, domainRules))
}

//export VegshSetGeoNetwork
func VegshSetGeoNetwork(servers *C.char, hasIPv6 C.int) {
	SetGeoNetwork(C.GoString(servers), hasIPv6 != 0)
}

//export VegshPingActiveConnectivity
func VegshPingActiveConnectivity(url *C.char, timeoutMs C.int) *C.char {
	return C.CString(globalEngine.PingActiveConnectivity(C.GoString(url), int(timeoutMs)))
}

//export VegshDownloadViaTunnel
func VegshDownloadViaTunnel(url *C.char, path *C.char, maxBytes C.longlong, timeoutMs C.int) *C.char {
	return C.CString(globalEngine.DownloadViaTunnel(C.GoString(url), C.GoString(path), int64(maxBytes), int(timeoutMs)))
}

//export VegshCancelActivePing
func VegshCancelActivePing() { globalEngine.CancelActivePing() }
