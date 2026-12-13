package main

import (
	"context"
	"encoding/json"
	"net"
	"testing"
)

func TestProtonRegionAppliesToCachedAndRefreshedServers(t *testing.T) {
	var req ChainProtonRequest
	err := json.Unmarshal([]byte(`{"exitCountry":"JP","candidates":[{"name":"US-1","exitCountry":"US"},{"name":"JP-2","exitCountry":" jp "}]}`), &req)
	if err != nil {
		t.Fatal(err)
	}
	if got := protonServersInRegion(req.Candidates, req.ExitCountry); len(got) != 1 || got[0].Name != "JP-2" {
		t.Fatalf("cached candidates: %+v", got)
	}
	refreshed := []ProtonServerNode{{ExitCountry: "NL"}, {ExitCountry: "US"}}
	if got := protonServersInRegion(refreshed, req.ExitCountry); len(got) != 0 {
		t.Fatalf("unexpected fallback: %+v", got)
	}
	if got := protonServersInRegion(refreshed, ""); len(got) != 2 {
		t.Fatalf("all regions: %+v", got)
	}
}

func TestResidentialClassification(t *testing.T) {
	cases := []struct {
		node VpnGateNodeJSON
		home bool
	}{
		{VpnGateNodeJSON{CountryShort: "JP", Rdns: "example.BBTEC.NET."}, true},
		{VpnGateNodeJSON{CountryShort: "US", Rdns: "cable-test.comcast.net"}, true},
		{VpnGateNodeJSON{CountryShort: "KR", Operator: "Home's owner"}, true},
		{VpnGateNodeJSON{CountryShort: "JP", HostName: "vpn123456"}, false},
		{VpnGateNodeJSON{CountryShort: "JP", HostName: "public-vpn-1", Operator: "home"}, false},
		{VpnGateNodeJSON{CountryShort: "US", Operator: "Desktop-123", Rdns: "abc.amazonaws.com"}, false},
	}
	for _, c := range cases {
		classifyVpnGateNode(&c.node)
		if c.node.IsResidential != c.home || c.node.IsJapanResidential != (c.home && c.node.CountryShort == "JP") {
			t.Errorf("unexpected classification: %+v", c.node)
		}
	}
}

func TestResidentialFallbackWhenDNSIsUnavailable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	nodes := make([]VpnGateNodeJSON, 64)
	nodes[63].Operator = "home broadband"
	enrichVpnGateNodes(ctx, nodes, net.DefaultResolver)
	if !nodes[63].IsResidential || nodes[0].IsResidential {
		t.Fatal("incorrect operator fallback")
	}
}

func TestStoppingTunnelDoesNotAbortStartupRefresh(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	scanMu.Lock()
	previous := scanCancel
	scanCancel = cancel
	scanMu.Unlock()
	defer func() {
		cancel()
		scanMu.Lock()
		scanCancel = previous
		scanMu.Unlock()
	}()

	// The Android service stops the old tunnel before waiting for a fresh node.
	var engine VpnEngine
	if err := engine.Stop(); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatal("tunnel cleanup aborted the startup refresh")
	}
	CancelWarpScan(0)
	if ctx.Err() == nil {
		t.Fatal("explicit scan cancellation did not stop the refresh")
	}
}
