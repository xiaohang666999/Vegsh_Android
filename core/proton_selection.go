package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	protonRegionSamples = 2
	protonRegionWorkers = 12
	protonSampleTimeout = 1100 * time.Millisecond
	protonRegionBudget  = 2500 * time.Millisecond
	protonLoadMaxAge    = 2 * time.Minute
)

func (req ChainProtonRequest) autoRegion() bool {
	// A server chosen from the All tab has no country filter but IS pinned.
	return !req.ServerPinned && strings.TrimSpace(req.ExitCountry) == ""
}

func (req ChainProtonRequest) refreshLoads(now int64) bool {
	return req.autoRegion() && (req.ServersFetchedAt <= now-int64(protonLoadMaxAge/time.Second) || req.ServersFetchedAt > now)
}

// A trial keeps the index into the unranked candidate list. Never reorder the
// list returned to Android's cache or save a measured region as a user pin.
type protonTrial struct {
	node        ProtonServerNode
	sourceIndex int
	regionRTTMs int64 // zero means no valid sample, never a zero-latency result
}

type protonRegionProbe func(context.Context, ProtonServerNode) int64

// Prepare the ENTIRE list before applying the five-attempt limit. A busy
// region can be much closer over WARP than the five least-loaded nodes.
func rankProtonTrials(ctx context.Context, req ChainProtonRequest, candidates []ProtonServerNode, probe protonRegionProbe) []protonTrial {
	trials := make([]protonTrial, len(candidates))
	for i, node := range candidates {
		node.ExitCountry = strings.ToUpper(strings.TrimSpace(node.ExitCountry))
		trials[i] = protonTrial{node: node, sourceIndex: i}
	}
	if req.ServerPinned {
		return trials // the explicit node is first, followed by its existing backups
	}
	// Also applies to freshly fetched lists, which can be ordered by API score.
	sort.SliceStable(trials, func(i, j int) bool {
		a, b := trials[i].node, trials[j].node
		if a.Load != b.Load {
			return a.Load < b.Load
		}
		if a.Score != b.Score {
			return a.Score < b.Score
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.EntryIP < b.EntryIP
	})
	if !req.autoRegion() || probe == nil || len(trials) < 2 {
		return trials
	}

	rtts := measureProtonRegions(ctx, trials, probe)
	if len(rtts) == 0 {
		return trials // probes unavailable: retain load order and verify actual tunnels
	}
	for i := range trials {
		trials[i].regionRTTMs = rtts[trials[i].node.ExitCountry]
	}
	// Every node inherits its region's RTT. Stable sorting keeps the lowest
	// load first within that region, even when another gateway replied faster.
	sort.SliceStable(trials, func(i, j int) bool {
		a, b := trials[i].regionRTTMs, trials[j].regionRTTMs
		return a > 0 && (b == 0 || a < b)
	})
	return trials
}

func measureProtonRegions(parent context.Context, trials []protonTrial, probe protonRegionProbe) map[string]int64 {
	// Cover each region once before sampling a second distinct gateway.
	var rounds [protonRegionSamples][]int
	counts := make(map[string]int)
	seen := make(map[string]bool)
	for i, trial := range trials {
		code, ip := trial.node.ExitCountry, strings.TrimSpace(trial.node.EntryIP)
		round := counts[code]
		if code == "" || ip == "" || round >= len(rounds) || seen[ip] {
			continue
		}
		seen[ip] = true
		counts[code]++
		rounds[round] = append(rounds[round], i)
	}
	if len(counts) < 2 || parent.Err() != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, protonRegionBudget)
	defer cancel()
	jobs := make(chan int, len(trials))
	for _, round := range rounds {
		for _, i := range round {
			jobs <- i
		}
	}
	close(jobs)

	// Each index has a single writer; reduce the samples after joining workers.
	samples := make([]int64, len(trials))
	var workers sync.WaitGroup
	for range min(protonRegionWorkers, len(jobs)) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				one, stop := context.WithTimeout(ctx, protonSampleTimeout)
				ms := probe(one, trials[i].node)
				if one.Err() == nil && ms > 0 {
					samples[i] = ms
				}
				stop()
			}
		})
	}
	workers.Wait()
	best := make(map[string]int64)
	for i, ms := range samples {
		code := trials[i].node.ExitCountry
		if ms > 0 && (best[code] == 0 || ms < best[code]) {
			best[code] = ms
		}
	}
	return best
}

// Measure one round trip to the actual Proton WireGuard endpoint, not a TCP
// port guessed to be open, a local ping or the RTT to the WARP entry. Both
// WG/AWG and MASQUE provide this same first-hop netstack. No direct fallback.
func newProtonRegionProbe(warpNet *netstack.Net, privateKey string) protonRegionProbe {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKey))
	if warpNet == nil || err != nil || len(raw) != 32 {
		return nil
	}
	priv := [32]byte(raw)
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	var checker device.CookieChecker
	checker.Init(pub)
	return func(ctx context.Context, node ProtonServerNode) int64 {
		ip, err := netip.ParseAddr(strings.TrimSpace(node.EntryIP))
		if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || node.Port > 65535 {
			return 0
		}
		port := node.Port
		if port <= 0 {
			port = protonDefaultWGPort
		}
		peer, err := base64.StdEncoding.DecodeString(strings.TrimSpace(node.X25519PublicKey))
		if err != nil || len(peer) != 32 {
			return 0
		}
		packet, sender, err := buildWireGuardHandshakeInitiation(priv, [32]byte(peer), nil)
		if err != nil {
			return 0
		}
		target := netip.AddrPortFrom(ip, uint16(port))
		c, err := warpNet.DialContext(ctx, "udp", target.String())
		if err != nil {
			return 0
		}
		defer c.Close()
		deadline, ok := ctx.Deadline()
		if !ok || c.SetDeadline(deadline) != nil {
			return 0
		}
		// A UDP Read won't unblock on context cancellation by itself.
		stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })
		defer stop()
		start := time.Now()
		if _, err = c.Write(packet); err != nil {
			return 0
		}
		var reply [device.MessageResponseSize + 1]byte
		n, err := c.Read(reply[:])
		elapsed := time.Since(start)
		if err != nil || ctx.Err() != nil || n != device.MessageResponseSize ||
			binary.LittleEndian.Uint32(reply[:4]) != device.MessageResponseType ||
			binary.LittleEndian.Uint32(reply[8:12]) != sender || !checker.CheckMAC1(reply[:n]) {
			return 0
		}
		// This is a routing hint only. The selected node still has to pass
		// a full WireGuard handshake and any configured HTTP check.
		return max(1, elapsed.Milliseconds())
	}
}
