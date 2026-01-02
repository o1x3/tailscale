// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/health"
	"tailscale.com/ipn/ipnlocal/mullvad"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// customMullvadState holds the state for the custom Mullvad integration.
type customMullvadState struct {
	mu sync.Mutex

	// client is the Mullvad API client
	client *mullvad.Client

	// peers are the injected Mullvad servers as tailcfg.Node entries
	peers []*tailcfg.Node

	// privateKey is the dedicated WireGuard key for Mullvad
	privateKey key.NodePrivate

	// deviceInfo contains the registered device info from Mullvad
	deviceInfo *mullvad.DeviceInfo

	// lastRefresh is when the server list was last refreshed
	lastRefresh time.Time

	// accountStatus contains the last known account status
	accountStatus *mullvad.AccountStatus
}

// configureCustomMullvadLocked sets up personal Mullvad account integration.
// Must be called with b.mu held.
func (b *LocalBackend) configureCustomMullvadLocked(ctx context.Context, accountNumber string) error {
	if !mullvad.CustomMullvadEnabled() {
		return mullvad.ErrNotEnabled
	}

	// If account number is empty, clear the configuration
	if accountNumber == "" {
		b.clearCustomMullvadLocked()
		return nil
	}

	// Get or initialize custom mullvad state
	state := b.getOrCreateCustomMullvadStateLocked()

	// Check if we need to create a new client
	if state.client == nil || state.client.AccountNumber() != accountNumber {
		client, err := mullvad.NewClient(accountNumber, b.logf)
		if err != nil {
			return fmt.Errorf("creating Mullvad client: %w", err)
		}
		state.client = client
	}

	// Authenticate with Mullvad
	if err := state.client.Authenticate(ctx); err != nil {
		b.setCustomMullvadAuthFailedWarning(err)
		return fmt.Errorf("authenticating with Mullvad: %w", err)
	}

	// Clear any previous auth failure warning
	b.clearCustomMullvadAuthFailedWarning()

	// Check account status
	status, err := state.client.GetAccountStatus(ctx)
	if err != nil {
		b.setCustomMullvadAuthFailedWarning(err)
		return fmt.Errorf("checking account status: %w", err)
	}
	state.accountStatus = status

	if status.IsExpired {
		b.setCustomMullvadExpiredWarning(status)
		return mullvad.ErrAccountExpired
	}

	// Update health warnings based on account status
	b.updateCustomMullvadHealthWarningsLocked(status)

	// Ensure we have a dedicated WireGuard key for Mullvad
	if err := b.ensureCustomMullvadKeyLocked(ctx, state); err != nil {
		return fmt.Errorf("ensuring Mullvad key: %w", err)
	}

	// Fetch server list
	servers, err := state.client.GetServers(ctx)
	if err != nil {
		return fmt.Errorf("fetching Mullvad servers: %w", err)
	}

	// Convert servers to tailcfg.Node entries
	peers := make([]*tailcfg.Node, 0, len(servers))
	for _, server := range servers {
		if !server.Active {
			continue
		}
		node := b.customMullvadServerToNode(server, state.deviceInfo)
		peers = append(peers, node)
	}

	state.peers = peers
	state.lastRefresh = time.Now()

	b.logf("mullvad: configured %d exit nodes from personal account", len(peers))
	return nil
}

// getOrCreateCustomMullvadStateLocked returns the custom Mullvad state,
// creating it if necessary. Must be called with b.mu held.
func (b *LocalBackend) getOrCreateCustomMullvadStateLocked() *customMullvadState {
	if b.customMullvadState == nil {
		b.customMullvadState = &customMullvadState{}
	}
	return b.customMullvadState
}

// clearCustomMullvadLocked removes the custom Mullvad configuration.
// Must be called with b.mu held.
func (b *LocalBackend) clearCustomMullvadLocked() {
	if b.customMullvadState == nil {
		return
	}

	// Clear health warnings
	b.clearCustomMullvadWarnings()

	b.customMullvadState = nil
	b.logf("mullvad: cleared custom Mullvad configuration")
}

// ensureCustomMullvadKeyLocked ensures we have a dedicated WireGuard key for Mullvad.
// Must be called with b.mu held.
func (b *LocalBackend) ensureCustomMullvadKeyLocked(ctx context.Context, state *customMullvadState) error {
	// Check if we already have a key in storage
	existingKey, existingDeviceID, err := b.loadCustomMullvadKeyLocked()
	if err == nil && !existingKey.IsZero() {
		state.privateKey = existingKey
		// Try to register/find the existing key
		deviceInfo, err := state.client.RegisterDevice(ctx, existingKey.Public())
		if err != nil {
			return fmt.Errorf("registering existing key with Mullvad: %w", err)
		}
		state.deviceInfo = deviceInfo

		// Update storage with device ID if changed
		if existingDeviceID != deviceInfo.ID {
			if err := b.saveCustomMullvadKeyLocked(existingKey, deviceInfo.ID); err != nil {
				b.logf("mullvad: warning: failed to update device ID: %v", err)
			}
		}
		return nil
	}

	// Generate a new key
	newKey := key.NewNode()
	state.privateKey = newKey

	// Register with Mullvad
	deviceInfo, err := state.client.RegisterDevice(ctx, newKey.Public())
	if err != nil {
		return fmt.Errorf("registering new key with Mullvad: %w", err)
	}
	state.deviceInfo = deviceInfo

	// Save the key to storage
	if err := b.saveCustomMullvadKeyLocked(newKey, deviceInfo.ID); err != nil {
		return fmt.Errorf("saving Mullvad key: %w", err)
	}

	b.logf("mullvad: generated and registered new WireGuard key")
	return nil
}

// mullvadKeyStateKey is the state key for storing the custom Mullvad WireGuard key.
const mullvadKeyStateKey = "custom-mullvad-key"

// mullvadDeviceIDStateKey is the state key for storing the custom Mullvad device ID.
const mullvadDeviceIDStateKey = "custom-mullvad-device-id"

// saveCustomMullvadKeyLocked saves the Mullvad key to storage.
// Must be called with b.mu held.
func (b *LocalBackend) saveCustomMullvadKeyLocked(k key.NodePrivate, deviceID string) error {
	// Save the key as marshaled text
	keyData, err := k.MarshalText()
	if err != nil {
		return fmt.Errorf("marshaling key: %w", err)
	}
	if err := b.pm.WriteState(mullvadKeyStateKey, keyData); err != nil {
		return fmt.Errorf("writing key: %w", err)
	}
	if err := b.pm.WriteState(mullvadDeviceIDStateKey, []byte(deviceID)); err != nil {
		return fmt.Errorf("writing device ID: %w", err)
	}
	return nil
}

// loadCustomMullvadKeyLocked loads the Mullvad key from storage.
// Must be called with b.mu held.
func (b *LocalBackend) loadCustomMullvadKeyLocked() (key.NodePrivate, string, error) {
	keyData, err := b.pm.ReadState(mullvadKeyStateKey)
	if err != nil {
		return key.NodePrivate{}, "", err
	}
	var k key.NodePrivate
	if err := k.UnmarshalText(keyData); err != nil {
		return key.NodePrivate{}, "", fmt.Errorf("unmarshaling key: %w", err)
	}

	deviceID, err := b.pm.ReadState(mullvadDeviceIDStateKey)
	if err != nil {
		return key.NodePrivate{}, "", err
	}

	return k, string(deviceID), nil
}

// customMullvadServerToNode converts a Mullvad server to a tailcfg.Node.
func (b *LocalBackend) customMullvadServerToNode(server mullvad.Server, deviceInfo *mullvad.DeviceInfo) *tailcfg.Node {
	// Generate a stable node ID from the hostname
	h := sha256.Sum256([]byte("custom-mullvad-" + server.Hostname))
	nodeID := tailcfg.NodeID(binary.BigEndian.Uint64(h[:8]))

	endpoints := make([]netip.AddrPort, 0, 2)
	if server.IPv4.IsValid() {
		endpoints = append(endpoints, netip.AddrPortFrom(server.IPv4, server.Port))
	}
	if server.IPv6.IsValid() {
		endpoints = append(endpoints, netip.AddrPortFrom(server.IPv6, server.Port))
	}

	// Node addresses come from Mullvad device info
	addresses := make([]netip.Prefix, 0, 2)
	if deviceInfo != nil {
		if deviceInfo.IPv4Address.IsValid() {
			addresses = append(addresses, netip.PrefixFrom(deviceInfo.IPv4Address, 32))
		}
		if deviceInfo.IPv6Address.IsValid() {
			addresses = append(addresses, netip.PrefixFrom(deviceInfo.IPv6Address, 128))
		}
	}

	// AllowedIPs for exit node: 0.0.0.0/0 and ::/0
	allowedIPs := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}

	// Mullvad DNS servers
	dnsResolvers := []*dnstype.Resolver{
		{Addr: "10.64.0.1"}, // Mullvad internal DNS
	}

	return &tailcfg.Node{
		ID:       nodeID,
		StableID: tailcfg.StableNodeID("custom-mullvad-" + server.Hostname),
		Name:     server.Hostname + ".mullvad.custom.",

		Key:             server.PublicKey,
		IsWireGuardOnly: true,

		Endpoints:  endpoints,
		AllowedIPs: allowedIPs,
		Addresses:  addresses,

		Hostinfo: (&tailcfg.Hostinfo{
			Location: &tailcfg.Location{
				Country:     server.CountryName,
				CountryCode: strings.ToUpper(server.CountryCode),
				City:        server.CityName,
				CityCode:    strings.ToUpper(server.CityCode),
				Priority:    50, // Lower than Tailscale-managed Mullvad
			},
		}).View(),

		ExitNodeDNSResolvers: dnsResolvers,

		CapMap: tailcfg.NodeCapMap{
			tailcfg.NodeAttrSuggestExitNode: nil,
			tailcfg.NodeAttrCustomMullvad:   nil,
		},
	}
}

// getCustomMullvadPeers returns the custom Mullvad peers as NodeViews.
// Thread-safe.
func (b *LocalBackend) getCustomMullvadPeers() []tailcfg.NodeView {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.customMullvadState == nil || len(b.customMullvadState.peers) == 0 {
		return nil
	}

	peers := make([]tailcfg.NodeView, len(b.customMullvadState.peers))
	for i, p := range b.customMullvadState.peers {
		peers[i] = p.View()
	}
	return peers
}

// isCustomMullvadNode reports whether the node is a custom Mullvad node.
func isCustomMullvadNode(node tailcfg.NodeView) bool {
	if !node.Valid() {
		return false
	}
	return node.CapMap().Contains(tailcfg.NodeAttrCustomMullvad)
}

// isCustomMullvadNodeByStableID reports whether the StableNodeID is a custom Mullvad node.
func isCustomMullvadNodeByStableID(id tailcfg.StableNodeID) bool {
	return strings.HasPrefix(string(id), "custom-mullvad-")
}

// Health warning helpers

func (b *LocalBackend) updateCustomMullvadHealthWarningsLocked(status *mullvad.AccountStatus) {
	if status == nil {
		return
	}

	// Clear existing warnings first
	b.clearCustomMullvadWarnings()

	if status.IsExpired {
		b.setCustomMullvadExpiredWarning(status)
	} else if status.DaysLeft <= 7 {
		b.setCustomMullvadExpiringWarning(status)
	}
}

func (b *LocalBackend) setCustomMullvadExpiringWarning(status *mullvad.AccountStatus) {
	b.health.SetUnhealthy(health.CustomMullvadExpiringWarnable, health.Args{
		health.ArgDaysRemaining: strconv.Itoa(status.DaysLeft),
	})
}

func (b *LocalBackend) setCustomMullvadExpiredWarning(status *mullvad.AccountStatus) {
	b.health.SetUnhealthy(health.CustomMullvadExpiredWarnable, health.Args{
		health.ArgExpiryDate: status.Expiry.Format("2006-01-02"),
	})
}

func (b *LocalBackend) setCustomMullvadAuthFailedWarning(err error) {
	b.health.SetUnhealthy(health.CustomMullvadAuthFailedWarnable, health.Args{
		health.ArgError: err.Error(),
	})
}

func (b *LocalBackend) clearCustomMullvadAuthFailedWarning() {
	b.health.SetHealthy(health.CustomMullvadAuthFailedWarnable)
}

func (b *LocalBackend) clearCustomMullvadWarnings() {
	b.health.SetHealthy(health.CustomMullvadExpiringWarnable)
	b.health.SetHealthy(health.CustomMullvadExpiredWarnable)
	b.health.SetHealthy(health.CustomMullvadAuthFailedWarnable)
}

// refreshCustomMullvadLocked re-fetches the Mullvad server list.
// Must be called with b.mu held.
func (b *LocalBackend) refreshCustomMullvadLocked(ctx context.Context) error {
	if b.customMullvadState == nil || b.customMullvadState.client == nil {
		return nil
	}

	state := b.customMullvadState

	// Check account status
	status, err := state.client.GetAccountStatus(ctx)
	if err != nil {
		b.setCustomMullvadAuthFailedWarning(err)
		return fmt.Errorf("checking account status: %w", err)
	}
	state.accountStatus = status
	b.clearCustomMullvadAuthFailedWarning()

	// Update health warnings
	b.updateCustomMullvadHealthWarningsLocked(status)

	if status.IsExpired {
		return mullvad.ErrAccountExpired
	}

	// Fetch updated server list
	servers, err := state.client.GetServers(ctx)
	if err != nil {
		return fmt.Errorf("fetching Mullvad servers: %w", err)
	}

	// Convert servers to tailcfg.Node entries
	peers := make([]*tailcfg.Node, 0, len(servers))
	for _, server := range servers {
		if !server.Active {
			continue
		}
		node := b.customMullvadServerToNode(server, state.deviceInfo)
		peers = append(peers, node)
	}

	state.peers = peers
	state.lastRefresh = time.Now()

	b.logf("mullvad: refreshed server list, %d exit nodes available", len(peers))
	return nil
}

// CustomMullvadStatus returns information about the custom Mullvad configuration.
type CustomMullvadStatus struct {
	Configured    bool
	AccountExpiry time.Time
	DaysRemaining int
	ServerCount   int
	DeviceIPv4    netip.Addr
	DeviceIPv6    netip.Addr
	LastRefresh   time.Time
}

// GetCustomMullvadStatus returns the current custom Mullvad status.
// Thread-safe.
func (b *LocalBackend) GetCustomMullvadStatus() CustomMullvadStatus {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.customMullvadState == nil || b.customMullvadState.client == nil {
		return CustomMullvadStatus{}
	}

	state := b.customMullvadState
	status := CustomMullvadStatus{
		Configured:  true,
		ServerCount: len(state.peers),
		LastRefresh: state.lastRefresh,
	}

	if state.accountStatus != nil {
		status.AccountExpiry = state.accountStatus.Expiry
		status.DaysRemaining = state.accountStatus.DaysLeft
	}

	if state.deviceInfo != nil {
		status.DeviceIPv4 = state.deviceInfo.IPv4Address
		status.DeviceIPv6 = state.deviceInfo.IPv6Address
	}

	return status
}

// injectCustomMullvadPeers adds custom Mullvad peers to the peer list.
// This is used during netmap processing.
func injectCustomMullvadPeers(peers []tailcfg.NodeView, customPeers []tailcfg.NodeView) []tailcfg.NodeView {
	if len(customPeers) == 0 {
		return peers
	}
	result := make([]tailcfg.NodeView, 0, len(peers)+len(customPeers))
	result = append(result, peers...)
	result = append(result, customPeers...)
	return result
}

// filterCustomMullvadPeers returns only the custom Mullvad peers from a peer list.
func filterCustomMullvadPeers(peers views.Slice[tailcfg.NodeView]) []tailcfg.NodeView {
	var result []tailcfg.NodeView
	for i := range peers.Len() {
		if isCustomMullvadNode(peers.At(i)) {
			result = append(result, peers.At(i))
		}
	}
	return result
}

// ConfigureCustomMullvad configures the custom Mullvad account.
// This is the public method called by the local API.
func (b *LocalBackend) ConfigureCustomMullvad(ctx context.Context, accountNumber string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.configureCustomMullvadLocked(ctx, accountNumber)
}

// RefreshCustomMullvad refreshes the custom Mullvad configuration.
// This is the public method called by the local API.
func (b *LocalBackend) RefreshCustomMullvad(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.refreshCustomMullvadLocked(ctx)
}
