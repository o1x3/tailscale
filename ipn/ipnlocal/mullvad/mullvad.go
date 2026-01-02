// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Package mullvad provides a client for the Mullvad VPN API,
// enabling "Bring Your Own Mullvad Account" functionality.
package mullvad

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"go4.org/mem"
	"tailscale.com/envknob"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// CustomMullvadEnabled reports whether custom Mullvad account support is enabled.
func CustomMullvadEnabled() bool {
	return envknob.Bool("TS_ENABLE_CUSTOM_MULLVAD")
}

const (
	// defaultAPIBase is the base URL for the Mullvad API.
	defaultAPIBase = "https://api.mullvad.net"

	// defaultWireGuardPort is the default WireGuard port for Mullvad servers.
	defaultWireGuardPort = 51820

	// serverCacheExpiry is how long to cache the server list.
	serverCacheExpiry = 6 * time.Hour

	// tokenRefreshMargin is how long before expiry to refresh the token.
	tokenRefreshMargin = 5 * time.Minute
)

var (
	// ErrAccountExpired is returned when the Mullvad account has expired.
	ErrAccountExpired = errors.New("mullvad account has expired")

	// ErrInvalidAccount is returned when the account number is invalid.
	ErrInvalidAccount = errors.New("invalid mullvad account number")

	// ErrDeviceLimitReached is returned when the device limit is reached.
	ErrDeviceLimitReached = errors.New("mullvad device limit reached")

	// ErrNotEnabled is returned when custom Mullvad support is not enabled.
	ErrNotEnabled = errors.New("custom mullvad support not enabled")
)

// Server represents a Mullvad WireGuard server.
type Server struct {
	Hostname     string         // "us-nyc-wg-001"
	IPv4         netip.Addr     // Server's IPv4 address
	IPv6         netip.Addr     // Server's IPv6 address
	PublicKey    key.NodePublic // Server's WireGuard public key
	Port         uint16         // WireGuard port (usually 51820)
	CountryCode  string         // ISO 3166-1 alpha-2 ("us")
	CountryName  string         // "USA"
	CityCode     string         // "nyc"
	CityName     string         // "New York City"
	MultihopPort uint16         // Port for multi-hop setups
	Active       bool           // Whether the server is currently active
	Owned        bool           // Whether Mullvad owns this server
}

// AccountStatus contains account information.
type AccountStatus struct {
	Expiry    time.Time
	DaysLeft  int
	IsExpired bool
}

// DeviceInfo represents a registered device.
type DeviceInfo struct {
	ID          string
	PublicKey   key.NodePublic
	IPv4Address netip.Addr
	IPv6Address netip.Addr
	Created     time.Time
}

// Client handles communication with the Mullvad API.
type Client struct {
	httpClient *http.Client
	logf       logger.Logf
	apiBase    string

	mu          sync.Mutex
	accountNum  string
	accessToken string
	tokenExpiry time.Time
	deviceID    string
	deviceInfo  *DeviceInfo

	// Cached data
	servers        []Server
	serversFetched time.Time
}

// NewClient creates a new Mullvad API client.
func NewClient(accountNumber string, logf logger.Logf) (*Client, error) {
	if !CustomMullvadEnabled() {
		return nil, ErrNotEnabled
	}
	if !isValidAccountNumber(accountNumber) {
		return nil, ErrInvalidAccount
	}
	return &Client{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		logf:       logf,
		apiBase:    defaultAPIBase,
		accountNum: accountNumber,
	}, nil
}

// isValidAccountNumber checks if the account number is valid (16 digits).
func isValidAccountNumber(num string) bool {
	if len(num) != 16 {
		return false
	}
	for _, c := range num {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// tokenResponse represents the response from the token endpoint.
type tokenResponse struct {
	AccessToken string    `json:"access_token"`
	Expiry      time.Time `json:"expiry"`
}

// Authenticate obtains an access token from Mullvad.
func (c *Client) Authenticate(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Check if we have a valid token
	if c.accessToken != "" && time.Now().Add(tokenRefreshMargin).Before(c.tokenExpiry) {
		return nil
	}

	reqBody := fmt.Sprintf(`{"account_number":"%s"}`, c.accountNum)
	req, err := http.NewRequestWithContext(ctx, "POST", c.apiBase+"/auth/v1/token", strings.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("creating auth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("auth request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound {
		return ErrInvalidAccount
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("auth failed with status %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return fmt.Errorf("decoding auth response: %w", err)
	}

	c.accessToken = tokenResp.AccessToken
	c.tokenExpiry = tokenResp.Expiry
	c.logf("mullvad: authenticated, token expires at %v", c.tokenExpiry)
	return nil
}

// accountResponse represents the response from the account endpoint.
type accountResponse struct {
	Account struct {
		Expiry time.Time `json:"expiry"`
	} `json:"account"`
}

// GetAccountStatus checks account expiry.
func (c *Client) GetAccountStatus(ctx context.Context) (*AccountStatus, error) {
	// First try the public API endpoint that doesn't require auth
	req, err := http.NewRequestWithContext(ctx, "GET", c.apiBase+"/www/accounts/"+c.accountNum+"/", nil)
	if err != nil {
		return nil, fmt.Errorf("creating account status request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("account status request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrInvalidAccount
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("account status failed with status %d: %s", resp.StatusCode, string(body))
	}

	var accResp accountResponse
	if err := json.NewDecoder(resp.Body).Decode(&accResp); err != nil {
		return nil, fmt.Errorf("decoding account response: %w", err)
	}

	expiry := accResp.Account.Expiry
	now := time.Now()
	daysLeft := int(expiry.Sub(now).Hours() / 24)
	if daysLeft < 0 {
		daysLeft = 0
	}

	return &AccountStatus{
		Expiry:    expiry,
		DaysLeft:  daysLeft,
		IsExpired: now.After(expiry),
	}, nil
}

// deviceResponse represents a device from the API.
type deviceResponse struct {
	ID          string `json:"id"`
	Pubkey      string `json:"pubkey"`
	IPv4Address string `json:"ipv4_address"`
	IPv6Address string `json:"ipv6_address"`
	Created     string `json:"created"`
}

// RegisterDevice registers a WireGuard public key with Mullvad.
func (c *Client) RegisterDevice(ctx context.Context, pubkey key.NodePublic) (*DeviceInfo, error) {
	if err := c.Authenticate(ctx); err != nil {
		return nil, fmt.Errorf("authentication failed: %w", err)
	}

	c.mu.Lock()
	token := c.accessToken
	c.mu.Unlock()

	// Encode the public key as base64
	pubkeyBytes := pubkey.Raw32()
	pubkeyB64 := base64.StdEncoding.EncodeToString(pubkeyBytes[:])

	reqBody := fmt.Sprintf(`{"pubkey":"%s","hijack_dns":false}`, pubkeyB64)
	req, err := http.NewRequestWithContext(ctx, "POST", c.apiBase+"/accounts/v1/devices", strings.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("creating register request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("register request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		// Device already registered, try to find it
		return c.findExistingDevice(ctx, pubkey)
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, ErrDeviceLimitReached
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("register failed with status %d: %s", resp.StatusCode, string(body))
	}

	var devResp deviceResponse
	if err := json.NewDecoder(resp.Body).Decode(&devResp); err != nil {
		return nil, fmt.Errorf("decoding register response: %w", err)
	}

	info, err := parseDeviceResponse(&devResp)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.deviceID = info.ID
	c.deviceInfo = info
	c.mu.Unlock()

	c.logf("mullvad: registered device %s with IPv4 %v", info.ID, info.IPv4Address)
	return info, nil
}

func parseDeviceResponse(resp *deviceResponse) (*DeviceInfo, error) {
	// Parse public key
	pubkeyBytes, err := base64.StdEncoding.DecodeString(resp.Pubkey)
	if err != nil {
		return nil, fmt.Errorf("decoding pubkey: %w", err)
	}
	if len(pubkeyBytes) != 32 {
		return nil, fmt.Errorf("invalid pubkey length: %d", len(pubkeyBytes))
	}
	pubkey := key.NodePublicFromRaw32(mem.B(pubkeyBytes))

	// Parse IPv4 address (strip the /32 suffix if present)
	ipv4Str := strings.TrimSuffix(resp.IPv4Address, "/32")
	ipv4, err := netip.ParseAddr(ipv4Str)
	if err != nil {
		return nil, fmt.Errorf("parsing IPv4: %w", err)
	}

	// Parse IPv6 address (strip the /128 suffix if present)
	ipv6Str := strings.TrimSuffix(resp.IPv6Address, "/128")
	ipv6, err := netip.ParseAddr(ipv6Str)
	if err != nil {
		return nil, fmt.Errorf("parsing IPv6: %w", err)
	}

	return &DeviceInfo{
		ID:          resp.ID,
		PublicKey:   pubkey,
		IPv4Address: ipv4,
		IPv6Address: ipv6,
	}, nil
}

// findExistingDevice finds a device by its public key.
func (c *Client) findExistingDevice(ctx context.Context, pubkey key.NodePublic) (*DeviceInfo, error) {
	devices, err := c.ListDevices(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing devices: %w", err)
	}

	pubkeyBytes := pubkey.Raw32()
	pubkeyB64 := base64.StdEncoding.EncodeToString(pubkeyBytes[:])

	for _, dev := range devices {
		devKeyBytes := dev.PublicKey.Raw32()
		devKeyB64 := base64.StdEncoding.EncodeToString(devKeyBytes[:])
		if devKeyB64 == pubkeyB64 {
			c.mu.Lock()
			c.deviceID = dev.ID
			c.deviceInfo = dev
			c.mu.Unlock()
			return dev, nil
		}
	}

	return nil, fmt.Errorf("device with key not found")
}

// ListDevices returns all devices registered to the account.
func (c *Client) ListDevices(ctx context.Context) ([]*DeviceInfo, error) {
	if err := c.Authenticate(ctx); err != nil {
		return nil, fmt.Errorf("authentication failed: %w", err)
	}

	c.mu.Lock()
	token := c.accessToken
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, "GET", c.apiBase+"/accounts/v1/devices", nil)
	if err != nil {
		return nil, fmt.Errorf("creating list devices request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list devices request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("list devices failed with status %d: %s", resp.StatusCode, string(body))
	}

	var devicesResp []deviceResponse
	if err := json.NewDecoder(resp.Body).Decode(&devicesResp); err != nil {
		return nil, fmt.Errorf("decoding devices response: %w", err)
	}

	devices := make([]*DeviceInfo, 0, len(devicesResp))
	for _, d := range devicesResp {
		info, err := parseDeviceResponse(&d)
		if err != nil {
			c.logf("mullvad: skipping device %s: %v", d.ID, err)
			continue
		}
		devices = append(devices, info)
	}

	return devices, nil
}

// serverResponse represents a server from the relay list.
type serverResponse struct {
	Hostname       string   `json:"hostname"`
	CountryCode    string   `json:"country_code"`
	CountryName    string   `json:"country_name"`
	CityCode       string   `json:"city_code"`
	CityName       string   `json:"city_name"`
	Active         bool     `json:"active"`
	Owned          bool     `json:"owned"`
	Provider       string   `json:"provider"`
	IPv4AddrIn     string   `json:"ipv4_addr_in"`
	IPv6AddrIn     string   `json:"ipv6_addr_in"`
	PublicKey      string   `json:"public_key"`
	MultihopPort   int      `json:"multihop_port"`
	SOCKSName      string   `json:"socks_name"`
	SOCKSPort      int      `json:"socks_port"`
	Type           string   `json:"type"`
	StatusMessages []string `json:"status_messages"`
	Latitude       float64  `json:"latitude"`
	Longitude      float64  `json:"longitude"`
}

// relayListResponse represents the full relay list response.
type relayListResponse struct {
	Countries []struct {
		Name   string `json:"name"`
		Code   string `json:"code"`
		Cities []struct {
			Name      string           `json:"name"`
			Code      string           `json:"code"`
			Latitude  float64          `json:"latitude"`
			Longitude float64          `json:"longitude"`
			Relays    []serverResponse `json:"relays"`
		} `json:"cities"`
	} `json:"countries"`
}

// GetServers fetches the list of available Mullvad WireGuard servers.
func (c *Client) GetServers(ctx context.Context) ([]Server, error) {
	c.mu.Lock()
	// Check cache
	if len(c.servers) > 0 && time.Since(c.serversFetched) < serverCacheExpiry {
		servers := c.servers
		c.mu.Unlock()
		return servers, nil
	}
	c.mu.Unlock()

	// Fetch the relay list
	req, err := http.NewRequestWithContext(ctx, "GET", c.apiBase+"/www/relays/wireguard/", nil)
	if err != nil {
		return nil, fmt.Errorf("creating servers request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("servers request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("servers request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var relaysResp []serverResponse
	if err := json.NewDecoder(resp.Body).Decode(&relaysResp); err != nil {
		return nil, fmt.Errorf("decoding servers response: %w", err)
	}

	servers := make([]Server, 0, len(relaysResp))
	for _, r := range relaysResp {
		if r.Type != "wireguard" {
			continue
		}

		// Parse IPv4
		ipv4, err := netip.ParseAddr(r.IPv4AddrIn)
		if err != nil {
			c.logf("mullvad: skipping server %s: invalid IPv4: %v", r.Hostname, err)
			continue
		}

		// Parse IPv6
		var ipv6 netip.Addr
		if r.IPv6AddrIn != "" {
			ipv6, err = netip.ParseAddr(r.IPv6AddrIn)
			if err != nil {
				c.logf("mullvad: server %s has invalid IPv6: %v", r.Hostname, err)
				// Don't skip, IPv6 is optional
			}
		}

		// Parse public key
		pubkeyBytes, err := base64.StdEncoding.DecodeString(r.PublicKey)
		if err != nil {
			c.logf("mullvad: skipping server %s: invalid pubkey: %v", r.Hostname, err)
			continue
		}
		if len(pubkeyBytes) != 32 {
			c.logf("mullvad: skipping server %s: wrong pubkey length", r.Hostname)
			continue
		}
		pubkey := key.NodePublicFromRaw32(mem.B(pubkeyBytes))

		servers = append(servers, Server{
			Hostname:     r.Hostname,
			IPv4:         ipv4,
			IPv6:         ipv6,
			PublicKey:    pubkey,
			Port:         defaultWireGuardPort,
			CountryCode:  strings.ToLower(r.CountryCode),
			CountryName:  r.CountryName,
			CityCode:     strings.ToLower(r.CityCode),
			CityName:     r.CityName,
			MultihopPort: uint16(r.MultihopPort),
			Active:       r.Active,
			Owned:        r.Owned,
		})
	}

	c.mu.Lock()
	c.servers = servers
	c.serversFetched = time.Now()
	c.mu.Unlock()

	c.logf("mullvad: fetched %d WireGuard servers", len(servers))
	return servers, nil
}

// GetDeviceInfo returns the current device info.
func (c *Client) GetDeviceInfo() *DeviceInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deviceInfo
}

// AccountNumber returns the account number.
func (c *Client) AccountNumber() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.accountNum
}

// MaskedAccountNumber returns the account number with middle digits masked.
func (c *Client) MaskedAccountNumber() string {
	c.mu.Lock()
	num := c.accountNum
	c.mu.Unlock()

	if len(num) != 16 {
		return "invalid"
	}
	return num[:4] + "********" + num[12:]
}

// RotateKey rotates the registered WireGuard key.
func (c *Client) RotateKey(ctx context.Context, newPubkey key.NodePublic) error {
	if err := c.Authenticate(ctx); err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	c.mu.Lock()
	token := c.accessToken
	deviceID := c.deviceID
	c.mu.Unlock()

	if deviceID == "" {
		return fmt.Errorf("no device registered")
	}

	pubkeyBytes := newPubkey.Raw32()
	pubkeyB64 := base64.StdEncoding.EncodeToString(pubkeyBytes[:])

	reqBody := fmt.Sprintf(`{"pubkey":"%s"}`, pubkeyB64)
	endpoint := fmt.Sprintf("%s/accounts/v1/devices/%s/pubkey", c.apiBase, url.PathEscape(deviceID))
	req, err := http.NewRequestWithContext(ctx, "PUT", endpoint, strings.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("creating rotate key request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("rotate key request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("rotate key failed with status %d: %s", resp.StatusCode, string(body))
	}

	c.logf("mullvad: rotated key for device %s", deviceID)
	return nil
}

// RemoveDevice removes the registered device.
func (c *Client) RemoveDevice(ctx context.Context) error {
	if err := c.Authenticate(ctx); err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}

	c.mu.Lock()
	token := c.accessToken
	deviceID := c.deviceID
	c.mu.Unlock()

	if deviceID == "" {
		return nil // Nothing to remove
	}

	endpoint := fmt.Sprintf("%s/accounts/v1/devices/%s", c.apiBase, url.PathEscape(deviceID))
	req, err := http.NewRequestWithContext(ctx, "DELETE", endpoint, nil)
	if err != nil {
		return fmt.Errorf("creating remove device request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("remove device request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("remove device failed with status %d: %s", resp.StatusCode, string(body))
	}

	c.mu.Lock()
	c.deviceID = ""
	c.deviceInfo = nil
	c.mu.Unlock()

	c.logf("mullvad: removed device")
	return nil
}

// VerifyConnection checks if traffic is routing through Mullvad.
func (c *Client) VerifyConnection(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://am.i.mullvad.net/connected", nil)
	if err != nil {
		return false, fmt.Errorf("creating verify request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("verify request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("reading verify response: %w", err)
	}

	return strings.Contains(string(body), "You are connected to Mullvad"), nil
}
