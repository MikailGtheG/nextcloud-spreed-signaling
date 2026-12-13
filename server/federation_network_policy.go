/**
 * Standalone signaling server for the Nextcloud Spreed app.
 * Copyright (C) 2026 contributors
 *
 * @license GNU AGPL version 3 or any later version
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/strukturag/nextcloud-spreed-signaling/v2/container"
)

// These ranges must never be contacted by untrusted federation requests
// unless explicitly permitted by the operator. IsGlobalUnicast alone is not
// sufficient to exclude all IANA special-purpose address ranges.
var federationBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

var errFederationAddressBlocked = errors.New("federation target address is not permitted")

// isAllowedFederationAddress returns true if the address is a public unicast
// address or explicitly contained in the operator-provided allowlist.
// Loopback, link-local (e.g. cloud metadata endpoints) and private ranges are
// only reachable if listed explicitly in "[federation] allowednetworks".
func isAllowedFederationAddress(ip net.IP, allowed *container.IPList) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	if allowed != nil && allowed.Contains(net.IP(address.AsSlice())) {
		return true
	}
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() ||
		address.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range federationBlockedPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

// newFederationNetDialer returns a dialer that validates the address of every
// connection attempt right before the socket connects. As the check runs on
// the already resolved address that is actually dialed, DNS rebinding between
// validation and connection is impossible, while Go's native resolver,
// "happy eyeballs" (parallel IPv4/IPv6) and timeouts are preserved.
func newFederationNetDialer(timeout time.Duration, allowed func() *container.IPList) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		ControlContext: func(ctx context.Context, network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !isAllowedFederationAddress(ip, allowed()) {
				return fmt.Errorf("%w: %s", errFederationAddressBlocked, host)
			}
			return nil
		},
	}
}
