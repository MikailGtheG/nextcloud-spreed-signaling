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
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/strukturag/nextcloud-spreed-signaling/v2/container"
	logtest "github.com/strukturag/nextcloud-spreed-signaling/v2/log/test"
)

func TestFederationEgressPolicy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"127.0.0.1", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},
		{"169.254.169.254", false},
		{"10.0.0.4", false},
		{"192.168.1.2", false},
		{"172.16.0.1", false},
		{"100.64.0.1", false},
		{"192.0.2.25", false},
		{"198.18.0.1", false},
		{"203.0.113.1", false},
		{"2001:db8::1", false},
		{"0.0.0.0", false},
		{"224.0.0.1", false},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			t.Parallel()
			if got := isAllowedFederationAddress(net.ParseIP(tc.ip), nil); got != tc.want {
				t.Fatalf("isAllowedFederationAddress(%s, nil) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}

	allowed, err := container.ParseIPList("10.0.5.0/24, 127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	explicit := []struct {
		ip   string
		want bool
	}{
		{"10.0.5.7", true},
		{"127.0.0.1", true},
		{"::ffff:127.0.0.1", true},
		{"10.0.6.7", false},
		{"169.254.169.254", false},
		{"0.0.0.0", false},
		{"8.8.8.8", true},
	}
	for _, tc := range explicit {
		if got := isAllowedFederationAddress(net.ParseIP(tc.ip), allowed); got != tc.want {
			t.Errorf("isAllowedFederationAddress(%s, %s) = %v, want %v", tc.ip, allowed, got, tc.want)
		}
	}
}

func TestFederationEgressDialPolicy(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback network unavailable: %v", err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(t.Context(), time.Second*5)
	defer cancel()

	denied := newFederationNetDialer(time.Second, func() *container.IPList { return nil })
	if conn, err := denied.DialContext(ctx, "tcp", listener.Addr().String()); err == nil {
		conn.Close()
		t.Fatal("loopback federation connection unexpectedly allowed")
	} else if !errors.Is(err, errFederationAddressBlocked) {
		t.Fatalf("expected blocked error, got %v", err)
	}

	// "localhost" is resolved by the dialer, the check must apply to the
	// resolved address as well.
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	if conn, err := denied.DialContext(ctx, "tcp", net.JoinHostPort("localhost", port)); err == nil {
		conn.Close()
		t.Fatal("loopback federation connection via hostname unexpectedly allowed")
	}

	allowed, err := container.ParseIPList("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	permitted := newFederationNetDialer(time.Second, func() *container.IPList { return allowed })
	conn, err := permitted.DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("explicitly permitted loopback dial failed: %v", err)
	}
	conn.Close()
}

func TestJanusEventPeerRestrictions(t *testing.T) {
	t.Parallel()
	allowed := container.DefaultAllowedIPs()
	cases := []struct {
		name, peer string
		forwarded  bool
		want       bool
	}{
		{"loopback", "127.0.0.1:19000", false, true},
		{"ipv6-loopback", "[::1]:19000", false, true},
		{"private-not-on-allowlist", "10.0.0.10:19000", false, false},
		{"public", "203.0.113.1:19000", false, false},
		{"forged-forwarder", "127.0.0.1:19000", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(http.MethodGet, "http://localhost/spreed", nil)
			r.RemoteAddr = tc.peer
			if tc.forwarded {
				r.Header.Set("X-Forwarded-For", "127.0.0.1")
			}
			if got := isAllowedJanusEventPeer(r, allowed); got != tc.want {
				t.Fatalf("Janus peer authorized = %v, want %v", got, tc.want)
			}
		})
	}
	private, err := container.ParseIPList("10.0.0.10/32")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://localhost/spreed", nil)
	r.RemoteAddr = "10.0.0.10:1234"
	if !isAllowedJanusEventPeer(r, private) {
		t.Fatal("explicit private Janus event sender address denied")
	}
}

func TestJanusSubprotocolRejectedBeforeUpgrade(t *testing.T) {
	t.Parallel()
	h := &Hub{logger: logtest.NewLoggerForTest(t)}
	h.janusEventsAllowedIPs.Store(container.DefaultAllowedIPs())

	for _, peer := range []string{"203.0.113.4:1999", "10.0.0.15:2000"} {
		r := httptest.NewRequest(http.MethodGet, "http://localhost/spreed", nil)
		r.RemoteAddr = peer
		r.Header.Set("Sec-WebSocket-Protocol", "janus-events")
		w := httptest.NewRecorder()
		h.serveWs(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("unauthorized Janus event peer %s was not rejected: status %d", peer, w.Code)
		}
	}
}
