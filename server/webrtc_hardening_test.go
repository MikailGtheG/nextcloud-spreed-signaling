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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlintw/goconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/strukturag/nextcloud-spreed-signaling/v2/container"
)

func TestTurnCredentialsHardening(t *testing.T) {
	t.Parallel()
	require := require.New(t)
	assert := assert.New(t)
	_, _, _, _, _, server := CreateBackendServerForTestWithTurn(t)

	q := make(url.Values)
	q.Set("service", "turn")
	q.Set("api", turnApiKey)
	res, err := http.Get(server.URL + "/turn/credentials?" + q.Encode())
	require.NoError(err)
	defer res.Body.Close()
	assert.Equal(http.StatusOK, res.StatusCode)
	assert.Equal("no-store", res.Header.Get("Cache-Control"))
	assert.Equal("nosniff", res.Header.Get("X-Content-Type-Options"))

	q.Set("username", strings.Repeat("a", maxTurnUsernameLength+1))
	res2, err := http.Get(server.URL + "/turn/credentials?" + q.Encode())
	require.NoError(err)
	defer res2.Body.Close()
	body, _ := io.ReadAll(res2.Body)
	assert.Equal(http.StatusBadRequest, res2.StatusCode, string(body))
}

func TestTurnCredentialsTTL(t *testing.T) {
	t.Parallel()
	assert := assert.New(t)
	require := require.New(t)

	newConfig := func(ttl string) *goconf.ConfigFile {
		config := goconf.NewConfigFile()
		config.AddOption("turn", "apikey", turnApiKey)
		config.AddOption("turn", "secret", turnSecret)
		config.AddOption("turn", "servers", turnServersString)
		if ttl != "" {
			config.AddOption("turn", "ttl", ttl)
		}
		return config
	}

	settings, err := loadTurnSettings(newConfig(""))
	require.NoError(err)
	assert.Equal(defaultTurnCredentialsTTL, settings.valid)

	settings, err = loadTurnSettings(newConfig("3600"))
	require.NoError(err)
	assert.Equal(time.Hour, settings.valid)

	for _, invalid := range []string{"10", "-5", "999999999"} {
		_, err = loadTurnSettings(newConfig(invalid))
		assert.Error(err, "ttl %s should be rejected", invalid)
	}
}

func TestJanusEventPeerRejectsBrowserOrigin(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "http://localhost/spreed", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Origin", "https://evil.example")
	assert.False(t, isAllowedJanusEventPeer(r, container.DefaultAllowedIPs()))

	assert.False(t, isAllowedJanusEventPeer(r, nil), "nil allowlist must deny")
}

func TestForwardedHeaderWarningDetection(t *testing.T) {
	t.Parallel()
	assert := assert.New(t)
	trusted := container.DefaultAllowedIPs()

	newRequest := func(peer string, forwarded bool) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://localhost/spreed", nil)
		r.RemoteAddr = peer
		if forwarded {
			r.Header.Set("X-Real-IP", "198.51.100.10")
		}
		return r
	}

	// Typical Docker setup with untrusted proxy in bridge network.
	assert.True(isIgnoredPrivateForwarder(newRequest("172.18.0.5:4321", true), trusted))
	// Trusted loopback proxy.
	assert.False(isIgnoredPrivateForwarder(newRequest("127.0.0.1:4321", true), trusted))
	// Public peers sending headers are attackers, not misconfiguration.
	assert.False(isIgnoredPrivateForwarder(newRequest("203.0.113.5:4321", true), trusted))
	// No headers, nothing to warn about.
	assert.False(isIgnoredPrivateForwarder(newRequest("172.18.0.5:4321", false), trusted))

	explicit, err := container.ParseIPList("172.18.0.5")
	assert.NoError(err)
	assert.False(isIgnoredPrivateForwarder(newRequest("172.18.0.5:4321", true), explicit))
}

func TestShouldWarnRateLimit(t *testing.T) {
	t.Parallel()
	var last atomic.Int64
	assert.True(t, shouldWarn(&last, time.Hour))
	assert.False(t, shouldWarn(&last, time.Hour))
}
