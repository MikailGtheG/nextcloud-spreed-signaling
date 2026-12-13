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
	"net"
	"net/http"

	"github.com/strukturag/nextcloud-spreed-signaling/v2/container"
)

var privateProxyCandidates = container.DefaultPrivateIPs()

// isIgnoredPrivateForwarder returns true if a request from a private, but not
// trusted peer carries forwarding headers. This is the typical symptom of a
// reverse proxy in a Docker / bridge network that is missing from
// "[app] trustedproxies": all clients then share the proxy address, which
// breaks GeoIP and makes the brute-force throttling affect every user.
func isIgnoredPrivateForwarder(r *http.Request, trusted *container.IPList) bool {
	if r.Header.Get("X-Real-IP") == "" && r.Header.Get("X-Forwarded-For") == "" {
		return false
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && !trusted.Contains(ip) && privateProxyCandidates.Contains(ip)
}
