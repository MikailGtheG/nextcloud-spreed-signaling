#!/bin/bash
# Runs after the original AIO "/start.sh" generated its configuration and
# before the services are started. The original script ends with
# 'exec "$@"', so this script is passed as the first argument to it.
#
# Adds to the generated configuration (independent of the AIO version):
# - TURN over TLS for eturnal (TALK_TLS_PORT, TALK_TLS_CERT, TALK_TLS_KEY)
# - trusted reverse proxies for the signaling server (TRUSTED_PROXIES)
set -eu

ETURNAL_CONF=/conf/eturnal.yml
SIGNALING_CONF=/conf/signaling.conf

if [ -n "${TRUSTED_PROXIES:-}" ]; then
    if [ ! -f "$SIGNALING_CONF" ] || ! grep -q '^\[app\]' "$SIGNALING_CONF"; then
        echo "post-config: $SIGNALING_CONF without [app] section, can't set trustedproxies."
        exit 1
    fi
    # Validate early, the signaling server would otherwise restart in a loop.
    for entry in $(printf '%s' "$TRUSTED_PROXIES" | tr ',' ' '); do
        if ! printf '%s' "$entry" | grep -Eq '^(([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)(/[0-9]{1,3})?$'; then
            echo "post-config: invalid TRUSTED_PROXIES entry '$entry' (expected IP or CIDR, e.g. 172.18.0.1)."
            exit 1
        fi
    done
    sed -i '/^[[:space:]]*trustedproxies[[:space:]]*=/d' "$SIGNALING_CONF"
    sed -i "/^\[app\]/a trustedproxies = ${TRUSTED_PROXIES}" "$SIGNALING_CONF"
    echo "post-config: trusted proxies: ${TRUSTED_PROXIES}"
fi

if [ -n "${TALK_TLS_PORT:-}" ]; then
    TALK_TLS_CERT="${TALK_TLS_CERT:-/tls/fullchain.pem}"
    TALK_TLS_KEY="${TALK_TLS_KEY:-/tls/privkey.pem}"
    if [ ! -r "$TALK_TLS_CERT" ] || [ ! -r "$TALK_TLS_KEY" ]; then
        echo "post-config: TALK_TLS_PORT is set, but $TALK_TLS_CERT or $TALK_TLS_KEY is not readable for uid $(id -u)."
        exit 1
    fi
    if [ ! -f "$ETURNAL_CONF" ] || ! grep -q '^[[:space:]]*listen:' "$ETURNAL_CONF"; then
        echo "post-config: unexpected $ETURNAL_CONF format, can't enable TLS."
        exit 1
    fi
    if grep -q 'transport:[[:space:]]*tls' "$ETURNAL_CONF"; then
        echo "post-config: TLS listener already configured."
    else
        # Determine bind address and list indentation from the first
        # existing listener, then insert the TLS listener before it.
        awk -v port="$TALK_TLS_PORT" '
            BEGIN { done = 0 }
            !done && /^[[:space:]]*- ip:/ {
                match($0, /^[[:space:]]*/); indent = substr($0, 1, RLENGTH)
                ip = $0; sub(/^[[:space:]]*- ip:[[:space:]]*/, "", ip)
                print indent "- ip: " ip
                print indent "  port: " port
                print indent "  transport: tls"
                done = 1
            }
            { print }
            END { if (!done) exit 1 }
        ' "$ETURNAL_CONF" > /tmp/eturnal.yml.new
        # Top level eturnal options (two spaces below "eturnal:").
        sed -i "/^eturnal:/a\\
  tls_crt_file: \"${TALK_TLS_CERT}\"\\
  tls_key_file: \"${TALK_TLS_KEY}\"\\
  tls_options:\\
    - no_tlsv1\\
    - no_tlsv1_1\\
    - cipher_server_preference" /tmp/eturnal.yml.new
        cat /tmp/eturnal.yml.new > "$ETURNAL_CONF"
        rm -f /tmp/eturnal.yml.new
        echo "post-config: TURN over TLS enabled on port ${TALK_TLS_PORT}"
    fi
fi

exec "$@"
