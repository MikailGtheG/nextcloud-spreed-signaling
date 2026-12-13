# AIO-Talk mit diesem Signaling-Fork

Der AIO-Talk-Container enthält **eturnal** (TURN), Janus, NATS und den
Signaling-Server. Das originale `start.sh` des Images erzeugt die Konfiguration
bei jedem Start neu und bleibt unverändert (umbenannt in `/start-aio.sh`).
Danach ergänzt `/post-config.sh` die erzeugten Dateien um TLS und
`trustedproxies`, gesteuert über Umgebungsvariablen. Das funktioniert
unabhängig von der AIO-Version.

| Variable | Bedeutung |
|---|---|
| `TALK_TLS_PORT` | Aktiviert TURN über TLS auf diesem Port (z. B. `5349`) |
| `TALK_TLS_CERT` | Zertifikatskette, Standard `/tls/fullchain.pem` |
| `TALK_TLS_KEY` | Privater Schlüssel, Standard `/tls/privkey.pem` |
| `TRUSTED_PROXIES` | IPs/CIDR des Reverse-Proxys, leer = nur Loopback |

## Bauen

    sudo docker build --pull -f deploy/aio-talk/Dockerfile -t local/aio-talk-patched:hardening-v2 .

## Zertifikat für eturnal bereitstellen

eturnal läuft als uid 1000 und braucht die komplette Kette. Der Hostname in der
`turns:`-URL muss im Zertifikat stehen (keine IP verwenden).

    sudo tee /etc/letsencrypt/renewal-hooks/deploy/talk-turn.sh >/dev/null <<'HOOK'
    #!/bin/sh
    D=/etc/letsencrypt/live/signal.example.com
    install -d -m 750 -o 1000 -g 1000 /opt/hpb/tls
    install -m 644 -o 1000 -g 1000 "$D/fullchain.pem" /opt/hpb/tls/fullchain.pem
    install -m 600 -o 1000 -g 1000 "$D/privkey.pem"   /opt/hpb/tls/privkey.pem
    docker exec talk_hpb eturnalctl reload >/dev/null 2>&1 || true
    HOOK
    sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/talk-turn.sh
    sudo /etc/letsencrypt/renewal-hooks/deploy/talk-turn.sh

## TRUSTED_PROXIES ermitteln

    sudo docker network inspect hpb_default -f '{{(index .IPAM.Config 0).Gateway}}'

## Nextcloud (Admin → Talk → TURN-Server)

Zusätzlich zu `turn:` (UDP/TCP 3478): `turns:` · `signal.example.com:5349` · TCP · gleiches Secret.

## Prüfen

    openssl s_client -connect signal.example.com:5349 -servername signal.example.com -brief </dev/null
    sudo docker logs talk_hpb 2>&1 | grep -iE "tls|pem|5349"
