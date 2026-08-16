# Research Fleet

`fleetctl` is one Rust binary with two runtime roles:

- `server`: authenticated rustls transport, bundled SQLite telemetry/log storage, and a command queue.
- `agent`: periodic system telemetry, bounded incremental log forwarding, and allowlisted read-only diagnostics.

The diagnostic interface deliberately does not expose a shell. It supports `ping`,
`system-summary`, `uptime`, `list-processes`, `disk-usage`, `network-state`, and
tailing only files explicitly configured with `--log-file`.

Every TLS-wrapped application frame uses this binary layout:

```text
[4-byte big-endian length][16-byte AES-GCM nonce][ciphertext][32-byte HMAC-SHA256]
```

The HMAC covers the length, nonce, and ciphertext and is verified before AES-GCM
decryption. `LengthDelimitedCodec` rejects payloads above 65,536 bytes. Larger
administrative results are emitted as ordered, single-session paginated streams.

## Build

```sh
cargo build --release
```

Create separate 256-bit agent and administrator tokens:

```sh
umask 077
openssl rand -hex 32 > agent.token
openssl rand -hex 32 > admin.token
```

## Run the server

Use a certificate issued by your internal CA:

```sh
./target/release/fleetctl server \
  --listen 0.0.0.0:8443 \
  --database /var/lib/research-fleet/fleet.db \
  --tls-cert /etc/research-fleet/server.crt \
  --tls-key /etc/research-fleet/server.key \
  --agent-token-file /etc/research-fleet/agent.token \
  --admin-token-file /etc/research-fleet/admin.token
```

TLS is mandatory, including on loopback interfaces.

## Run an agent

All collected log paths must be absolute. The cursor file records byte offsets so
successful uploads are not resent after a restart.

```sh
./target/release/fleetctl agent \
  --server tls://fleet.internal:8443 \
  --agent-id research-node-01 \
  --token-file /etc/research-fleet/agent.token \
  --ca-cert /etc/research-fleet/internal-ca.crt \
  --state-file /var/lib/research-fleet/agent-state.json \
  --log-file /var/log/research-service.log
```

## Administration

```sh
# Current system state
./target/release/fleetctl agents \
  --server tls://fleet.internal:8443 \
  --token-file ./admin.token \
  --ca-cert ./internal-ca.crt

# Centrally collected logs
./target/release/fleetctl logs \
  --server tls://fleet.internal:8443 \
  --token-file ./admin.token \
  --ca-cert ./internal-ca.crt \
  --agent-id research-node-01

# Queue and inspect a bounded diagnostic operation
COMMAND_ID="$(
  ./target/release/fleetctl enqueue \
    --server tls://fleet.internal:8443 \
    --token-file ./admin.token \
    --ca-cert ./internal-ca.crt \
    --agent-id research-node-01 \
    system-summary
)"
./target/release/fleetctl command-status \
  --server tls://fleet.internal:8443 \
  --token-file ./admin.token \
  --ca-cert ./internal-ca.crt \
  --id "$COMMAND_ID"
```

## Restart after reboot

The service command renders configuration to standard output and never performs a
privileged installation itself.

```sh
# Linux
./target/release/fleetctl service \
  --kind systemd \
  --binary /usr/local/bin/fleetctl \
  --server tls://fleet.internal:8443 \
  --agent-id research-node-01 \
  --token-file /etc/research-fleet/agent.token \
  --ca-cert /etc/research-fleet/internal-ca.crt \
  --state-file /var/lib/research-fleet/agent-state.json \
  --log-file /var/log/research-service.log \
  > research-fleet-agent.service

# macOS
./target/release/fleetctl service \
  --kind launchd \
  --binary /usr/local/bin/fleetctl \
  --server tls://fleet.internal:8443 \
  --agent-id research-node-01 \
  --token-file /Library/Application Support/ResearchFleet/agent.token \
  --ca-cert /Library/Application Support/ResearchFleet/internal-ca.crt \
  --state-file /Library/Application Support/ResearchFleet/agent-state.json \
  --log-file /var/log/research-service.log \
  > com.research.fleet-agent.research-node-01.plist
```

Before enabling a generated service, create its state directory and a dedicated
unprivileged account, then grant that account read access only to the configured
token, CA certificate, and log files.
