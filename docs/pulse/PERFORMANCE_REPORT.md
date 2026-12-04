# Pulse Performance Report

## Hardware / software

- Host: Apple arm64 (Darwin 25.6.0 / macOS 26.7.3)
- Python: 3.9.6
- nats-server: 2.10.24
- nats-py: installed 2.17.x
- TLS on NATS: **disabled** (localhost loopback)
- E2E crypto in this microbench: **off** (opaque ciphertext tokens only)
- Persistence: JetStream file store under `data/nats-a`

## Local microbench (same machine, 2026-11-29)

| Channel | N | Size | P50 ms | P95 ms | P99 ms | Target |
|---------|---|------|--------|--------|--------|--------|
| Fast (control+Core) | 200 | ~1 KB | 0.811 | **1.473** | 3.944 | P95 ≤5 ms |
| Reliable (control+JS) | 100 | ~1 KB | 1.326 | **2.087** | 4.813 | P95 ≤30 ms |

These are **transport/control-plane** latencies, not AI inference.

## Not run at full mandate scale in this pass

- 1,000 / 10,000 concurrent nodes
- 100,000 message soak
- Real LAN multi-host
- Internet path

Scale tests must remain honest and resource-capped on the laptop.
