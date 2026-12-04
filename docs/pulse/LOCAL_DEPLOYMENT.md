# Local Deployment

1. Start broker: `./scripts/pulse_broker.sh a`
2. Run core with JSON config (`config/default.json`); ensure `pulse.connect_broker=true`
3. Optional second instance: broker `b` on 4223 + separate `VF_DATA_DIR` / port
4. Verify: `curl http://127.0.0.1:8222/healthz` and `veltrix pulse status`

No public bind. No purchase of servers. No federation treaty required for local domains.
