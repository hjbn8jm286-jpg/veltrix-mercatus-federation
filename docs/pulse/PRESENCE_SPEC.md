# Presence Spec

States: `online`, `offline`, `idle`, `busy`, `degraded`, `suspended`, `unknown`

Heartbeat updates `last_heartbeat_at`, optional load/latency/capabilities.

Missing heartbeat ≠ device powered off. Presence visible only to authorized domain actors.
