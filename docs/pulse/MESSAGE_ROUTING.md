# Message Routing

Subjects use immutable IDs:

```
vf.v1.<domain_id>.direct.<identity_id>
vf.v1.<domain_id>.group.<group_id>
vf.v1.<domain_id>.event.<event_type>
vf.v1.<domain_id>.stream.<stream_id>
vf.v1.<domain_id>.command.<identity_id>
```

## Rules

- Intra-domain only in Phase 4
- Cross-domain refused (Phase 6 treaty)
- Client residual `>` subscribe forbidden
- Domain pause / identity revoke must revoke sessions and subscriptions (control-plane hooks)
- Priority integer on envelope; JetStream consumer priority is future hardening
