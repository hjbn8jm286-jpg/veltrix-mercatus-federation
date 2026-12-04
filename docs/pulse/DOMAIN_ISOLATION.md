# Domain Isolation

- Separate subject namespace per `domain_id`
- NATS user ACLs constrain publish/subscribe prefixes
- Control-plane Authorizer rejects cross-domain and out-of-namespace patterns
- Independent deploy = independent DB + broker + keys (see dual-instance script)
- Subject prefix alone is insufficient; ACLs + authz both required
