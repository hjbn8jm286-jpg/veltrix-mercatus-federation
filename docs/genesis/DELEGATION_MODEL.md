# DELEGATION_MODEL

Capabilities listed in `veltrix_genesis.PERMISSIONS`.

Grants record grantor, grantee, permissions, max_depth, max_children, quota, allow_redelegate,
validity window, revoke flags. Server enforces: no grant beyond held rights; no redelegate
without flag; revoke blocks later ops; peers cannot manage each other; admin≠cross-root.
