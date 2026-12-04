# Policy Engine

Input: subject, domains, action, resource, approval_context, policy_version, timestamp.
Output: allow|deny|require_approval + reason_code + decision_id.
Cache TTL default 2s with invalidate on revoke/publish.
