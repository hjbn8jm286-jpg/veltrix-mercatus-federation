# SECURITY_TEST_REPORT

Executed real tests (`tests/test_identity.py`):
- five identity types create + verify
- replay challenge rejected
- wrong signature rejected
- key rotation preserves identity ID
- revoked credential rejected
- membership leave revokes access and unbinds mirrored Genesis admin membership
- migration execute preserves `identity_id` and creates target membership without inheriting source role
- HTTP register/challenge/verify health path works
- HTTP membership leave / migration execute routes work
- full regression suite remains green: **22 tests PASS**

Mocks are not used for core signature verification or persistence.
