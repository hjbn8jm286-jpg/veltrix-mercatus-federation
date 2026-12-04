# Phase 6 Report — Treaty 0.1.0

**Status:** Development complete for review. Awaiting human acceptance. Phase 6.1 and Phase 7 **not** started.
**Scope:** localhost single host. LAN and multi-host behaviour **未验证**. No VOS source changes. No hardware HSM. No external audit.

## 1. Baseline verification
- Phase 4.1 seal: `f8a7550` / tag `phase4.1-conditional-acceptance`.
- Phase 5 freeze: feature `e5d8159`, docs tip `1f52cf5` / tag `phase5-sovereign-dev-complete`.
- Branch of this work: `phase6-treaty` (verified in `/Users/dangzihao/Documents/ChatGPT/veltrix-federation`, a standalone repository; no changes made under MedCore, Veltrix Bridge, or VOS).

## 2. Safety flags (unchanged)
- `hardware_hsm=false`
- `audit_status=not_performed`
- `production_clearance=false`
- `official_server_required=false`
- `holds_user_private_keys=false` (gateway/health)

## 3. Test results (final run in this phase)

| Suite | Result | Evidence |
|-------|--------|----------|
| Full unit suite `discover -s tests` | **98 tests, OK**, 0 failures | `docs/treaty/evidence/phase6-unittest-final-run.txt` |
| Treaty security + adversarial (incl. relay, SSRF, replay, loop, version, expiry, quota window) | included above | `tests/test_treaty.py` |
| Real cross-domain HPKE + MLS through Treaty (two separate Vault sidecar processes) | 3 tests, OK | `tests/test_treaty_crypto.py` |
| Pulse HPKE + MLS E2E over NATS JetStream | **13/13 checks true** | `docs/treaty/evidence/phase6-final-pulse-e2e.json` |
| Sovereign dual instance | ok=true | `docs/treaty/evidence/phase6-sovereign-dual-final.json` |
| Treaty triple instance (A/B/C, separate DB + gateway) | ok=true | `docs/treaty/evidence/triple_instance_final.json` |
| 30-minute Pulse soak (localhost NATS, single process) | **ok=true, 1800.0s, sent 25643, fail 0** | `docs/treaty/evidence/pulse-soak-30m-retest-run3.json` |

## 4. Defects found and fixed in this phase
Details in `docs/pulse/KNOWN_ISSUES.md` (TREATY-001…004).
1. **TREATY-001 (P1)** message-rate quota was a lifetime cap of 1000 per treaty; now a 60-second fixed window.
2. **TREATY-002 (P1)** protocol-version mismatch and expired messages were accepted; now rejected.
3. **TREATY-003 (P0)** handshake responses were replayable; nonces are now single-use with a 5-minute freshness window.
4. **TREATY-004 (P1)** no loop protection or hop-budget enforcement; now rejected.

Two of the four (TREATY-002 and TREATY-004) were first exposed by a failing test and then fixed. TREATY-001 was exposed by the performance run. TREATY-003 was fixed directly and then covered by tests; the order of test-vs-fix is recorded here rather than claimed as strict test-first.

## 5. Security coverage (what is tested)

| Requirement | Test(s) | Result |
|-------------|---------|--------|
| Unknown peer cannot open a session | `test_unknown_peer_cannot_session` | pass |
| Trust is not transitive | `test_non_transitive_trust` | pass |
| Bilateral treaty required before messages | `test_unsigned_treaty_not_active_and_cannot_send` | pass |
| Forged payload digest rejected | `test_forged_digest_rejected` | pass |
| Terminated treaty blocks messages | `test_terminate_blocks_new_messages` | pass |
| Revoked trust blocks inbound | `test_revoked_trust_blocks_inbound` | pass |
| Anomalous key change denied | `test_key_change_denied` | pass |
| **Relay** not authorized without `allow_relay` | `test_relay_hop_rejected_without_allow_relay` | pass |
| **Relay** hop budget enforced | `test_relay_allowed_only_within_hop_budget` | pass |
| **Loop** reflection to origin rejected | `test_loop_reflected_to_origin_rejected` | pass |
| **SSRF** metadata endpoints rejected | `test_ssrf_metadata_endpoint_rejected` | pass |
| Non-http(s) endpoint rejected | `test_non_http_endpoint_rejected` | pass |
| **Replay** of a handshake response | `test_handshake_replay_rejected` | pass |
| Stale handshake challenge | `test_stale_handshake_challenge_rejected` | pass |
| Replayed receipt | `test_replay_receipt_rejected` | pass |
| Duplicate message idempotent | `test_bilateral_treaty_and_message` | pass |
| Protocol version mismatch | `test_protocol_version_mismatch_rejected` | pass |
| Expired message | `test_expired_message_rejected` | pass |
| Message-rate quota windowed | `test_message_rate_quota_is_windowed_not_lifetime` | pass |
| Ciphertext-only envelope; sender domain cannot decrypt recipient's HPKE message (this checks key separation, not a gateway-side decrypt attack surface) | `test_hpke_cross_domain_roundtrip_over_treaty`, `test_mls_cross_domain_add_encrypt_remove_epoch` | pass |
| Tampered HPKE ciphertext rejected | `test_hpke_tampered_ciphertext_rejected_across_domains` | pass |
| Removed MLS member cannot decrypt after epoch change | `test_mls_cross_domain_add_encrypt_remove_epoch` | pass |

Not implemented (honest gaps): TLS/mTLS between gateways; rate limiting per IP; signed-receipt verification beyond digest checks; per-peer rate limits (only per-treaty message quota).

## 6. Performance matrix (localhost, single host)
Source: `docs/treaty/evidence/performance_matrix.json` (generated by `scripts/treaty_perf_matrix.py`). Machine: macOS arm64, 10 CPUs, Python 3.9.6. Logical domains are separate engines, SQLite stores, and HTTP gateways within one OS process.

**Harness override disclosed:** benchmark treaties had the `max_message_rate` hard limit raised to 1e9. Product default is 1000 per 60 s. A first run without this override recorded 1000 deliveries then quota denials, which led to TREATY-001.

### 6.1 Crypto (real HPKE via Endpoint Crypto Sidecar)
| Size | Seal p50 / p95 (ms) | Open p50 / p95 (ms) |
|------|--------------------|--------------------|
| 128 B | 0.617 / 0.776 | 0.581 / 0.719 |
| 1 KB | 0.813 / 1.226 | 0.779 / 1.076 |
| 10 KB | 2.757 / 4.352 | 2.749 / 4.015 |
| 100 KB | 22.527 / 23.822 | 22.422 / 23.597 |

### 6.2 Gateway round trip (HTTP GET descriptor, n=1000)
p50 0.369 ms, p95 0.415 ms, p99 0.463 ms.

### 6.3 End-to-end `send_message` (2 domains, n per size)
| Payload | n | p50 / p95 / p99 (ms) | Throughput/s | Delivered |
|---------|---|----------------------|--------------|-----------|
| 128 B | 2000 | 0.749 / 1.488 / 4.265 | 1114 | 2000/2000 |
| 1 KB | 2000 | 0.752 / 0.903 / 5.985 | 1085 | 2000/2000 |
| 10 KB | 500 | 0.948 / 1.833 / 7.309 | 802 | 500/500 |
| 100 KB | 100 | 2.716 / 8.392 / 12.187 | 272 | 100/100 |

### 6.4 Scale topologies (1 KB messages)
| Topology | Logical domains | Treaties | Setup (s) | Messages | Delivered | p50 / p95 / p99 (ms) | Throughput/s |
|----------|-----------------|----------|-----------|----------|-----------|----------------------|--------------|
| full mesh | 2 | 1 | 0.02 | 1000 | 1000 | 0.80 / 1.45 / 3.96 | 1071 |
| full mesh | 3 | 3 | 0.04 | 1500 | 1500 | 0.80 / 1.08 / 3.71 | 1116 |
| full mesh | 10 | 45 | 0.19 | 2250 | 2250 | 0.80 / 1.71 / 3.74 | 1041 |
| ring | 100 | 100 | 0.60 | 500 | 500 | 0.81 / 1.26 / 1.57 | 1129 |

Not yet measured: 1k/10k/100k messages per topology, 100-domain full mesh (4950 treaties), 10 MB+ payloads, multi-host or LAN, sustained load for more than one sample.

## 7. Pulse soak and historical analysis
See `docs/treaty/evidence/PULSE_SOAK_001_ANALYSIS.md`. Summary:
- Historical 30m failure record (fail=7523) preserved; its root cause is **not** proven.
- Phase 6 completed 30m run: fail=0, fail_classes empty. Run2 disappeared at ~30 s with no traceback and is excluded.
- PULSE-SOAK-001 remains **OPEN (mitigated)**. 60m run and broker-kill recovery drill not yet performed.

## 8. Known gaps and what was not done
- Multiparty treaty: partial (bilateral complete).
- Fault recovery smoke (`docs/treaty/evidence/fault_recovery_smoke.json`) is from an earlier run, not re-executed in this final pass.
- 60-minute soak and broker-kill recovery drill: not run.
- LAN / multi-host: 未验证.
- TLS/mTLS: not implemented.

## 9. Commit and tag
- Feature commit: `1662d66` on branch `phase6-treaty`.
- Tag: `phase6-treaty-dev-complete` → `1662d66`.
- Phase 6.1 and Phase 7 were not started.
- Aikido security scan: **not performed**. The Aikido MCP server failed during tool discovery in this session; a manual review of the security-relevant changes (handshake, quota, receive checks, SSRF) was done instead. Run `/aikido:setup`, then `aikido_scan_paths` on the changed files before acceptance.
