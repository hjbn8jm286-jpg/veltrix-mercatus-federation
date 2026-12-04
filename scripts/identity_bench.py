#!/usr/bin/env python3
from __future__ import annotations
import json, os, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'genesis'))
sys.path.insert(0, str(ROOT / 'identity'))
os.environ['VF_IDENTITY_KEY_BACKEND'] = 'file'
from veltrix_genesis.engine import GenesisEngine
from veltrix_genesis.store import Store as GStore
from veltrix_identity.engine import IdentityEngine
from veltrix_identity.store import Store as IStore

def p95(vals):
    vals = sorted(vals)
    if not vals:
        return None
    idx = int(len(vals) * 0.95) - 1
    idx = max(0, min(idx, len(vals)-1))
    return round(vals[idx], 3)

sizes = [100, 1000, 10000]
report = {'sizes': []}
for n in sizes:
    with tempfile.TemporaryDirectory() as d:
        g = GenesisEngine(GStore(Path(d) / 'g.sqlite3'), rate_limit_per_min=1000000)
        eng = IdentityEngine(IStore(Path(d) / 'i.sqlite3'), key_dir=Path(d) / 'keys', genesis_engine=g)
        create_ms=[]; query_ms=[]; verify_ms=[]; cred_ms=[]
        ids=[]
        for i in range(n):
            t=time.perf_counter()
            ident = eng.create_identity(identity_type='HUMAN', display_name=f'U{i}', actor_id='bench')
            create_ms.append((time.perf_counter()-t)*1000)
            ids.append((ident['identity_id'], ident['keys'][0]['key_id']))
        sample = ids[0]
        for i in range(min(n, 200)):
            t=time.perf_counter(); eng.get_identity(ids[i][0]); query_ms.append((time.perf_counter()-t)*1000)
        for i in range(min(n, 100)):
            iid,kid = ids[i]
            ch = eng.challenge(identity_id=iid, key_id=kid, service='bench', purpose='authentication')
            sig = eng.sign_registered_challenge(iid, kid, ch['challenge_id'])
            t=time.perf_counter(); eng.verify(identity_id=iid, key_id=kid, challenge_id=ch['challenge_id'], signature=sig['signature']); verify_ms.append((time.perf_counter()-t)*1000)
        actor = eng.resolve_session(eng.verify(identity_id=ids[min(n-1,99)][0], key_id=ids[min(n-1,99)][1], challenge_id=eng.challenge(identity_id=ids[min(n-1,99)][0], key_id=ids[min(n-1,99)][1], service='bench2', purpose='authentication')['challenge_id'], signature=eng.sign_registered_challenge(ids[min(n-1,99)][0], ids[min(n-1,99)][1], eng.challenge(identity_id=ids[min(n-1,99)][0], key_id=ids[min(n-1,99)][1], service='bench3', purpose='authentication')['challenge_id'])['signature'])['session_token']) if False else None
        # credential bench uses first verified actor
        iid, kid = ids[0]
        ch = eng.challenge(identity_id=iid, key_id=kid, service='bench-cred', purpose='authentication')
        sig = eng.sign_registered_challenge(iid, kid, ch['challenge_id'])
        session = eng.verify(identity_id=iid, key_id=kid, challenge_id=ch['challenge_id'], signature=sig['signature'])
        actor = eng.resolve_session(session['session_token'])
        for i in range(min(n, 100)):
            t=time.perf_counter()
            cred = eng.issue_credential(actor, issuer_id=iid, subject_id=iid, audience='self', credential_type='temporary_access', claims={'i':i}, expires_at=None)
            eng.verify_credential(credential_id=cred['credential']['credential_id'])
            cred_ms.append((time.perf_counter()-t)*1000)
        report['sizes'].append({
            'n': n,
            'create_p95_ms': p95(create_ms),
            'query_p95_ms': p95(query_ms),
            'verify_p95_ms': p95(verify_ms),
            'credential_issue_verify_p95_ms': p95(cred_ms),
        })
print(json.dumps(report, ensure_ascii=False, indent=2))
