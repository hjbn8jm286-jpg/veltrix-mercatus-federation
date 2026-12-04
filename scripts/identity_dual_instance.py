#!/usr/bin/env python3
from __future__ import annotations
import json, os, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'genesis'))
sys.path.insert(0, str(ROOT / 'identity'))
os.environ['VF_IDENTITY_KEY_BACKEND'] = 'file'
from veltrix_genesis.engine import GenesisEngine
from veltrix_genesis.store import Store as GStore
from veltrix_identity.engine import IdentityEngine
from veltrix_identity.store import Store as IStore

with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    ea = IdentityEngine(IStore(Path(a)/'i.sqlite3'), key_dir=Path(a)/'keys', genesis_engine=GenesisEngine(GStore(Path(a)/'g.sqlite3')))
    eb = IdentityEngine(IStore(Path(b)/'i.sqlite3'), key_dir=Path(b)/'keys', genesis_engine=GenesisEngine(GStore(Path(b)/'g.sqlite3')))
    ia = ea.create_identity(identity_type='HUMAN', display_name='A', actor_id='bench')
    ib = eb.create_identity(identity_type='HUMAN', display_name='B', actor_id='bench')
    ka = ia['keys'][0]['key_id']; kb = ib['keys'][0]['key_id']
    ca = ea.challenge(identity_id=ia['identity_id'], key_id=ka, service='A', purpose='authentication')
    sa = ea.sign_registered_challenge(ia['identity_id'], ka, ca['challenge_id'])
    va = ea.verify(identity_id=ia['identity_id'], key_id=ka, challenge_id=ca['challenge_id'], signature=sa['signature'])
    same_db = False
    try:
        eb.get_identity(ia['identity_id'])
        same_db = True
    except Exception:
        same_db = False
    print(json.dumps({
        'instance_a_identity': ia['identity_id'],
        'instance_b_identity': ib['identity_id'],
        'shared_identity_db': same_db,
        'a_verify_ok': bool(va.get('session_token')),
        'note': 'Cross-instance trust establishment beyond local signature proof is Phase 6 scope.'
    }, ensure_ascii=False, indent=2))
