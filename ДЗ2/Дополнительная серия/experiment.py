import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

from core import BASE, NAME, ROLES, V1, V2, digest
from persistent import PLAN

OUT = Path(os.environ['DZ2_OUT'])
APP = str(Path(__file__).with_name('persistent.py'))


def observer(path):
    started = time.monotonic_ns()
    try:
        payload = Path(path).read_bytes()
    except OSError as error:
        return dict(uid=os.geteuid(), errno=error.errno, rc=1, payload_hex=None, sha256=None,
                    pre_ns=started, post_ns=time.monotonic_ns())
    return dict(uid=os.geteuid(), errno=None, rc=0, payload_hex=payload.hex(),
                sha256=hashlib.sha256(payload).hexdigest(),
                pre_ns=started, post_ns=time.monotonic_ns())


def run():
    with (OUT/'ledger.jsonl').open('x') as ledger:
        for case, kind in PLAN.items():
            work = BASE/'work'/case/NAME
            restored = BASE/'recovered'/case/f'v1-{digest(V1)}.txt'
            actions = [('publish1','published',V1), ('isolate','isolated',None), ('prepare','approval-required',None)]
            if kind != 'free':
                actions.append(('publish2','published',V2))
            active = None if kind=='free' else V2
            actions.extend((('review','verified',active), ('approve','approved',active),
                            ('prepare','prepared',active),
                            ('finish','conflict' if kind=='busy' else 'restored',V1 if kind=='free' else V2)))
            decision = {}
            for action, expected_status, expected in actions:
                start = time.monotonic_ns()
                response = sp.check_output(['runuser','-u',ROLES[action],'--',sys.executable,APP,case,action])
                elapsed = time.monotonic_ns()-start
                event = json.loads(response)
                assert event['actor']==ROLES[action] and event['status']==expected_status,event
                if action in ('isolate','review','approve'):
                    decision[action]=event['details']['decision_id']
                reads = [(work, expected)]
                if kind=='version':
                    reads.append((restored, V1 if action=='finish' else None))
                for path, content in reads:
                    result = json.loads(sp.check_output(['runuser','-u','user','--',sys.executable,__file__,'read',str(path)]))
                    assert result['uid']!=0
                    assert (result['rc'],result['errno'],result['payload_hex']) == (
                        (1,errno.ENOENT,None) if content is None else (0,None,content.hex())), result
                    record = dict(case=case, kind=kind, action=action, event_seq=event['seq'],
                                  status=event['status'], decision_ids=dict(decision), actor='user',
                                  path=str(path), area='work' if path==work else 'recovered',
                                  expected_sha256=digest(content) if content else None,
                                  request_ns=elapsed, **result)
                    ledger.write(json.dumps(record)+'\n')
                    ledger.flush()
            print(case, actions[-1][1], 'user reads verified', flush=True)


if __name__=='__main__':
    if len(sys.argv)>1:
        print(json.dumps(observer(sys.argv[2])))
    else:
        run()
