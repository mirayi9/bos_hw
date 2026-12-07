import json
import os
from pathlib import Path
import subprocess as sp
import time

from core import BASE, NAME, ROLES, SOCK, V1, V2, describe, digest, now

PY = 'python3'
APP = str(Path(__file__).with_name('persistent.py'))
OUT = Path(os.environ['DZ2_OUT'])
LOG = (OUT/'restart-observations.jsonl').open('w', encoding='utf-8')
SERVICE = (OUT/'restart-service.log').open('w', encoding='utf-8')
server = None


def record(operation, **fields):
    LOG.write(json.dumps(dict(time=now(), operation=operation, **fields))+'\n')
    LOG.flush()


def start(crash=None):
    global server
    server = sp.Popen([PY,APP,'serve',*([crash] if crash else [])],
                      stdout=SERVICE, stderr=SERVICE)
    deadline=time.monotonic()+10
    while time.monotonic()<deadline and server.poll() is None:
        try:
            result = sp.run([PY,APP,'root','ping'], capture_output=True, timeout=1)
            if result.returncode==0 and json.loads(result.stdout)['status']=='ready':
                record('ready', server_pid=server.pid, crash_fixture=crash)
                return
        except (ValueError, sp.TimeoutExpired):
            pass
        time.sleep(.05)
    raise RuntimeError('server did not start; see restart-service.log')


def stop():
    pid=server.pid
    sp.run([PY,APP,'root','stop'], check=True, stdout=sp.DEVNULL, timeout=3)
    assert server.wait(timeout=3)==0 and not os.path.lexists(SOCK)
    record('stop', server_pid=pid, socket_removed=True)


def restart():
    stop()
    start()


def call(case, action, expected):
    actor=ROLES[action]
    run=sp.run(['runuser','-u',actor,'--',PY,APP,case,action],capture_output=True,check=True)
    event=json.loads(run.stdout)
    assert event['actor']==actor and event['status']==expected, event
    record('request', expected=expected, event=event)
    return event['details']


def read(path, content):
    cp=sp.run(['runuser','-u','user','--','cat',str(path)],capture_output=True)
    assert cp.returncode==0 and cp.stdout==content, cp
    record('read-as-user', path=str(path), rc=cp.returncode, sha256=digest(cp.stdout))


def paths(case):
    return BASE/'work'/case/NAME, BASE/'quarantine'/f'{case}-v1'


def quarantine(case):
    call(case,'publish1','published')
    d=call(case,'isolate','isolated')
    call(case,'publish2','published')
    return d


def approve(case, first):
    d2=call(case,'review','verified')
    assert d2['parent_id']==first['decision_id']
    assert d2['observation_sha256']==first['file']['sha256']
    approved=call(case,'approve','approved')
    assert approved['parent_id']==d2['decision_id']
    return approved


def inspect(case, phase, **fields):
    print(case, phase, ' '.join(f'{k}={v}' for k,v in fields.items()), flush=True)
    record('checkpoint', case=case, phase=phase, **fields)


try:
    start()
    duplicate=sp.run([PY,APP,'serve'],capture_output=True,timeout=3)
    assert duplicate.returncode==73 and b'Instance lock already held' in duplicate.stderr
    state_db=BASE/'records'/'state.sqlite3'
    denied=sp.run(['runuser','-u','user','--','head','-c','1',str(state_db)],capture_output=True)
    denied_write=sp.run(['runuser','-u','dz2ok','--','touch',str(state_db)],capture_output=True)
    assert denied.returncode!=0 and denied_write.returncode!=0
    record('storage-access', duplicate_rc=duplicate.returncode, read_rc=denied.returncode,
           write_rc=denied_write.returncode, uid=state_db.stat().st_uid,
           mode=oct(state_db.stat().st_mode & 0o777))
    inspect('storage','guard', duplicate=duplicate.returncode, user_read=denied.returncode,
            approver_write=denied_write.returncode)

    case='restart-isolated'
    active, held=paths(case)
    d1=quarantine(case)
    restart()
    assert describe(held)==d1['file']
    read(active,V2)
    call(case,'prepare','approval-required')
    inspect(case,'after-isolation', decision=d1['decision_id'], active='v2', hold='same')

    a=approve(case,d1)
    call(case,'prepare','prepared')
    restart()
    call(case,'approve','review-required')
    restored=call(case,'finish','restored')
    assert restored['decision_id']==a['decision_id'] and restored['file']['sha256']==digest(V1)
    dest=Path(a['target'])
    read(dest,V1)
    read(active,V2)
    inspect(case,'after-approval', approval=a['decision_id'], restored='v1', active='v2')
    restart()
    read(dest,V1)
    read(active,V2)
    call(case,'approve','review-required')
    call(case,'finish','already-used')
    assert describe(dest)==restored['file']
    inspect(case,'after-success', preserved='v1+v2', replay='already-used')

    for case, expected in [('restart-conflict','conflict'),('restart-hash','hash-mismatch')]:
        active,held=paths(case)
        first=quarantine(case)
        approve(case,first)
        call(case,'prepare','prepared')
        if expected=='hash-mismatch':
            held.write_bytes(b'changed after approval by the test fixture\n')
            record('fixture-change', object=describe(held))
        failed=call(case,'finish',expected)
        if expected=='conflict':
            assert failed['errno']==17
        restart()
        call(case,'prepare','already-used')
        call(case,'finish','already-used')
        read(active,V2)
        inspect(case,'after-rejection', previous=expected, replay='already-used', active='v2')

    stop()
    start(crash='crash-link')
    case='crash-link'
    active,held=paths(case)
    first=quarantine(case)
    approved=approve(case,first)
    call(case,'prepare','prepared')
    result=sp.run(['runuser','-u',ROLES['finish'],'--',PY,APP,case,'finish'],capture_output=True)
    assert result.returncode==74 and not result.stdout.strip()
    assert server.wait(timeout=3)==86 and SOCK.is_socket()
    target=Path(approved['target'])
    a,b=describe(target),describe(held)
    assert (a['device'],a['inode'],a['sha256'])==(b['device'],b['inode'],b['sha256'])
    record('injected-crash', process_exit=86, client_exit=result.returncode, stale_socket=True, target=a, quarantine=b)
    inspect(case,'after-crash', exit=86, same_inode=True, result='no-reply')
    start()
    read(target,V1)
    read(active,V2)
    call(case,'finish','already-used')
    restored=describe(target)
    assert restored==a and SOCK.is_socket()
    stop()
    export=sp.check_output([PY,APP,'export'])
    events=[json.loads(line) for line in export.splitlines()]
    intent=next(e for e in events if e['case_id']==case and e['status']=='intent-durable' and e['action']=='finish')
    recovery=next(e for e in events if e['case_id']==case and e['status']=='link-confirmed')
    assert intent['seq'] < recovery['seq'] and intent['details']['id']==recovery['details']['intent_id']
    assert recovery['details']['target']==a and recovery['details']['source']==b
    assert not any(e['case_id']==case and e['status']=='restored' for e in events)
    inspect(case,'recovery', intent_seq=intent['seq'], recovery_seq=recovery['seq'],
            status='link-confirmed', replay='already-used')
    case='crash-ambiguous'
    start(crash=case)
    active,held=paths(case)
    first=quarantine(case)
    approved=approve(case,first)
    call(case,'prepare','prepared')
    result=sp.run(['runuser','-u',ROLES['finish'],'--',PY,APP,case,'finish'],capture_output=True)
    assert result.returncode==74 and server.wait(timeout=3)==86 and SOCK.is_socket()
    target=Path(approved['target'])
    original_inode=target.stat().st_ino
    target.unlink()
    replacement=b'different synthetic test object\n'
    target.write_bytes(replacement)
    target.chmod(0o444)
    assert target.stat().st_ino!=original_inode
    record('fixture-replaced-link', original_inode=original_inode, replacement=describe(target))
    start()
    read(active,V2)
    read(target,replacement)
    assert held.read_bytes()==V1
    call(case,'finish','reconciliation-required')
    restart()
    call(case,'finish','reconciliation-required')
    read(target,replacement)
    stop()
    export=sp.check_output([PY,APP,'export'])
    events=[json.loads(line) for line in export.splitlines()]
    recovery=[e for e in events if e['case_id']==case and e['action']=='recover']
    assert len(recovery)==1 and recovery[0]['status']=='reconciliation-required'
    assert recovery[0]['details']['source']['sha256']!=recovery[0]['details']['target']['sha256']
    assert not any(e['case_id']==case and e['status'] in ('restored','link-confirmed') for e in events)
    (OUT/'restart-journal.jsonl').write_bytes(export)
    inspect(case,'recovery', status='reconciliation-required', unchanged='v2+replacement')
finally:
    if server and server.poll() is None:
        server.terminate()
        server.wait(timeout=3)
    LOG.close()
    SERVICE.close()
