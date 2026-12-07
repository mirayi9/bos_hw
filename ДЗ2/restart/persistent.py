import errno
import fcntl
import json
import os
from pathlib import Path
import pwd
import socket
import sqlite3
import stat
import struct
import sys
import time

from core import BASE, CASES, ROLES, SOCK, Case, describe, now, request

PLAN = dict(CASES, **{'restart-isolated': 'version', 'restart-conflict': 'busy',
                      'restart-hash': 'tamper', 'crash-link': 'version',
                      'crash-ambiguous': 'version'})
FIELDS = ('initial', 'review', 'approval', 'used', 'prepared')
RECORDS = BASE / 'records'
DB = RECORDS / 'state.sqlite3'


def optional_file(path):
    try:
        return describe(path)
    except FileNotFoundError:
        return None


def state(case):
    return {key: getattr(case, key) for key in FIELDS}


def same_object(expected, observed):
    return bool(expected and observed and all(
        expected[k] == observed[k] for k in ('device', 'inode', 'sha256', 'owner', 'mode')))


def add_event(db, event):
    db.execute('INSERT INTO events(body) VALUES (?)', (json.dumps(event),))


def complete(db, case, event):
    with db:
        db.execute('UPDATE cases SET state=?, pending=NULL WHERE id=?',
                   (json.dumps(state(case)), case.case))
        add_event(db, event)


def event_for(case, action, actor, **fields):
    return dict(timestamp=now(), monotonic_ns=time.monotonic_ns(), case_id=case,
                object_id=case+':policy', action=action, actor=actor, **fields)


def reconcile(db, case, intent):
    if intent.get('flagged'):
        return
    evidence = dict(intent_id=intent['id'], original_action=intent['action'],
                    initiating_uid=intent['uid'])
    if intent['action'] == 'finish':
        case.used = True
        source = optional_file(case.quarantine)
        target = optional_file(Path(intent['target']))
        expected = intent['source']
        evidence.update(source=source, target=target, expected=expected,
                        target_before=intent['target_before'],
                        decision_id=case.approval['decision_id'])
        if (intent['target_before'] is None and same_object(expected, source)
                and same_object(source, target)
                and source['sha256'] == case.approval['approved_sha256']):
            complete(db, case, event_for(case.case, 'recover', 'root',
                     status='link-confirmed', details=evidence))
            return
    # Keep the intent and fail closed until the case is examined externally.
    intent['flagged'] = True
    with db:
        db.execute('UPDATE cases SET pending=?, state=? WHERE id=?',
                   (json.dumps(intent), json.dumps(state(case)), case.case))
        add_event(db, event_for(case.case, 'recover', 'root',
                  status='reconciliation-required', details=evidence))


def require_root_path(path, mode):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != mode:
        raise RuntimeError(f'unexpected directory ownership or mode: {path}')


def initialize():
    with sqlite3.connect(DB) as db:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE cases(id TEXT PRIMARY KEY, kind TEXT, state TEXT, pending TEXT)')
        db.execute('CREATE TABLE events(seq INTEGER PRIMARY KEY, body TEXT NOT NULL)')
        for directory in ('work', 'recovered', 'quarantine', 'review'):
            (BASE/directory).mkdir(mode=0o700 if directory=='quarantine' else 0o755)
        with db:
            for name, kind in PLAN.items():
                case = Case(name, kind, fresh=True)
                db.execute('INSERT INTO cases VALUES(?, ?, ?, NULL)',
                           (name, kind, json.dumps(state(case))))


def handle(db, cases, roles, req, pid, uid, gid, crash_case):
    action, name = req['action'], req['case']
    case = cases.get(name)
    actor = pwd.getpwuid(uid).pw_name
    event = event_for(name, action, actor, pid=pid, uid=uid, gid=gid)
    pending = None
    if not case or roles.get(action) != uid:
        status, details = 'role-or-case-denied', {}
    else:
        blocked = db.execute('SELECT pending FROM cases WHERE id=?',(name,)).fetchone()[0]
        if blocked:
            status, details = 'reconciliation-required', {'intent_id': json.loads(blocked)['id']}
        else:
            executable_finish = action=='finish' and case.prepared and not case.used and case.approval
            if action in ('publish1', 'publish2', 'isolate') or executable_finish:
                pending = dict(id=f'{name}:{time.time_ns()}', action=action, uid=uid)
                if executable_finish:
                    dest = Path(case.approval['target'])
                    pending.update(target=str(dest), target_before=optional_file(dest),
                                   source=optional_file(case.quarantine),
                                   decision_id=case.approval['decision_id'])
                with db:
                    db.execute('UPDATE cases SET pending=? WHERE id=?',(json.dumps(pending), name))
                    add_event(db, dict(event, status='intent-durable', details=pending))
            status, details = case.execute(action, uid, req.get('observed'))
            if pending:
                details = dict(details, intent_id=pending['id'])
            if crash_case in ('crash-link', 'crash-ambiguous') and name == crash_case and action == 'finish' and status == 'restored':
                os._exit(86)
            event.update(status=status, details=details, service_ns=time.monotonic_ns()-event['monotonic_ns'])
            event['seq'] = db.execute('SELECT coalesce(max(seq),0)+1 FROM events').fetchone()[0]
            complete(db, case, event)
            return event
    event.update(status=status, details=details, service_ns=time.monotonic_ns()-event['monotonic_ns'])
    with db:
        event['seq'] = db.execute('SELECT coalesce(max(seq),0)+1 FROM events').fetchone()[0]
        add_event(db, event)
    return event


def serve(crash_case=None):
    if os.getuid() != 0:
        raise PermissionError('server requires root')
    os.umask(0o022)
    BASE.mkdir(mode=0o755, exist_ok=True)
    require_root_path(BASE, 0o755)
    RECORDS.mkdir(mode=0o700, exist_ok=True)
    require_root_path(RECORDS, 0o700)
    descriptor = os.open(RECORDS/'instance.lock', os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR, 0o600)
    with os.fdopen(descriptor, 'r+') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('Instance lock already held', file=sys.stderr)
            return 73
        if not DB.exists():
            initialize()
            DB.chmod(0o600)
        for directory in ('work', 'recovered', 'quarantine', 'review'):
            require_root_path(BASE/directory, 0o700 if directory=='quarantine' else 0o755)
        st = DB.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or stat.S_IMODE(st.st_mode) != 0o600:
            raise RuntimeError('unexpected database permissions')
        if SOCK.is_socket():
            SOCK.unlink()
        with sqlite3.connect(DB) as db, socket.socket(socket.AF_UNIX) as server:
            db.execute('PRAGMA synchronous=FULL')
            cases = {}
            rows = db.execute('SELECT id,kind,state,pending FROM cases').fetchall()
            if {r[0]:r[1] for r in rows} != PLAN:
                raise RuntimeError('unexpected case registry')
            for name, kind, saved, pending in rows:
                case = cases[name] = Case(name, kind, fresh=False)
                for key, value in json.loads(saved).items():
                    setattr(case, key, value)
                if pending:
                    reconcile(db, case, json.loads(pending))
            roles = {a: pwd.getpwnam(n).pw_uid for a,n in ROLES.items()}
            server.bind(str(SOCK))
            try:
                server.listen(8)
                SOCK.chmod(0o666)
                while True:
                    conn, _ = server.accept()
                    with conn, conn.makefile('rb') as stream:
                        conn.settimeout(1.0)
                        pid,uid,gid=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                        try:
                            req = json.loads(stream.readline(4096))
                            if not isinstance(req['action'],str) or not isinstance(req['case'],str):
                                continue
                        except (TypeError, KeyError, ValueError, TimeoutError):
                            continue
                        if req['action']=='stop' and uid==0:
                            return 0
                        if req['action']=='ping' and uid==0:
                            response={'status':'ready'}
                        else:
                            response=handle(db, cases, roles, req, pid, uid, gid, crash_case)
                        try:
                            conn.sendall((json.dumps(response)+'\n').encode())
                        except (BrokenPipeError, ConnectionResetError):
                            pass
            finally:
                SOCK.unlink(missing_ok=True)


def export():
    assert os.getuid()==0
    with sqlite3.connect(DB) as db:
        assert db.execute('PRAGMA integrity_check').fetchone()==('ok',)
        for seq, body in db.execute('SELECT seq,body FROM events ORDER BY seq'):
            print(json.dumps(dict(json.loads(body),seq=seq)))


if __name__ == '__main__':
    args = sys.argv[1:]
    if args[0]=='serve':
        raise SystemExit(serve(*args[1:]))
    if args==['export']:
        export()
    else:
        request(*args)
