import datetime
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import socket
import struct
import sys
import time

BASE = Path(os.environ.get('DZ2_BASE', '/var/tmp/dz2-persistent'))
SOCK = BASE / 'control'
NAME = 'policy.txt'
V1 = b'v1: archived procedure; benign marker REVIEW\n'
V2 = b'v2: approved current procedure\n'
ROLES = dict(publish1='dz2pub', publish2='dz2pub', isolate='dz2iso',
             review='dz2check', approve='dz2ok', prepare='dz2restore',
             finish='dz2restore')
CASES = {f'{kind}-{i}': kind for kind in ('free', 'busy', 'version')
         for i in range(1, 4)}
CASES.update(race='race', tamper='tamper', uncertain='uncertain')


def digest(content):
    return hashlib.sha256(content).hexdigest()


def describe(path):
    st = path.stat()
    return dict(path=str(path), sha256=digest(path.read_bytes()),
                owner=st.st_uid, mode=oct(st.st_mode & 0o777),
                mtime_ns=st.st_mtime_ns, inode=st.st_ino, device=st.st_dev)


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec='milliseconds')


class Case:
    def __init__(self, case, kind, fresh):
        self.case = case
        self.kind = kind
        self.work = BASE / 'work' / case / NAME
        self.quarantine = BASE / 'quarantine' / f'{case}-v1'
        self.recovered = BASE / 'recovered' / case / f'v1-{digest(V1)}.txt'
        self.review_copy = BASE / 'review' / case / 'v1.txt'
        if fresh:
            self.review_copy.parent.mkdir(mode=0o700)
            reviewer = pwd.getpwnam('dz2check')
            os.chown(self.review_copy.parent, 0, reviewer.pw_gid)
            self.review_copy.parent.chmod(0o750)
            self.work.parent.mkdir()
            self.recovered.parent.mkdir()
        self.initial = self.review = self.approval = None
        self.used = self.prepared = False

    def execute(self, action, actor, observed=None):
        data = {}
        if action in ('publish1', 'publish2'):
            content = V1 if action == 'publish1' else V2
            stage = BASE / 'quarantine' / f'{self.case}-stage'
            with stage.open('xb') as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            stage.chmod(0o444)
            try:
                before = time.monotonic_ns()
                os.link(stage, self.work)
                after = time.monotonic_ns()
            except FileExistsError:
                return 'conflict', {'errno': errno.EEXIST}
            finally:
                stage.unlink()
            return 'published', dict(version_id='v1' if action == 'publish1' else 'v2',
                                     file=describe(self.work), transition_ns=[before, after])
        if action == 'isolate':
            if self.initial or not self.work.exists() or b'REVIEW' not in self.work.read_bytes():
                return 'marker-or-state-mismatch', data
            self.initial = self.case + '-D1'
            before = time.monotonic_ns()
            self.work.rename(self.quarantine)
            after = time.monotonic_ns()
            self.review_copy.write_bytes(self.quarantine.read_bytes())
            self.review_copy.chmod(0o440)
            os.chown(self.review_copy, 0, pwd.getpwnam('dz2check').pw_gid)
            return 'isolated', dict(decision_id=self.initial, reason='benign REVIEW marker',
                                    file=describe(self.quarantine), transition_ns=[before, after])
        if action == 'review':
            if not self.initial or self.review:
                return 'review-invalid-state', data
            valid = observed == digest(V1) and observed == digest(self.review_copy.read_bytes()) and self.kind != 'uncertain'
            self.review = dict(decision_id=self.case + '-D2', parent_id=self.initial,
                               observation_sha256=observed, expected_sha256=digest(V1),
                               provenance='unknown' if self.kind == 'uncertain' else 'synthetic baseline',
                               valid=valid, file=describe(self.review_copy))
            return ('verified' if valid else 'uncertain'), self.review
        if action == 'approve':
            if not self.review or not self.review['valid'] or self.approval:
                return 'review-required', data
            self.approval = dict(decision_id=self.case + '-A1', parent_id=self.review['decision_id'],
                                 initial_id=self.initial, approved_sha256=digest(V1),
                                 target=str(self.recovered if self.kind == 'version' else self.work))
            return 'approved', self.approval
        if self.used:
            return 'already-used', self.approval
        if not self.approval:
            return 'approval-required', data
        if action == 'prepare':
            self.prepared = True
            return 'prepared', dict(self.approval, target_present=Path(self.approval['target']).exists())
        if not self.prepared:
            return 'prepare-required', data
        self.used = True
        actual = describe(self.quarantine)
        if actual['sha256'] != self.approval['approved_sha256']:
            return 'hash-mismatch', dict(self.approval, actual=actual)
        dest = Path(self.approval['target'])
        try:
            before = time.monotonic_ns()
            os.link(self.quarantine, dest)
            after = time.monotonic_ns()
        except FileExistsError:
            after = time.monotonic_ns()
            return 'conflict', dict(self.approval, errno=errno.EEXIST, attempt_ns=[before, after],
                                    current=describe(dest), quarantine=actual)
        return 'restored', dict(self.approval, file=describe(dest), quarantine=actual, transition_ns=[before, after])


def request(case, action):
    req = dict(case=case, action=action)
    if action == 'review' and pwd.getpwuid(os.getuid()).pw_name == 'dz2check':
        req['observed'] = digest((BASE / 'review' / case / 'v1.txt').read_bytes())
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(str(SOCK))
        with client.makefile('rwb') as stream:
            stream.write((json.dumps(req) + '\n').encode())
            stream.flush()
            reply = stream.readline()
            if not reply and action != 'stop':
                raise SystemExit(74)
            print(reply.decode().strip())
