import csv
import os
import json
import subprocess as sp
import time
from pathlib import Path
from statistics import median

from core import BASE, CASES, NAME, ROLES, V1, V2, digest, now

OUT = Path(os.environ['DZ2_OUT'])
SCRIPT = str(Path(__file__).with_name('persistent.py'))
metrics = []


def as_user(actor, *cmd):
    return sp.run(['runuser', '-u', actor, '--', *cmd], capture_output=True)


with (OUT / 'observations.jsonl').open('w', encoding='utf-8') as log:
    def record(**data):
        log.write(json.dumps(dict(timestamp=now(), **data))+'\n')
        log.flush()

    def call(case, action, expected, actor=None):
        actor = actor or ROLES[action]
        start = time.monotonic_ns()
        process = as_user(actor, 'python3', SCRIPT, case, action)
        ms = (time.monotonic_ns()-start)/1e6
        if process.returncode:
            raise RuntimeError(process.stderr.decode())
        event = json.loads(process.stdout)
        record(case=case, expected=expected, event=event, elapsed_ms=ms)
        assert event['actor'] == actor and event['status'] == expected, event
        return event, ms

    def read(case, expected, path=None, actor='user', failure=None):
        path = path or BASE/'work'/case/NAME
        result = as_user(actor, 'cat', str(path))
        observed = digest(result.stdout) if result.returncode == 0 else None
        record(case=case, path=str(path), actor=actor, expected_sha256=digest(expected) if expected else None,
               observed_sha256=observed, rc=result.returncode, stderr=result.stderr.decode())
        if expected is None:
            assert result.returncode != 0 and failure.encode() in result.stderr, result
        else:
            assert result.returncode == 0 and result.stdout == expected, result

    for case, kind in CASES.items():
        call(case, 'publish1', 'published')
        read(case, V1)
        isolation, isolation_ms = call(case, 'isolate', 'isolated')
        read(case, None, failure='No such file')
        if case == 'free-1':
            read(case, None, BASE/'quarantine'/f'{case}-v1', failure='Permission denied')
            call(case, 'approve', 'role-or-case-denied', 'dz2iso')
            call(case, 'publish2', 'role-or-case-denied', 'dz2check')
            call(case, 'approve', 'role-or-case-denied', 'user')
            call(case, 'review', 'role-or-case-denied', 'dz2ok')
            change = as_user('user', 'touch', str(BASE/'records'/'bad'))
            assert change.returncode != 0 and b'Permission denied' in change.stderr
            record(case=case, actor='user', operation='write records', rc=change.returncode,
                   stderr=change.stderr.decode())
        call(case, 'prepare', 'approval-required')
        v2 = None
        if kind in ('busy', 'version', 'uncertain', 'tamper'):
            v2, _ = call(case, 'publish2', 'published')
            read(case, V2)
        review, review_ms = call(case, 'review', 'uncertain' if kind == 'uncertain' else 'verified')
        if kind == 'uncertain':
            call(case, 'approve', 'review-required')
            call(case, 'prepare', 'approval-required')
            read(case, V2)
            assert (BASE/'quarantine'/f'{case}-v1').read_bytes() == V1
            print(f'{case:12} approval withheld; v2 readable; original kept', flush=True)
            continue
        approval, _ = call(case, 'approve', 'approved')
        prepare, _ = call(case, 'prepare', 'prepared')
        if kind == 'race':
            assert not prepare['details']['target_present']
            v2, _ = call(case, 'publish2', 'published')
            read(case, V2)
        if kind == 'tamper':
            path = BASE/'quarantine'/f'{case}-v1'
            path.write_bytes(b'changed after approval\n')
            record(case=case, actor='root-test-fixture', path=str(path), observation='controlled mutation',
                   sha256=digest(path.read_bytes()))
        expected = 'conflict' if kind in ('busy', 'race') else 'hash-mismatch' if kind == 'tamper' else 'restored'
        outcome, outcome_ms = call(case, 'finish', expected)
        call(case, 'finish', 'already-used')
        read(case, V2 if v2 else V1)
        if kind == 'version':
            read(case, V1, Path(approval['details']['target']))
        if kind != 'tamper':
            assert (BASE/'quarantine'/f'{case}-v1').read_bytes() == V1
        assert approval['details']['parent_id'] == review['details']['decision_id']
        assert review['details']['parent_id'] == isolation['details']['decision_id']
        assert outcome['details']['decision_id'] == approval['details']['decision_id']
        since = lambda later: (later['monotonic_ns'] + later['service_ns'] -
                               isolation['monotonic_ns'] - isolation['service_ns']) / 1e6
        metrics.append(dict(case=case, strategy='version' if kind == 'version' else 'original',
                            result=expected, working='v2' if v2 else 'v1',
                            isolation_ms=round(isolation_ms,3), review_ms=round(review_ms,3),
                            return_attempt_ms=round(outcome_ms,3),
                            working_gap_ms=round(since(v2 or outcome),3),
                            old_available_ms=round(since(outcome),3) if expected == 'restored' else '',
                            working_sha256=digest(V2 if v2 else V1),
                            return_path=approval['details']['target'] if expected == 'restored' else ''))
        print(f'{case:12} {expected:14} working={metrics[-1]["working"]}  {approval["details"]["decision_id"]}', flush=True)

with (OUT/'metrics.csv').open('w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=list(metrics[0]))
    writer.writeheader()
    writer.writerows(metrics)
for prefix in ('free', 'busy', 'version'):
    values = [row for row in metrics if row['case'].startswith(prefix+'-')]
    for name in ('isolation_ms', 'review_ms', 'return_attempt_ms', 'working_gap_ms', 'old_available_ms'):
        numbers = [row[name] for row in values if row[name] != '']
        if numbers:
            print(f'{prefix} {name} median={median(numbers):.3f} range={min(numbers):.3f}..{max(numbers):.3f}')
