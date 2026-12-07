"""Verify the exported evidence without guest credentials."""
import datetime
import json
from pathlib import Path
import subprocess
import sys

BASE = Path(__file__).parent
EXPORT = BASE / 'Экспорт'
SERVER = EXPORT / 'alt-server'
rows = [json.loads(line) for line in (SERVER/'gateway-server.log').read_text(encoding='utf-8').splitlines()
        if line.startswith('{')]
v2 = [r for r in rows if r.get('policy')=='BOS98-2026-12-01.v2']
reports = {r['request']:r for r in v2 if r['path']=='/report'}
resource = [r for r in v2 if r['path']=='/resource' and r.get('principal')=='Administrator@BOS.TEST']


def time(row):
    return datetime.datetime.fromisoformat(row['time'])


def linked(device, status, code, *, aslr=None, reason=None):
    hits=[]
    for r in resource:
        measurement=reports.get(r.get('measurement'))
        if (r['device'],r['status'],r['http'])!=(device,status,code) or not measurement:
            continue
        if measurement['device']!=device or measurement['status']!=status:
            continue
        if aslr is not None and (measurement['profile']['aslr']!=aslr or
                                 measurement['profile']['auditd']!='active' or
                                 measurement['profile']['wget']!='1.25.0'):
            continue
        if reason and reason not in str(measurement['detail']):
            continue
        assert time(measurement)<=time(r)
        assert bool(r.get('resource'))==(code==200)
        hits.append((measurement,r))
    assert hits,(device,status,code,aslr,reason)
    return hits[0]


station=linked('alt-station','ALLOW',200,aslr=2)
denied=linked('alt-workstation','DENY',403,aslr=0,reason='P02 ASLR=0')
fixed=linked('alt-workstation','ALLOW',200,aslr=2)
error=linked('alt-workstation','ERROR',403,reason='collector reports measurement error')
foreign=linked('alt-workstation','ERROR',403,reason='device or policy mismatch')
assert time(denied[1])<time(fixed[1])<time(error[1])<time(foreign[1])
expired=next(r for r in resource if r['device']=='alt-station' and r['status']=='NO_FRESH_RESULT'
             and r.get('measurement')==station[0]['request'] and
             (time(r)-time(station[0])).total_seconds()>=60)
replay=next(r for r in v2 if r['device']=='alt-station' and r['path']=='/report'
            and r['status']=='REJECTED' and r['http']==409 and time(r)>time(expired))
after_replay=next(r for r in resource if r['status']=='NO_FRESH_RESULT' and r['device']=='alt-station'
                  and r.get('measurement')==station[0]['request'] and time(r)>time(replay))
assert any(r['status']=='NO_FRESH_RESULT' and r['http']==403 and r.get('measurement') is None
           for r in rows if r.get('path')=='/resource')
assert any(r['status']=='AUTH_REQUIRED' and r['http']==401 for r in v2)
pending=next(r for r in resource if r['device']=='alt-station' and r['status']=='NO_FRESH_RESULT'
             and r.get('measurement') is None and time(r)>time(after_replay))
last_allow=max((r for r in resource if r['device']=='alt-station' and r['status']=='ALLOW'
                and time(r)<time(pending)),key=time)
assert (time(pending)-time(last_allow)).total_seconds()<60
assert any(r['device']=='alt-station' and r['status']=='ISSUED' and
           time(last_allow)<time(r)<time(pending) for r in v2)
print('pending-after-allow',last_allow['request'],pending['request'],pending['http'])
assert any(r['status']=='NO_ROUTE' and r['http']==404 and r['path']=='/backend' for r in v2)
assert any(r['status']=='TLS_FAILURE' and r.get('peer')=='192.168.77.21' for r in rows)
assert 'Could not resolve host' in (EXPORT/'alt-station'/'bos98-access.log').read_text()
assert 'ALT-STATION$' in (SERVER/'ad-computers.txt').read_text()
assert 'ALT-WORKSTATION$' in (SERVER/'ad-computers.txt').read_text()
for client in ('alt-station','alt-workstation'):
    d=EXPORT/client
    assert 'join_rc=0' in (d/'bos98-join.log').read_text()
    assert 'Join is OK' in (d/'postjoin-state.txt').read_text()
    assert 'administrator' in (d/'pam-login.log').read_text().lower()
    assert len((d/'bos98-baseline.txt').read_text().splitlines())>1000
assert len((SERVER/'bos98-baseline.txt').read_text().splitlines())>1000
for check, pair in [('compliant',station),('noncompliant',denied),('corrected',fixed),
                    ('measurement-error',error),('foreign-device',foreign)]:
    measurement,access=pair
    print(check, measurement['request'],access['request'],access['http'],access['principal'])
print('expired',expired['request'],expired['http'],expired['time'])
print('replay',replay['request'],replay['http'],'next-access',after_replay['request'],after_replay['http'])
print('Evidence checks passed')

final_check = BASE / 'Финальная проверка' / 'Проверить_финал.py'
if final_check.is_file():
    subprocess.run([sys.executable, str(final_check)], check=True)
