"""Cross-check gateway evidence, VM reboot states and guest export hashes."""
import hashlib
import json
from pathlib import Path
import ipaddress

base=Path(__file__).parent
exports=base/'Экспорт'
server=exports/'alt-server'
work=exports/'alt-workstation'


def read(path):
    return path.read_text(encoding='utf-8-sig')


def rows(path):
    return [json.loads(line) for line in read(path).splitlines() if line.startswith('{')]


def links(events, client, status, code, reason, profile):
    for access in events:
        if (access.get('device'),access.get('principal'),access.get('path'),access.get('status'),access.get('http')) != (
                client,'Administrator@BOS.TEST','/resource',status,code):
            continue
        for report in events:
            if report.get('request')!=access.get('measurement') or report.get('path')!='/report':
                continue
            if (report['device']==client and report['status']==status and
                    reason in str(report['detail']) and tuple(report['profile'][k] for k in ('auditd','aslr','wget'))==profile):
                assert bool(access.get('resource'))==(code==200)
                assert report['time']<access['time']
                print(reason,report['request'],access['request'],code)
                return access
    raise AssertionError((client,status,reason,profile))


old=rows(server/'gateway-before.log')
new=rows(server/'gateway-after.log')
links(old,'alt-workstation','DENY',403,'P01 auditd=inactive',('inactive',2,'1.25.0'))
links(old,'alt-workstation','DENY',403,'P03 Wget=1.24.5',('active',2,'1.24.5'))
for group in ('p01','p03'):
    restored=rows(work/f'{group}-fix-report.log')[0]['request']
    assert any(r.get('measurement')==restored and r['path']=='/resource' and r['http']==200
               and r['principal']=='Administrator@BOS.TEST' and r.get('resource') for r in old)
for name,state in [('p01-off.txt','inactive'),('p01-on.txt','active')]:
    content=read(work/name)
    assert 'enabled 1' in content and f'ActiveState={state}' in content
original=read(work/'before.rpm-list').splitlines()
changed=read(work/'during.rpm-list').splitlines()
assert read(work/'before.rpm-list')==read(work/'after.rpm-list')
assert set(original)-set(changed)=={'wget-1.25.0-alt6.x86_64'}
assert set(changed)-set(original)=={'wget-1.24.5-alt4.x86_64'}
assert 'BASELINE_RESTORED' in read(work/'p03-restore.log')
assert read(work/'p03-verified.log').count('Signature, key ID 925e1ff4: OK')>=4
for d in sorted(path for path in exports.iterdir() if path.is_dir()):
    first=read(d/'boot.before').strip()
    last=read(d/'boot.after').strip()
    assert first!=last and len(first)==len(last)==36
    state=read(d/'postboot.txt')
    assert 'Leap status     : Normal' in state
    assert 'NTPSynchronized=yes' in state
    assert 'alt-server.bos.test.' in state
    if d.name=='alt-server':
        assert '192.168.77.10:123' in state and '192.168.77.10:18443' in state
        assert '208 Access allowed' in state and '209 Access denied' in state
        assert 'enabled' in state and 'ALT-WORKSTATION$' in state and 'ALT-STATION$' in state
    else:
        assert '^* 192.168.77.10' in state and 'Join is OK' in state
        assert 'pam_sss(login:auth): authentication success' in read(d/'pam-after.log')
    for declared in d.glob('*.sha256'):
        for line in read(declared).splitlines():
            sha,name=line.split('  ',1)
            assert Path(name).name==name
            assert hashlib.sha256((d/name).read_bytes()).hexdigest()==sha,(d,name)
    print(d.name, first, '->',last)
for device in ('alt-station','alt-workstation'):
    blocked=next(r for r in new if r.get('device')==device and r.get('path')=='/resource'
                 and r.get('measurement') is None and r.get('principal')=='Administrator@BOS.TEST'
                 and r.get('status')=='NO_FRESH_RESULT' and r.get('http')==403)
    allowed=links(new,device,'ALLOW',200,'P04 all checks passed',('active',2,'1.25.0'))
    assert blocked['time']<allowed['time']
    print('fail closed on cold cache',device,blocked['request'])
denied=links(new,'alt-workstation','DENY',403,'P02 ASLR=0',('active',0,'1.25.0'))
assert any(r.get('device')=='alt-workstation' and r.get('path')=='/resource' and
           r.get('status')=='ALLOW' and r['time']>denied['time'] for r in new)
print('Final evidence verified')
