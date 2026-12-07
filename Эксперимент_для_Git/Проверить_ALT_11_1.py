import re
from pathlib import Path

root = Path(__file__).parent / 'Контроль ALT 11.1'
def read(p):
    return p.read_text(encoding='utf-8-sig')

ad = root / 'alt-server'
assert set(read(ad / 'ad-before.txt').split()) == {'ALT-SERVER$'}
assert set(read(ad / 'ad-between.txt').split()) == {'ALT-SERVER$', 'BOS98-11B$'}
assert set(read(ad / 'ad-after.txt').split()) == {'ALT-SERVER$', 'BOS98-11A$', 'BOS98-11B$'}
machine_ids = set()
for label, aslr, ip in [('a',2,20),('b',0,21)]:
    guest = root / f'bos98-11{label}'
    initial = read(guest / 'prejoin.log')
    baseline = read(guest / 'join-baseline.txt')
    assert re.search(r'(?m)^local$', initial)
    assert 'NO_KEYTAB' in initial and 'Join to domain is not valid' in initial
    machine_ids.add(re.search(r'(?m)^([a-f0-9]{64})  /etc/machine-id$', initial).group(1))
    assert f'192.168.77.{ip}/24' in baseline and f'= {aslr}' in baseline
    assert 'ALT Workstation 11.1 (Prometheus)' in baseline
    assert 'wget-1.25.0-alt4.x86_64' in baseline and re.search(r'(?m)^active$', baseline)
    assert 'join_rc=0' in read(guest/'join.log') and 'Join is OK' in read(guest/'after.txt')
    assert 'pam_sss(login:auth): authentication success' in read(guest/'pam-login.log')
    name = f'BOS98-11{label.upper()}'
    assert f'sAMAccountName: {name}$' in read(ad/f'ad-11{label}.txt')
    print(f'{name} ALT 11.1 / ASLR={aslr} / join=0 / testjoin=OK / PAM=OK')
assert len(machine_ids) == 2
print('ALT 11.1 L1 evidence verified')
