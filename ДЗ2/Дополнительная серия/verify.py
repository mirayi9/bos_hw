import csv
import hashlib
import json
from pathlib import Path
from statistics import median

base=Path(__file__).parent
out=base/'out'
journal={r['seq']:r for r in map(json.loads,(out/'journal.jsonl').read_text().splitlines())}
ledger=list(map(json.loads,(out/'ledger.jsonl').read_text().splitlines()))
v1=b'v1: archived procedure; benign marker REVIEW\n'
v2=b'v2: approved current procedure\n'
roles=dict(publish1='dz2pub',isolate='dz2iso',publish2='dz2pub',review='dz2check',
           approve='dz2ok',prepare='dz2restore',finish='dz2restore')
def sha(data):
    return hashlib.sha256(data).hexdigest() if data else None

def interval(first,last):
    a,b=first['details']['transition_ns']
    c,d=last['details']['transition_ns']
    assert a<=b<=c<=d
    return tuple(x/1_000_000 for x in (d-b,c-b,d-a))

assert len((out/'boot-id.txt').read_text().strip())==36
for entry in (out/'guest-sources.sha256').read_text().splitlines():
    expected,name=entry.split('  ',1)
    assert hashlib.sha256((base/name).read_bytes()).hexdigest()==expected
assert len(ledger)==93
rows=[]
for kind in ('free','busy','version'):
    for idx in range(1,4):
        case=f'{kind}-{idx}'
        actual=[r for r in ledger if r['case']==case]
        work=[r for r in actual if r['area']=='work']
        stages=['publish1','isolate','prepare']+(['publish2'] if kind!='free' else [])+['review','approve','prepare','finish']
        expected=[v1,None,None]+([v2] if kind!='free' else [])+[None if kind=='free' else v2]*3+[v1 if kind=='free' else v2]
        assert [r['action'] for r in work]==stages
        recovered=[r for r in actual if r['area']=='recovered']
        assert len(recovered)==(len(stages) if kind=='version' else 0)
        events={}
        for i,r in enumerate(work):
            e=journal[r['event_seq']]
            assert (e['case_id'],e['action'],e['actor'])==(case,r['action'],roles[r['action']])
            assert e['monotonic_ns']<=r['pre_ns']<=r['post_ns'] and r['request_ns']>0
            assert e['status']==r['status']
            events[(e['action'],e['status'])]=e
            for record,value in [(r,expected[i])]+([(recovered[i],v1 if i==len(work)-1 else None)] if recovered else []):
                assert record['event_seq']==e['seq'] and record['actor']=='user' and record['uid']>0
                assert record['expected_sha256']==record['sha256']==sha(value)
                assert record['payload_hex']==(value.hex() if value else None)
                assert (record['rc'],record['errno'])==((0,None) if value else (1,2))
                expected_ids={action:f'{case}-{suffix}' for action,suffix in [('isolate','D1'),('review','D2'),('approve','A1')]
                              if action in stages[:i+1]}
                assert record['decision_ids']==expected_ids
        assert ('prepare','approval-required') in events and ('prepare','prepared') in events
        first=events['isolate','isolated']
        d2=events['review','verified']
        a1=events['approve','approved']
        end=events['finish','conflict' if kind=='busy' else 'restored']
        assert first['details']['decision_id']==d2['details']['parent_id']==a1['details']['initial_id']
        assert d2['details']['decision_id']==a1['details']['parent_id']
        assert a1['details']['decision_id']==end['details']['decision_id']
        if kind=='busy':
            assert end['details']['errno']==17 and 'transition_ns' not in end['details']
        endpoint=end if kind=='free' else events['publish2','published']
        gap=interval(first,endpoint)
        backup=interval(first,end) if kind!='busy' else (None,None,None)
        for event in (events['publish1','published'],first,endpoint,end):
            details=event['details']
            a,b=details.get('transition_ns') or details['attempt_ns']
            assert event['monotonic_ns']<=a<=b<=event['monotonic_ns']+event['service_ns']
        row=dict(case=case,kind=kind,work_est_ms=gap[0],work_low_ms=gap[1],work_high_ms=gap[2],
                 v1_est_ms=backup[0],v1_low_ms=backup[1],v1_high_ms=backup[2])
        for action in ('isolate','review','approve','prepare','finish'):
            row[f'{action}_request_ms']=next(r['request_ns']/1e6 for r in reversed(work) if r['action']==action)
        rows.append(row)
with (out/'metrics.csv').open('w',newline='') as fp:
    writer=csv.DictWriter(fp,fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
for kind in ('free','busy','version'):
    subset=[r for r in rows if r['kind']==kind]
    for key in list(rows[0])[2:]:
        data=[r[key] for r in subset if r[key] is not None]
        if data:
            print(f'{kind} {key} {median(data):.3f} [{min(data):.3f}..{max(data):.3f}]')
print(f'{len(rows)} cases / {len(ledger)} independent reads / {len(journal)} SQLite events')
