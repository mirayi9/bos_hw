import json,re,statistics,time
from pathlib import Path
import sys
base=Path(sys.argv[1])
for path in sorted(base.glob("*.raw")):
    ledger=[json.loads(line) for line in path.with_suffix(".matches.jsonl").read_text().splitlines()]
    queries=[o for o in ledger if o["kind"] in {"mode","rename","unlink","crit-write"}][::3]
    patterns=[b'name="'+o["path"].encode()+b'"' for o in queries]
    samples=[]
    answers=None
    for _ in range(7):
        t=time.perf_counter_ns()
        data=path.read_bytes()
        answers=[]
        for p in patterns:
            start=0
            found=set()
            while (hit:=data.find(p,start))!=-1:
                begin=data.rfind(b"\n",0,hit)+1
                end=data.find(b"\n",hit)
                line=data[begin:end]
                m=re.search(rb"audit\([\d.]+:(\d+)\)",line)
                if line.startswith(b"type=PATH ") and m:
                    found.add(m[1].decode())
                start=hit+len(p)
            answers.append(sorted(found))
        samples.append((time.perf_counter_ns()-t)/1e6)
    for o,found in zip(queries,answers): assert o["serials"] and set(o["serials"]).issubset(found),o
    data=dict(samples_ms=samples,median_ms=statistics.median(samples),
              matches=[dict(path=o["path"],path_serials=s,expected_serials=o["serials"]) for o,s in zip(queries,answers)])
    path.with_suffix(".file-lookup.json").write_text(json.dumps(data,indent=2)+"\n")
    print(path.stem,len(queries),round(data["median_ms"],3))
