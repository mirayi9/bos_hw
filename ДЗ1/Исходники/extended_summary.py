import json,re,statistics as st,sys
from pathlib import Path
from collections import defaultdict
base=Path(sys.argv[1])
rows=[]
kinds=("bg-read","bg-write","crit-read","crit-write","mode","rename","unlink","deny")
for f in sorted(base.glob("*.metrics.json")):
    tag=f.name.removesuffix(".metrics.json")
    m=json.loads(f.read_text())
    c=m["coverage"]
    by_kind={k:[sum(v[field] for name,v in c.items() if name.split("/")[1]==k) for field in ("operations","expected","matched","mismatch","ambiguous")] for k in kinds}
    item=base/tag
    def read(s): return Path(str(item)+s).read_text()
    def report(s):
        return {k:int(re.search(rf"^{k} (\d+)$",read(s),re.M)[1]) for k in ("lost","backlog")}
    before=report(".before.audit")
    after=report(".after.audit")
    elapsed=int(read(".elapsed-ms"))
    cpu=sum(map(int,read(".after.cpu").split()))-sum(map(int,read(".before.cpu").split()))
    io=int(read(".after.io").split()[1])-int(read(".before.io").split()[1])
    system=[int(a)-int(b) for a,b in zip(read(".after.system").split()[1:],read(".before.system").split()[1:])]
    duration=elapsed/1000
    count=sum(v[0] for v in by_kind.values())
    rows.append(dict(tag=tag,kinds=by_kind,roles=c,count=count,duration=duration,rate=count/duration,
      cpu_ticks=cpu,write_bytes=io,system_ticks=system[2]+system[5]+system[6],
      before=before,after=after,lost_delta=after["lost"]-before["lost"],
      raw_bytes=m["bytes"],records=m["records"],events=m["events"],negative=m["wrong_uid_negative_controls"],
      search=m["search_median_ms"],search_min=min(m["search_ms"]),search_max=max(m["search_ms"])))
(base/"extended-summary.json").write_text(json.dumps(rows,indent=2)+"\n")
print("RUN       ops     sec events critical deny  lost  cpu")
for r in rows:
    cs=[r["kinds"][k] for k in ("crit-write","mode","rename","unlink")]
    print(f"{r['tag']:10} {r['count']:5} {r['duration']:5.1f} {r['events']:6} {sum(v[2] for v in cs):3}/{sum(v[0] for v in cs):2} {r['kinds']['deny'][2]:3}/{r['kinds']['deny'][0]:2} {r['lost_delta']:4} {r['cpu_ticks']:4}")
