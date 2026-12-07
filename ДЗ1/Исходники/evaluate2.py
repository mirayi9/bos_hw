import json,re,statistics,sys,time
from pathlib import Path
src,base,codes=map(Path,sys.argv[1:4])
key=sys.argv[4]
code={x.split()[0]:x.split()[1] for x in codes.read_text().splitlines() if re.match(r"^\d+\s+\S+$",x)}
def lines(path): return path.read_bytes().split(b"\n")
event={}
for row in lines(src):
    m=re.search(rb"audit\([\d.]+:(\d+)\)",row)
    if m: event.setdefault(m[1].decode(),[]).append(row)
index={}
selected={}
for serial,rows in event.items():
    sr=next((x for x in rows if x.startswith(b"type=SYSCALL ") and ('key="'+key+'"').encode() in x),None)
    if sr is None: continue
    selected[serial]=rows
    f=dict(re.findall(r'(\w+)=("[^"]*"|[^ ]+)',sr.split(b"\x1d")[0].decode()))
    paths=[]
    for row in rows:
        if row.startswith(b"type=PATH "):
            m=re.search(rb'name="([^"]+)"',row)
            if m: paths.append(m[1].decode())
    for path in set(paths): index.setdefault(path,[]).append((serial,f,paths))
raw=base.with_suffix(".raw")
raw.write_bytes(b"".join(row+b"\n" for rows in selected.values() for row in rows))
items=[json.loads(line) for line in base.with_suffix(".jsonl").read_text().splitlines()]
def match_kind(o,f,paths):
    s=code.get(f["syscall"])
    kind=o["kind"]
    if kind.endswith(("read","write")) or kind=="deny":
        if s not in {"open","openat"}: return False
        flags=int(f["a1" if s=="open" else "a2"],16)
        if flags&3 != (1 if kind.endswith("write") else 0): return False
    elif kind=="mode" and s not in {"chmod","fchmodat","fchmodat2"}: return False
    elif kind=="rename" and (s not in {"rename","renameat","renameat2"} or o["destination"] not in paths): return False
    elif kind=="unlink" and s not in {"unlink","unlinkat"}: return False
    return f["success"]==("yes" if o["expected_success"] else "no") and (o["expected_success"] or f.get("exit")== "-13")
summary={}
negative=0
for o in items:
    expected=o["success"]==o["expected_success"] and o["state_ok"]
    pool=[(serial,f) for serial,f,paths in index.get(o["path"],[]) if match_kind(o,f,paths)]
    def actor(f,delta=0): return all(int(f[k])==o[k]+delta for k in ("uid","euid","fsuid"))
    good=[(serial,f) for serial,f in pool if actor(f)]
    if good and not any(actor(f,1) for _,f in pool): negative+=1
    k=f"{o['uid']}/{o['kind']}"
    c=summary.setdefault(k,dict(operations=0,expected=0,matched=0,mismatch=0,ambiguous=0))
    c["operations"]+=1
    c["expected"]+=int(expected)
    c["matched"]+=int(expected and len(good)==1)
    c["mismatch"]+=int(bool(pool) and not good)
    c["ambiguous"]+=int(len(good)>1)
    o["serials"]=[serial for serial,_ in good]
    o["audit_context"]=[{k:f[k] for k in ("uid","euid","fsuid","auid","ses")} for _,f in good]
base.with_suffix(".matches.jsonl").write_text("".join(json.dumps(o)+"\n" for o in items))
queries=[o["path"].encode() for o in items if o["kind"] in {"mode","rename","unlink","crit-write"}][::3]
patterns=[b'name="'+q+b'"' for q in queries]
timings=[]
for _ in range(7):
    t=time.perf_counter_ns()
    content=raw.read_bytes()
    answers=[content.count(p) for p in patterns]
    timings.append((time.perf_counter_ns()-t)/1e6)
info=dict(events=len(selected),records=sum(map(len,selected.values())),bytes=raw.stat().st_size,
          coverage=summary,wrong_uid_negative_controls=negative,
          query_count=len(queries),search_ms=timings,search_median_ms=statistics.median(timings))
base.with_suffix(".metrics.json").write_text(json.dumps(info,indent=2)+"\n")
print(base.name,info["events"],info["bytes"],sum(v["matched"] for k,v in summary.items() if not k.split("/")[1].startswith("bg-")),round(info["search_median_ms"],3))
