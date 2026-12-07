import argparse, hashlib, json, os, time
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("phase",choices=["prepare","run"])
p.add_argument("root",type=Path)
p.add_argument("role")
p.add_argument("uid",type=int)
p.add_argument("gid",type=int)
p.add_argument("--count",type=int,default=4050)
a=p.parse_args()
spec=[("bg-read",4*a.count//5),("bg-write",a.count//5),("crit-read",15),
      ("crit-write",12),("mode",12),("rename",12),("unlink",12),("deny",6)]
initial=b"initial\n"
start=time.monotonic()
i=0
identity=dict(uid=os.getuid(),euid=os.geteuid(),fsuid=int(next(x for x in Path("/proc/self/status").read_text().splitlines() if x.startswith("Uid:")).split()[4]))
for kind,n in spec:
    leaf=a.root/("background" if kind.startswith("bg-") else "critical")/a.role
    if a.phase=="prepare":
        leaf.mkdir(exist_ok=True,parents=True)
        leaf.parent.chmod(0o755)
        os.chown(leaf,a.uid,a.gid)
        leaf.chmod(0o755)
    for index in range(n):
        path=leaf/f"{kind}-{index:05}"
        new=path.with_suffix(".moved")
        if a.phase=="prepare":
            path.write_bytes(initial)
            if kind!="deny":
                os.chown(path,a.uid,a.gid)
            path.chmod(0 if kind=="deny" else 0o600)
            continue
        i+=1
        if i%18==0:
            time.sleep(max(0,start+i/405-time.monotonic()))
        row={**identity,"kind":kind,"path":str(path),"destination":str(new),"expected_success":kind!="deny"}
        row["start_ns"]=time.time_ns()
        try:
            if kind.endswith("read") or kind=="deny":
                row["state_ok"]=path.read_bytes()==initial
            elif kind.endswith("write"):
                with path.open("ab") as f:
                    f.write(b"update\n")
                row["state_ok"]=True
                if kind=="crit-write":
                    row["observed_hash"]=hashlib.sha256(path.read_bytes()).hexdigest()
                    row["expected_hash"]=hashlib.sha256(initial+b"update\n").hexdigest()
                    row["state_ok"]=row["observed_hash"]==row["expected_hash"]
            elif kind=="mode":
                path.chmod(0o640)
                row["observed_mode"]=oct(path.stat().st_mode & 0o777)
                row["state_ok"]=row["observed_mode"]=="0o640"
            elif kind=="rename":
                path.rename(new)
                row["source_absent"]=not path.exists()
                row["destination_present"]=new.is_file()
                row["state_ok"]=row["source_absent"] and row["destination_present"]
            elif kind=="unlink":
                path.unlink()
                row["state_ok"]=not path.exists()
            row["success"]=True
        except OSError as e:
            row.update(success=False,errno=e.errno,state_ok=(kind=="deny" and e.errno==13))
        row["end_ns"]=time.time_ns()
        print(json.dumps(row),flush=False)
