from pathlib import Path
import sys
log=Path(sys.argv[1])
inode,offset=map(int,sys.argv[2:4])
parts=[p for p in log.parent.iterdir() if p==log or (p.name.startswith(log.name+".") and p.name.rsplit(".",1)[1].isdigit())]
parts.sort(key=lambda p:0 if p==log else int(p.name.rsplit(".",1)[1]),reverse=True)
started=False
with open(sys.argv[4],"wb") as out:
    for p in parts:
        with p.open("rb") as f:
            if not started:
                import os
                if os.fstat(f.fileno()).st_ino!=inode: continue
                started=True
                f.seek(offset)
            while chunk:=f.read(262144): out.write(chunk)
if not started: raise SystemExit("Audit start inode was no longer retained")
