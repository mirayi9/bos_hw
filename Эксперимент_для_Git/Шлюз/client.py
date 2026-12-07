#!/usr/bin/python3
import json
from pathlib import Path
import socket
import subprocess
import sys

CONFIG = Path('/etc/bos98')
PENDING = Path('/run/bos98-last-report.json')
BASE = 'https://alt-server.bos.test:18443'


def curl(path, purpose, payload=None, auth=False):
    args = ['curl','-sS','--noproxy','*','--max-time','12',
            '--cacert',str(CONFIG/'ca.crt')]
    if purpose:
        args += ['--cert',str(CONFIG/(purpose+'.crt')),'--key',str(CONFIG/(purpose+'.key'))]
    if auth:
        args += ['--negotiate','-u',':']
    if payload is not None:
        args += ['-H','Content-Type: application/json','--data-binary','@-']
    args += ['-w','\nHTTP=%{http_code}\n',BASE+path]
    response=subprocess.run(args,input=json.dumps(payload) if payload is not None else None,
                            capture_output=True,text=True)
    if response.returncode:
        print(response.stderr.strip(),file=sys.stderr)
        print(f'transport_rc={response.returncode}')
    return response.stdout


def measure():
    audit=subprocess.run(['systemctl','is-active','auditd'],capture_output=True,text=True)
    if (audit.returncode,audit.stdout.strip()) not in ((0,'active'),(3,'inactive'),(3,'failed')):
        raise ValueError('audit measurement unavailable')
    aslr=int(Path('/proc/sys/kernel/randomize_va_space').read_text())
    wget=subprocess.check_output(['rpm','-q','--qf','%{VERSION}','wget'],text=True,timeout=5)
    return dict(auditd=audit.stdout.strip(),aslr=aslr,wget=wget)


def submit(operation):
    try:
        challenge=json.loads(curl('/challenge','measure').split('\nHTTP=')[0])
    except ValueError:
        raise SystemExit('challenge not available')
    report=dict(nonce=challenge['nonce'],policy=challenge['policy'],device=socket.gethostname().split('.')[0])
    try:
        if operation=='error':
            raise ValueError('controlled missing measurement')
        report.update(measure())
    except (ValueError,OSError,subprocess.SubprocessError):
        report['error']='measurement unavailable'
    if operation=='foreign':
        report['device']='alt-station' if report['device']=='alt-workstation' else 'alt-workstation'
    PENDING.write_text(json.dumps(report))
    print(curl('/report','measure',report),end='')


if __name__=='__main__':
    import os
    os.umask(0o077)
    operation=sys.argv[1]
    if operation in ('report','error','foreign'):
        submit(operation)
    elif operation=='begin':
        challenge=json.loads(curl('/challenge','measure').split('\nHTTP=')[0])
        print(json.dumps(dict(status='ISSUED',request=challenge['request'],policy=challenge['policy'])))
    elif operation=='replay':
        print(curl('/report','measure',json.loads(PENDING.read_text())),end='')
    elif operation in ('resource','no-auth','no-cert'):
        print(curl('/resource',None if operation=='no-cert' else 'access',auth=operation=='resource'),end='')
    elif operation=='direct':
        print(curl('/backend','access',auth=True),end='')
    else:
        raise SystemExit(2)
