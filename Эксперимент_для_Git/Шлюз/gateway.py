#!/usr/bin/python3
import base64
import ctypes
import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import ssl
import threading
import time

import gssapi

CONFIG = Path('/etc/bos98')
POLICY = json.loads((CONFIG/'policy.json').read_text())
CERTIFICATES = json.loads((CONFIG/'devices.json').read_text())
CREDS = gssapi.Credentials(usage='accept', store={'keytab': str(CONFIG/'http.keytab')})
RPM_COMPARE = ctypes.CDLL('librpm.so.7').rpmvercmp
RPM_COMPARE.argtypes = (ctypes.c_char_p, ctypes.c_char_p)
RPM_COMPARE.restype = ctypes.c_int
LOCK = threading.Lock()
DEVICES = {}
SIGNATURE_TTL = 30
RESULT_TTL = 60


def check_profile(body):
    audit, aslr, version = body['auditd'], body['aslr'], body['wget']
    if audit not in ('active', 'inactive', 'failed'):
        raise ValueError('P01 measurement invalid')
    if type(aslr) is not int or aslr not in (0, 1, 2):
        raise ValueError('P02 measurement invalid')
    minimum = POLICY['wget_min_version']
    for value in (minimum, version):
        if not isinstance(value, str) or not re.fullmatch(r'[0-9][A-Za-z0-9._+~^-]{0,63}', value):
            raise ValueError('P03 measurement invalid')
    value = RPM_COMPARE(version.encode('ascii'), minimum.encode('ascii'))
    reasons = []
    if audit != 'active':
        reasons.append(f'P01 auditd={audit}')
    if aslr != 2:
        reasons.append(f'P02 ASLR={aslr}')
    if value < 0:
        reasons.append(f'P03 Wget={version}')
    return ('DENY', reasons) if reasons else ('ALLOW', ['P04 all checks passed'])


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, fmt, *args):
        pass

    def send(self, code, result, detail, *, principal=None, data=None, token=None):
        row = dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   request=self.request_id, device=self.device, credential=self.purpose,
                   principal=principal, policy=POLICY['version'], path=self.path,
                   status=result, detail=detail, http=code, **(data or {}))
        print(json.dumps(row), flush=True)
        body=json.dumps(row).encode()+b'\n'
        self.send_response(code)
        self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length',str(len(body)))
        if token is not None:
            self.send_header('WWW-Authenticate',token)
        self.end_headers()
        self.wfile.write(body)

    def bind_device(self):
        self.request_id=secrets.token_hex(8)
        der=self.connection.getpeercert(binary_form=True)
        credential=CERTIFICATES.get(hashlib.sha256(der).hexdigest())
        self.device, self.purpose = credential or (None,None)
        return bool(credential)

    def do_GET(self):
        if not self.bind_device():
            return self.send(403,'DEVICE_DENIED','unknown certificate')
        if self.path=='/challenge' and self.purpose=='measure':
            nonce=secrets.token_urlsafe(24)
            with LOCK:
                DEVICES[self.device] = dict(nonce=nonce, until=time.monotonic()+SIGNATURE_TTL,
                                            verdict=None, report=None)
            # Do not log the bearer value. TLS also restricts its use to its device.
            body=json.dumps(dict(request=self.request_id, nonce=nonce, policy=POLICY['version'])).encode()
            self.log_challenge()
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path!='/resource' or self.purpose!='access':
            return self.send(404,'NO_ROUTE','requested endpoint unavailable')
        auth=self.headers.get('Authorization','')
        if not auth.startswith('Negotiate '):
            return self.send(401,'AUTH_REQUIRED','Kerberos required', token='Negotiate')
        try:
            ctx=gssapi.SecurityContext(creds=CREDS, usage='accept')
            reply=ctx.step(base64.b64decode(auth[10:], validate=True))
            if not ctx.complete or ctx.mech != gssapi.MechType.kerberos:
                raise ValueError('Kerberos required')
            who=str(ctx.initiator_name)
            if not who.endswith('@BOS.TEST'):
                raise ValueError('wrong realm')
        except (ValueError,gssapi.exceptions.GSSError):
            return self.send(401,'AUTH_DENIED','Kerberos token rejected', token='Negotiate')
        final='Negotiate '+base64.b64encode(reply).decode() if reply else None
        with LOCK:
            row=DEVICES.get(self.device)
            valid=row and row.get('valid_until',0)>time.monotonic()
            status=row['verdict'] if valid else 'NO_FRESH_RESULT'
            data=dict(measurement=row.get('report') if row else None)
        if status=='ALLOW':
            data['resource']='BOS98_PROTECTED_DOCUMENT'
            return self.send(200,'ALLOW','fresh approved device and Kerberos user', principal=who, data=data, token=final)
        return self.send(403,status,'resource denied by current device state', principal=who, data=data, token=final)

    def log_challenge(self):
        print(json.dumps(dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              request=self.request_id, device=self.device, policy=POLICY['version'],
              path=self.path, status='ISSUED', http=200)), flush=True)

    def do_POST(self):
        if not self.bind_device():
            return self.send(403,'DEVICE_DENIED','unknown certificate')
        if self.path!='/report' or self.purpose!='measure':
            return self.send(404,'NO_ROUTE','requested endpoint unavailable')
        try:
            size=int(self.headers.get('Content-Length','0'))
            if not 1<=size<=2048:
                raise ValueError('report length outside bounds')
            body=json.loads(self.rfile.read(size))
            if not isinstance(body,dict):
                raise ValueError('report must be an object')
        except (ValueError,TypeError):
            return self.send(400,'ERROR','invalid input')
        with LOCK:
            row=DEVICES.get(self.device)
            if not row or not row['nonce'] or body.get('nonce')!=row['nonce'] or time.monotonic()>=row['until']:
                return self.send(409,'REJECTED','nonce absent, belongs to another device, consumed, or expired')
            row['nonce']=None
            try:
                if body.get('device')!=self.device or body.get('policy')!=POLICY['version']:
                    raise ValueError('device or policy mismatch')
                if body.get('error'):
                    raise ValueError('collector reports measurement error')
                status,reasons=check_profile(body)
            except (ValueError,KeyError,TypeError) as err:
                status,reasons='ERROR',[str(err)]
            row.update(verdict=status, report=self.request_id, valid_until=time.monotonic()+RESULT_TTL)
        profile={key:body.get(key) for key in ('auditd','aslr','wget')}
        return self.send(422 if status=='ERROR' else 200,status,reasons,
                         data=dict(measurement=self.request_id,profile=profile))


class Service(ThreadingHTTPServer):
    def get_request(self):
        sock, addr=self.socket.accept()
        sock.settimeout(5)
        try:
            return self.tls.wrap_socket(sock,server_side=True),addr
        except (ssl.SSLError,TimeoutError):
            print(json.dumps(dict(time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                  peer=addr[0],status='TLS_FAILURE')),flush=True)
            sock.close()
            raise


if __name__=='__main__':
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CONFIG/'server.crt',CONFIG/'server.key')
    context.load_verify_locations(CONFIG/'ca.crt')
    context.verify_mode=ssl.CERT_REQUIRED
    with Service(('192.168.77.10',18443),Handler) as server:
        server.tls=context
        server.serve_forever()
