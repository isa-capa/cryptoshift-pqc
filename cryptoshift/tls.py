"""Actual loopback TLS 1.3 hybrid handshake using OpenSSL >= 3.5.
No custom KEM combiner, no real credentials, no external network.
"""
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import re
import shutil
from .inspect import cert_inventory

GROUP = 'X25519MLKEM768'


def run(*args, cwd):
    return subprocess.run(['openssl', *args], cwd=cwd, capture_output=True,
                          text=True, timeout=15, check=True).stdout


def require_backend(cwd):
    if not shutil.which('openssl'):
        raise RuntimeError('OpenSSL >= 3.5 required')
    version = run('version', cwd=cwd).strip()
    match = re.match(r'OpenSSL (\d+)\.(\d+)', version)
    if not match or tuple(map(int, match.groups())) < (3, 5):
        raise RuntimeError('OpenSSL >= 3.5 required; no classical fallback')
    groups = run('list', '-tls1_3', '-tls-groups', cwd=cwd)
    if GROUP.lower() not in groups.lower():
        raise RuntimeError('Hybrid group unavailable; no fallback')
    return version


def tls_demo():
    with tempfile.TemporaryDirectory(prefix='cryptoshift-') as folder:
        version = require_backend(folder)
        run('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
            '-noenc','-keyout','ca.key','-out','ca.pem','-days','1','-sha256',
            '-subj','/CN=CryptoShift ephemeral CA','-addext','basicConstraints=critical,CA:TRUE',
            '-addext','keyUsage=critical,keyCertSign,cRLSign',cwd=folder)
        run('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
            '-noenc','-keyout','server.key','-out','server.csr','-subj','/CN=localhost',cwd=folder)
        Path(folder,'ext.cnf').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n')
        run('x509','-req','-in','server.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial',
            '-out','server.pem','-days','1','-sha256','-extfile','ext.cnf',cwd=folder)
        run('verify','-CAfile','ca.pem','-purpose','sslserver','-verify_hostname','localhost','server.pem',cwd=folder)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        with tempfile.TemporaryFile() as log:
            server = subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}',
                '-cert','server.pem','-key','server.key','-tls1_3','-groups',GROUP,
                '-www','-naccept','1'],cwd=folder,stdout=log,stderr=log)
            try:
                # Do not probe with a socket: it would consume the single connection.
                for _ in range(50):
                    log.seek(0)
                    if b'ACCEPT' in log.read():
                        break
                    if server.poll() is not None:
                        raise RuntimeError('TLS server exited')
                    time.sleep(0.05)
                else:
                    raise RuntimeError('TLS server not ready')
                client = subprocess.run(['openssl','s_client','-connect',f'127.0.0.1:{port}',
                    '-servername','localhost','-verify_hostname','localhost','-verify_return_error',
                    '-CAfile','ca.pem','-tls1_3','-groups',GROUP,'-brief'],cwd=folder,
                    input='GET / HTTP/1.0\r\n\r\n',capture_output=True,text=True,timeout=15,check=True)
                evidence = client.stderr
                if not ('Protocol version: TLSv1.3' in evidence and
                        f'Negotiated TLS1.3 group: {GROUP}'.lower() in evidence.lower()
                        and 'Verification: OK' in evidence):
                    raise RuntimeError('Missing negotiated hybrid / verification evidence: '+evidence)
                return {'backend':version,'protocol':'TLS 1.3','group':GROUP,
                        'authentication':'ECDSA P-256 leaf and CA (classical)',
                        'certificate_verification':'passed',
                        'chain_inventory':cert_inventory(Path(folder,'server.pem').read_bytes()+Path(folder,'ca.pem').read_bytes()),
                        'evidence':evidence.strip()}
            finally:
                if server.poll() is None:
                    server.terminate()
                    try: server.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        server.kill(); server.wait()


def signature_demo():
    with tempfile.TemporaryDirectory(prefix='cryptoshift-sign-') as folder:
        version = require_backend(folder)
        Path(folder,'message').write_bytes(b'synthetic software release manifest v1')
        run('genpkey','-algorithm','ML-DSA-65','-out','sign.key',cwd=folder)
        run('pkey','-in','sign.key','-pubout','-out','sign.pub',cwd=folder)
        run('pkeyutl','-sign','-inkey','sign.key','-in','message','-out','signature',cwd=folder)
        run('pkeyutl','-verify','-pubin','-inkey','sign.pub','-in','message','-sigfile','signature',cwd=folder)
        Path(folder,'message').write_bytes(b'modified manifest')
        try:
            run('pkeyutl','-verify','-pubin','-inkey','sign.pub','-in','message','-sigfile','signature',cwd=folder)
        except subprocess.CalledProcessError as e:
            if e.returncode != 1:
                raise
        else:
            raise RuntimeError('Modified manifest accepted')
        return {'backend':version,'algorithm':'ML-DSA-65','signature_verified':True,'tampered_manifest_rejected':True}
