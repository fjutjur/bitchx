#!/usr/bin/env python3
"""A PING buffered inside one TLS record must not need more network traffic.

Usage: python3 tests/test_tls_pending.py path/to/BitchX
The peer binds only to loopback and uses temporary, locally generated keys.
"""
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

class RecordPeer:
    """Memory BIOs let the test split one encrypted record deliberately."""
    def __init__(self, conn, context):
        self.conn = conn
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.call(self.tls.do_handshake)

    def call(self, operation, *args):
        while True:
            try:
                result = operation(*args)
                self.flush()
                return result
            except ssl.SSLWantReadError:
                self.flush()
                data = self.conn.recv(16384)
                if not data:
                    raise AssertionError("client closed during TLS operation")
                self.incoming.write(data)

    def flush(self):
        if self.outgoing.pending:
            self.conn.sendall(self.outgoing.read())

    def recv(self, size):
        return self.call(self.tls.read, size)

    def send(self, data):
        return self.call(self.tls.write, data)

    def settimeout(self, seconds):
        self.conn.settimeout(seconds)

    def close(self):
        self.conn.close()


binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(prefix="bitchx-tls-pending-") as directory:
    root = Path(directory)
    key, cert = root / "key.pem", root / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost", "-addext",
                    "subjectAltName=IP:127.0.0.1", "-keyout", str(key),
                    "-out", str(cert)], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    port = listener.getsockname()[1]
    env = dict(os.environ, HOME=directory, TERM="xterm", SSL_CERT_FILE=str(cert))
    for name in ("IRCSERVER", "IRC_SERVERS_FILE", "IRCPATH", "IRCLOAD"):
        env.pop(name, None)
    proc = subprocess.Popen([binary, "-d", "-N", "-A", "-q", "review",
                             f"127.0.0.1:+{port}"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    output = bytearray()

    def drain():
        while True:
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                return
            output.extend(chunk)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    conn = None
    try:
        proc.stdin.write(b"/server 0\n")
        proc.stdin.flush()
        conn, _ = listener.accept()
        conn.settimeout(5)
        conn = RecordPeer(conn, context)
        received = b""
        while b"USER " not in received:
            chunk = conn.recv(4096)
            if not chunk:
                raise AssertionError("client closed before registration")
            received += chunk
        # 8192 < payload < 16384: bigger than MyIO, smaller than a TLS record.
        payload = (b":localhost 001 review :Welcome\r\n"
                   b":localhost 376 review :End of MOTD\r\n")
        payload += (b":localhost NOTICE review :" + b"A" * 100 + b"\r\n") * 91
        payload += b"PING :buffered-probe\r\n"
        if not (8192 < len(payload) < 16384):
            raise AssertionError(f"unexpected record length {len(payload)}")
        sent = conn.send(payload)
        if sent != len(payload):
            raise AssertionError(f"sent {sent} of {len(payload)} bytes")
        received = b""
        deadline = time.monotonic() + 5
        while b"PONG buffered-probe\r\n" not in received:
            conn.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                chunk = conn.recv(4096)
            except TimeoutError as exc:
                raise AssertionError("OpenSSL-buffered PING was stranded until more traffic") from exc
            if not chunk:
                raise AssertionError("client closed while draining TLS record")
            received += chunk
        # With only one encrypted byte readable, SSL_read must yield to stdin.
        conn.tls.write(b":localhost NOTICE review :fragment-delivered\r\n")
        encrypted = conn.outgoing.read()
        conn.conn.sendall(encrypted[:1])
        time.sleep(0.1)
        proc.stdin.write(b"/echo fragment-responsive\n")
        proc.stdin.flush()
        deadline = time.monotonic() + 3
        while b"fragment-responsive" not in output and time.monotonic() < deadline:
            time.sleep(0.01)
        responsive = b"fragment-responsive" in output
        conn.conn.sendall(encrypted[1:])
        if not responsive:
            raise AssertionError("partial TLS record froze the client interface")
        deadline = time.monotonic() + 3
        while b"fragment-delivered" not in output and time.monotonic() < deadline:
            time.sleep(0.01)
        if b"fragment-delivered" not in output:
            raise AssertionError("TLS record was not resumed after its remainder arrived")
        proc.stdin.write(b"/quit\n")
        proc.stdin.flush()
        proc.wait(timeout=5)
        reader.join(2)
        if proc.returncode != 0:
            raise AssertionError(output.decode(errors="replace"))
        if b"runtime error:" in output or b"ERROR: AddressSanitizer" in output:
            raise AssertionError(output[-3000:])
        print("TLS pending plaintext and fragmented-record responsiveness: PASS")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if conn:
            conn.close()
        listener.close()
        reader.join(2)
        proc.stdin.close()
        proc.stdout.close()
