#!/usr/bin/env python3
"""Loopback-only TLS verification and save/restore regression tests.

Usage: python3 tests/test_tls_connections.py path/to/BitchX [--without-ssl]
Generates its own temporary certificates; never uses the caller's IRC profile.
"""
import argparse
import atexit
import hashlib
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from compat import client_preload, compiler, own_port, preload_libs, report, require

parser = argparse.ArgumentParser()
parser.add_argument("binary", type=lambda s: str(Path(s).resolve()))
parser.add_argument("--without-ssl", action="store_true")
args = parser.parse_args()


class Peer:
    def __init__(self, context=None, reject_tls=False, port=0):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Not left to the system: some tests close the port, let the
        # client try it, or put another peer in its place.
        self.sock.bind(("127.0.0.1", port or own_port()))
        self.sock.listen(4)
        self.sock.settimeout(6)
        self.port = self.sock.getsockname()[1]
        self.context = context
        self.reject_tls = reject_tls
        self.data = b""
        self.error = None
        self.done = threading.Event()
        self.registered = threading.Event()
        self.connected = threading.Event()
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()

    def serve(self):
        conn = None
        try:
            conn, _ = self.sock.accept()
            self.connected.set()
            conn.settimeout(5)
            if self.reject_tls:
                conn.sendall(b"not a TLS server\r\n")
                self.data = conn.recv(4096)
                return
            if self.context:
                conn = self.context.wrap_socket(conn, server_side=True)
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                self.data += chunk
                if b"USER " in self.data and not self.registered.is_set():
                    conn.sendall(b":localhost 001 review :Welcome\r\n"
                                 b":localhost 376 review :End of MOTD\r\n")
                    self.registered.set()
        except (OSError, ssl.SSLError) as exc:
            self.error = str(exc)
        finally:
            if conn:
                conn.close()
            self.sock.close()
            self.done.set()

    def close(self):
        self.sock.close()
        self.worker.join(7)
        require(not self.worker.is_alive(), "test peer did not terminate")


def only_offer(c, line):
    """The refusal printed so far offers /TLS ACCEPT once, as this whole line.

    wait() returns on a substring while output is still arriving, so let the
    client answer a later command before looking at what it printed."""
    c.send("/echo offer-check-done")
    c.wait(b"offer-check-done")
    offers = [l.rstrip(b"\r") for l in bytes(c.output).split(b"\n") if b"/TLS ACCEPT" in l]
    require(len(offers) == 1 and offers[0].count(b"/TLS ACCEPT") == 1, offers)
    require(offers[0].endswith(line.encode()), offers)


class Client:
    def __init__(self, home, servers="127.0.0.1:1", serverfile=None, cert=None, preload=None,
                 connect_delay=0):
        self.output = bytearray()
        env = dict(os.environ, HOME=str(home), TERM="xterm")
        for key in ("IRCSERVER", "IRC_SERVERS_FILE", "IRCPATH", "IRCLOAD"):
            env.pop(key, None)
        if cert:
            env["SSL_CERT_FILE"] = str(cert)
        if serverfile:
            env["IRC_SERVERS_FILE"] = str(serverfile)
        if preload:
            env["LD_PRELOAD"] = client_preload(args.binary, preload, env.get("LD_PRELOAD"))
        argv = [args.binary, "-d", "-N", "-A", "-q", "review"]
        if servers:
            argv.append(servers)
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, env=env)
        atexit.register(self.cleanup)
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        # By default each first connection waits CONNECT_DELAY, one second.
        if connect_delay != 1:
            self.send(f"/set CONNECT_DELAY {connect_delay}")
        self.send("/echo test-client-ready")
        self.wait(b"test-client-ready")

    def cleanup(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()

    def read(self):
        while True:
            data = os.read(self.proc.stdout.fileno(), 4096)
            if not data:
                return
            self.output.extend(data)

    def send(self, command):
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()

    def wait(self, marker):
        end = time.monotonic() + 7
        while marker not in self.output:
            if time.monotonic() > end or self.proc.poll() is not None:
                raise AssertionError(f"missing {marker!r}: {self.output.decode(errors='replace')}")
            time.sleep(0.01)

    def stop(self):
        if self.proc.poll() is None:
            self.send("/quit")
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        self.reader.join(2)
        self.proc.stdin.close()
        self.proc.stdout.close()
        if self.proc.returncode != 0:
            raise AssertionError(self.output.decode(errors="replace"))
        require(b"runtime error:" not in self.output and b"ERROR: AddressSanitizer" not in self.output)


def build_preload(home):
    """Build the SSL_CTX_ctrl interposer, or return None where it cannot work.

    Whether LD_PRELOAD interposing works is settled with a trivial
    interposer.  Where it does, this one must build.
    """
    libs = preload_libs(home)
    if libs is None:
        return None
    preload = home / "force-tls-ctx-failure.so"
    subprocess.run(compiler() + [
        "-shared", "-fPIC", str(Path(__file__).with_name("force_tls_ctx_failure.c")),
        "-o", str(preload)] + libs, check=True)
    return preload


with tempfile.TemporaryDirectory(prefix="bitchx-tls-") as td:
    home = Path(td)
    (home / ".BitchX").mkdir()
    cert, key = home / "cert.pem", home / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)

    # A bare name selects the first saved entry, including its port. Own both
    # loopback ports so this test never connects to an unrelated service.
    selection = home / "selection.servers"
    with socket.socket() as first, socket.socket() as second:
        for listener in (first, second):
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
        first_port, second_port = (s.getsockname()[1] for s in (first, second))
        first.settimeout(6)
        selection.write_text(f"127.0.0.1:{first_port}\n127.0.0.1:{second_port}\n")
        c = Client(home, servers=None, serverfile=selection)
        c.send("/server 127.0.0.1")
        c.wait(f"Connecting to port {first_port} of server 127.0.0.1".encode())
        accepted, _ = first.accept()
        with accepted:
            require(not select.select([second], [], [], 0)[0], "selected second saved port")
            c.stop()
    print("PASS bare name selects first saved port when host appears twice")

    # Prefix matching should select the same saved entry as it did before the
    # TLS persistence change. A live peer proves the selected socket is used.
    p = Peer()
    selection.write_text(f"127.0.0.1:{p.port}\n")
    c = Client(home, servers=None, serverfile=selection)
    c.send("/server 127.0.0")
    if not p.registered.wait(6):
        raise AssertionError((p.data, p.error, bytes(c.output)))
    c.stop()
    p.close()
    print("PASS bare prefix resolves the saved server")

    if not args.without_ssl:
        preload = build_preload(home)
        if preload is None:
            report("SKIP", "3 TLS context failure cases: LD_PRELOAD does not work here")
        else:
            p = Peer()
            fallback = Peer()
            c = Client(home, preload=preload, connect_delay=1)
            c.send("/set max_server_reconnect 1")
            c.send(f"/server -ADD 127.0.0.1:+{p.port}:must-not-leak")
            c.send(f"/server -ADD 127.0.0.1:+{fallback.port}:must-not-leak")
            c.send(f"/server 127.0.0.1:+{p.port}")
            c.wait(b"Could not allocate SSL_CTX")
            require(p.done.wait(6), "TLS context failure did not close the socket")
            require(fallback.connected.wait(6), "TLS context failure did not fail over")
            c.stop()
            p.close()
            fallback.close()
            require(not p.data and not fallback.data, (p.data, fallback.data))
            print("PASS failed tls_client_ctx closes connection, fails over, sends no credentials")

            # Editing the same saved entry is not a replacement or a reconnect.
            # The failed connect must still reach server_lost() and fail over.
            p = Peer()
            fallback = Peer()
            updated = home / "ctx-same-slot-servers"
            c = Client(home, preload=preload, connect_delay=1)
            c.send("/set max_server_reconnect 1")
            c.send(f"/server -ADD 127.0.0.1:+{p.port}:must-not-leak")
            c.send(f"/server -ADD 127.0.0.1:+{fallback.port}:must-not-leak")
            c.send('/^on ^window "*SSL connection failed*" '
                   f'{{server -add 127.0.0.1:+{p.port}:hook-updated;echo ctx-same-slot-hook}}')
            c.send(f"/server 127.0.0.1:+{p.port}")
            c.wait(b"ctx-same-slot-hook")
            require(p.done.wait(6), "TLS context failure did not close the socket")
            require(fallback.connected.wait(6), "metadata update suppressed failure failover")
            c.send(f"/server -save {updated}")
            c.send("/echo ctx-same-slot-saved")
            c.wait(b"ctx-same-slot-saved")
            require("hook-updated" in updated.read_text(), "hook did not update the saved entry")
            c.stop()
            p.close()
            fallback.close()
            require(not p.data and not fallback.data, (p.data, fallback.data))
            print("PASS same-slot metadata hook retains TLS setup failure and failover")

            # The WINDOW hook can remove the failed entry and put a replacement
            # at its old index. Its callback must not trigger server_lost() on the
            # replacement after tls_connect_error() returns.
            p = Peer()
            replacement = home / "ctx-hook-servers"
            with socket.socket() as replacement_listener:
                replacement_listener.bind(("127.0.0.1", 0))
                replacement_listener.listen(1)
                replacement_port = replacement_listener.getsockname()[1]
                c = Client(home, preload=preload)
                c.send("/set connect_delay 0")
                c.send(f"/server -ADD 127.0.0.1:+{p.port}:must-not-leak")
                c.send('/^on ^window "*SSL connection failed*" '
                       f'{{disconnect 1;server -delete 1;server -add 127.0.0.1:+{replacement_port}}}')
                c.send("/server 1")
                require(p.done.wait(6), "TLS context failure hook did not close the socket")
                c.send(f"/server -save {replacement}")
                c.send("/echo ctx-hook-survived")
                c.wait(b"ctx-hook-survived")
                saved_entries = replacement.read_text()
                require(f":+{p.port}" not in saved_entries, saved_entries)
                require(f"127.0.0.1:+{replacement_port}" in saved_entries, saved_entries)
                require(not select.select([replacement_listener], [], [], 2)[0],
                        "stale server_lost() reconnected the replacement")
                c.stop()
            p.close()
            require(not p.data, p.data)
            print("PASS context failure hook may delete and replace its server safely")

        # Both orderings are significant: a bare name must keep the first
        # entry's transport as well as its port, without a silent downgrade.
        for first_tls in (False, True):
            p = Peer(ctx if first_tls else None)
            with socket.socket() as unused:
                unused.bind(("127.0.0.1", 0))
                other_port = unused.getsockname()[1]
            first = f"127.0.0.1:{'+' if first_tls else ''}{p.port}"
            second = f"127.0.0.1:{'' if first_tls else '+'}{other_port}"
            selection.write_text(first + "\n" + second + "\n")
            c = Client(home, servers=None, serverfile=selection, cert=cert)
            c.send("/server 127.0.0.1")
            if not p.registered.wait(6):
                raise AssertionError((p.data, p.error, bytes(c.output)))
            c.stop()
            p.close()
        print("PASS bare name keeps first saved plaintext/TLS entry in both orders")

    # Both save formats must preserve +port and private file permissions.
    p = Peer(ctx)
    saved, rc = home / "servers", home / "saved.rc"
    c = Client(home)
    c.send(f"/server -SSL -ADD localhost:{p.port}:secret")
    c.send("/server -ADD ::1,+6697,secret6")
    c.send(f"/server -SAVE {saved}")
    c.send(f"/saveirc -server -file {rc}")
    c.send("/echo saved-done")
    c.wait(b"saved-done")
    c.stop()
    require(f"localhost:+{p.port}:secret" in saved.read_text())
    require("::1,+6697,secret6" in saved.read_text())
    require(f"SERVER -ADD localhost:+{p.port}:secret:" in rc.read_text())
    require("SERVER -ADD ::1,+6697,secret6," in rc.read_text())
    require(saved.stat().st_mode & 0o777 == 0o600)
    require(rc.stat().st_mode & 0o777 == 0o600)
    print("PASS saved TLS intent and mode 0600 (both formats, IPv4/IPv6)")

    # Loading the saved list and selecting by name must retain TLS and saved port.
    c = Client(home, servers=None, serverfile=saved, cert=cert)
    c.send("/server localhost")
    if args.without_ssl:
        c.wait(b"built without TLS")
        c.send("/TLS ACCEPT localhost:6697")
        c.wait(b"there is nothing to pin")
        require(not (home / ".BitchX" / "tls_pins").exists())
        c.stop()
        require(not p.connected.is_set(), "no-TLS build attempted a network connection")
        p.close()
        print("PASS no-TLS build refuses saved TLS instead of sending plaintext")
    else:
        if not p.registered.wait(6):
            raise AssertionError((p.data, p.error, bytes(c.output)))
        require(b"PASS secret\r\n" in p.data)
        c.stop()
        p.close()
        print("PASS /SERVER -SAVE reload: bare name retains TLS and saved port")

        # SAVEIRC's script format and /WINDOW SERVER must retain TLS too.
        p = Peer(ctx)
        rc.write_text(f"SERVER -ADD 127.0.0.1:+{p.port}:script-secret\n")
        c = Client(home, cert=cert)
        c.send(f"/load {rc}")
        c.send(f"/window server 127.0.0.1:{p.port}")
        if not p.registered.wait(6):
            raise AssertionError((p.data, p.error, bytes(c.output)))
        require(b"PASS script-secret\r\n" in p.data)
        c.stop()
        p.close()
        print("PASS SAVEIRC reload and /WINDOW SERVER preserve TLS")

        # Untrusted certificate: no registration or secret may reach the peer.
        p = Peer(ctx)
        c = Client(home)
        c.send(f"/server 127.0.0.1:+{p.port}:must-not-leak")
        c.wait(f"TLS: refusing 127.0.0.1:{p.port}: ".encode())
        c.stop()
        p.close()
        require(not p.data, p.data)
        print("PASS untrusted TLS peer receives no IRC credentials or registration")

        # A dangling pins symlink must not fall back to the trusted CA.
        pins = home / ".BitchX" / "tls_pins"
        pins.symlink_to(home / "missing-pins")
        p = Peer(ctx)
        c = Client(home, cert=cert)
        c.send(f"/server 127.0.0.1:+{p.port}:must-not-leak")
        c.wait(b"can't be read")
        c.stop()
        p.close()
        require(not p.data, p.data)
        pins.unlink()
        print("PASS dangling pins symlink refuses even a CA-trusted peer")

        # The authentication matrix includes hostname, expiry and pin precedence.
        wrong = home / "wrong.pem"
        expired = home / "expired.pem"
        subprocess.run(["openssl", "req", "-x509", "-key", str(key), "-days", "1",
                        "-subj", "/CN=wrong.example", "-addext", "subjectAltName=DNS:wrong.example",
                        "-out", str(wrong)], check=True, capture_output=True)
        csr, config = home / "expired.csr", home / "ca.cnf"
        (home / "index").write_text("")
        (home / "serial").write_text("01\n")
        config.write_text(f"""[ca]
default_ca=test
[test]
database={home}/index
serial={home}/serial
new_certs_dir={home}
certificate={cert}
private_key={key}
default_md=sha256
policy=names
copy_extensions=copy
[names]
commonName=supplied
""")
        subprocess.run(["openssl", "req", "-new", "-key", str(key), "-subj", "/CN=expired.example",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-out", str(csr)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "ca", "-batch", "-config", str(config), "-in", str(csr),
                        "-out", str(expired), "-startdate", "20000101000000Z", "-enddate",
                        "20000102000000Z"], check=True, capture_output=True)
        for invalid, trust, reason in ((wrong, wrong, b"IP address mismatch"),
                                       (expired, cert, b"certificate has expired")):
            bad_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            bad_ctx.load_cert_chain(invalid, key)
            p = Peer(bad_ctx)
            c = Client(home, cert=trust)
            c.send(f"/server 127.0.0.1:+{p.port}:must-not-leak")
            c.wait(f"TLS: refusing 127.0.0.1:{p.port}: ".encode() + reason)
            c.stop()
            p.close()
            require(not p.data, p.data)
        print("PASS CA-trusted certificates with wrong address or expired validity are refused")

        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        for matching in (True, False):
            p = Peer(ctx)
            pins.write_text(f"127.0.0.1 {p.port} {fingerprint if matching else '0' * 64}\n")
            c = Client(home, cert=None if matching else cert)
            c.send(f"/server 127.0.0.1:+{p.port}:pin-secret")
            if matching:
                if not p.registered.wait(6):
                    raise AssertionError((p.data, p.error, bytes(c.output)))
                require(b"PASS pin-secret\r\n" in p.data)
            else:
                c.wait(b"does not match the pinned fingerprint")
            c.stop()
            p.close()
            if not matching:
                require(not p.data, p.data)
            pins.unlink()
        print("PASS self-signed pin acceptance and mismatch refusal even with trusted CA")

        # First-use trust: command arguments select a single pending endpoint.
        p = Peer(ctx)
        port = p.port
        c = Client(home)
        c.send(f"/server 127.0.0.1:+{port}:must-not-leak")
        c.wait(b"TLS: save this certificate without typing its fingerprint: ")
        only_offer(c, f"TLS: save this certificate without typing its fingerprint: /TLS ACCEPT 127.0.0.1:{port}")
        require(p.done.wait(6) and not p.data, (p.data, p.error))
        p.close()
        for command, message in (
            ("/TLS ACCEPT", b"Usage: /TLS ACCEPT"),
            ("/TLS ACCEPT 127.0.0.1", b"explicit port"),
            (f"/TLS ACCEPT 127.0.0.1:{port} yes", b"Usage: /TLS ACCEPT"),
            (f"/TLS ACCEPT localhost:{port}", b"no certificate from localhost"),
            (f"/TLS ACCEPT 127.0.0.1:{port - 1}", f"no certificate from 127.0.0.1:{port - 1}".encode()),
            (f"/TLS PIN 127.0.0.1:{port} {'0' * 64}", b"that is not the fingerprint"),
        ):
            c.output.clear()
            c.send(command)
            c.wait(message)
            require(not pins.exists(), command)
        c.send(f"/TLS ACCEPT 127.0.0.1:{port}")
        c.wait(b"TLS: pinned: added")
        require(fingerprint.upper() in pins.read_text().replace(":", ""))
        require(pins.stat().st_mode & 0o777 == 0o600)
        c.send(f"/TLS ACCEPT 127.0.0.1:{port}")
        c.wait(f"no certificate from 127.0.0.1:{port}".encode())
        c.stop()
        print("PASS ACCEPT requires an exact pending endpoint, saves mode 0600 and consumes the request")

        # Rotate two certificates at the SAME address/port. No DNS or server
        # self-reported name may create a new trust identity automatically.
        ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx2.load_cert_chain(wrong, key)
        fingerprint2 = hashlib.sha256(ssl.PEM_cert_to_DER_cert(wrong.read_text())).hexdigest()
        p = Peer(ctx2, port=port)
        c = Client(home)
        c.send(f"/server 127.0.0.1:+{port}:must-not-leak")
        c.wait(b"does not match the pinned fingerprint")
        # With other pins saved, the advice is the form that keeps them.
        c.wait(b"TLS: add this certificate and keep the existing pins: ")
        only_offer(c, f"TLS: add this certificate and keep the existing pins: /TLS ACCEPT 127.0.0.1:{port} -ADD")
        require(p.done.wait(6) and not p.data, (p.data, p.error))
        p.close()
        before = pins.read_bytes()
        c.send(f"/TLS ACCEPT 127.0.0.1:{port}")
        c.wait(b"Different certificate already trusted")
        require(pins.read_bytes() == before)
        c.send(f"/TLS ACCEPT 127.0.0.1:{port} -ADD")
        c.wait(b"TLS: pinned: added")
        require(before in pins.read_bytes(), "adding a member removed the old pin")
        require(fingerprint2.upper() in pins.read_text().replace(":", ""))
        c.stop()
        for context in (ctx, ctx2):
            p = Peer(context, port=port)
            c = Client(home)
            c.send(f"/server 127.0.0.1:+{port}:accepted-secret")
            if not p.registered.wait(6):
                raise AssertionError((p.data, p.error, bytes(c.output)))
            require(b"PASS accepted-secret\r\n" in p.data)
            c.send(f"/TLS ACCEPT 127.0.0.1:{port}")
            c.wait(b"no certificate from")
            c.stop()
            p.close()
        pins.unlink()
        print("PASS rotating certificates need explicit -ADD; both trusted members work after restart")

        # Storage errors must never become trust overrides. Test a file that
        # breaks AFTER the refusal too (the editor must re-read under lock).
        for initial_error in (False, True):
            if initial_error:
                pins.symlink_to(home / "missing-pins")
            p = Peer(ctx)
            c = Client(home)
            c.send(f"/server 127.0.0.1:+{p.port}:must-not-leak")
            c.wait(b"can't be read" if initial_error else b"save this certificate without typing its fingerprint")
            require(p.done.wait(6) and not p.data)
            if initial_error:
                pins.unlink()
            else:
                pins.write_text("invalid pin file\n")
            c.send(f"/TLS ACCEPT 127.0.0.1:{p.port} -ADD")
            c.wait(b"no certificate from" if initial_error else b"not a valid entry")
            if initial_error:
                require(not pins.exists())
            else:
                require(pins.read_text() == "invalid pin file\n")
                pins.unlink()
            c.stop()
            p.close()
        print("PASS ACCEPT cannot bypass corrupt or unreadable trust storage")

        # Expiry is not an unknown identity. Even -ADD cannot quick-accept it.
        # The refusal names the pin command instead, and a pin of the expired
        # certificate is honoured, whether its issuer is trusted or unknown.
        expired_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        expired_ctx.load_cert_chain(expired, key)
        # openssl ca puts a text dump before the PEM block
        expired_pem = expired.read_text()
        expired_pem = expired_pem[expired_pem.index("-----BEGIN CERTIFICATE-----"):]
        expired_fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(expired_pem)).hexdigest()
        shown_fp = ":".join(expired_fp[i:i + 2] for i in range(0, 64, 2)).upper()
        expiry_cases = ((cert, b": certificate has expired"), (None, b" (also expired)"))
        for trust, reason in expiry_cases:
            p = Peer(expired_ctx)
            port = p.port
            c = Client(home, cert=trust)
            c.send(f"/server 127.0.0.1:+{port}:must-not-leak")
            c.wait(b"TLS: a pin trusts this exact certificate, expired or not;")
            c.send("/echo expired-refusal-done")
            c.wait(b"expired-refusal-done")
            refusal = bytes(c.output)
            require(reason in refusal, refusal)
            require(f"TLS: fingerprint {shown_fp}".encode() in refusal, refusal)
            require(f"TLS: to connect anyway, pin it: /TLS PIN 127.0.0.1:{port} <fingerprint>".encode()
                    in refusal, refusal)
            require(b"/TLS ACCEPT" not in refusal, refusal)
            require(p.done.wait(6) and not p.data)
            p.close()
            c.send(f"/TLS ACCEPT 127.0.0.1:{port} -ADD")
            c.wait(b"this failure cannot use /TLS ACCEPT")
            require(not pins.exists())
            c.send(f"/TLS PIN 127.0.0.1:{port} {expired_fp}")
            c.wait(b"TLS: pinned: added")
            p = Peer(expired_ctx, port=port)
            c.send(f"/server 127.0.0.1:+{port}:expired-secret")
            if not p.registered.wait(6):
                raise AssertionError((p.data, p.error, bytes(c.output)))
            require(b"PASS expired-secret\r\n" in p.data)
            c.wait(b"certificate matches the pinned fingerprint")
            c.stop()
            p.close()
            pins.unlink()
        print("PASS expired certificates cannot use first-use acceptance; their refusal names /TLS PIN, which connects")

        # A different saved pin must not hide the expired certificate's dates.
        for trust, reason in expiry_cases:
            p = Peer(expired_ctx)
            pins.write_text(f"127.0.0.1 {p.port} {fingerprint}\n")
            c = Client(home, cert=trust)
            c.send(f"/server 127.0.0.1:+{p.port}:must-not-leak")
            c.wait(f"TLS: refusing 127.0.0.1:{p.port}: the certificate does not match the pinned fingerprint".encode())
            c.stop()
            p.close()
            assert not p.data, p.data
            refusal = bytes(c.output)
            assert reason in refusal, refusal
            assert b"/TLS ACCEPT" not in refusal, refusal
            pins.unlink()
        print("PASS pin mismatch also reports expiry without offering /TLS ACCEPT")

        # Two pending requests for the same host must not select each other.
        # Keep fingerprint PIN coverage too; it shares the editor with ACCEPT.
        peers = (Peer(ctx), Peer(ctx2))
        c = Client(home)
        for peer in peers:
            c.send(f"/server 127.0.0.1:+{peer.port}:must-not-leak")
            c.wait(f"/TLS ACCEPT 127.0.0.1:{peer.port}".encode())
            require(peer.done.wait(6) and not peer.data)
            peer.close()
        c.send(f"/TLS ACCEPT 127.0.0.1:{peers[0].port}")
        c.wait(b"TLS: pinned: added")
        require(f"127.0.0.1 {peers[0].port} " in pins.read_text())
        require(str(peers[1].port) not in pins.read_text().splitlines()[0].split()[:2])
        c.output.clear()
        c.send(f"/TLS PIN 127.0.0.1:{peers[1].port} {fingerprint2}")
        c.wait(b"TLS: pinned: added")
        require(len(pins.read_text().splitlines()) == 2)
        c.stop()
        pins.unlink()
        print("PASS independent pending endpoints and explicit fingerprint PIN")

        # A new handshake failure supersedes a previously displayed certificate.
        p = Peer(ctx)
        port = p.port
        c = Client(home)
        c.send(f"/server 127.0.0.1:+{port}:must-not-leak")
        c.wait(b"save this certificate without typing its fingerprint")
        require(p.done.wait(6) and not p.data)
        p.close()
        p = Peer(reject_tls=True, port=port)
        c.send(f"/server -SSL 127.0.0.1:{port}")
        c.wait(b"wrong version number")
        c.send(f"/TLS ACCEPT 127.0.0.1:{port}")
        c.wait(b"no certificate from")
        require(not pins.exists())
        c.stop()
        p.close()
        print("PASS a new failed handshake invalidates the old acceptance request")

        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        p = Peer(ctx)
        c = Client(home, cert=cert)
        c.send(f"/server 127.0.0.1:+{p.port}:tls12-secret")
        if not p.registered.wait(6):
            raise AssertionError((p.data, p.error, bytes(c.output)))
        c.stop()
        p.close()
        ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
        print("PASS TLS 1.2 compatibility with verified credentials")

        # WINDOW hooks may close/delete/replace a server during TLS diagnostics.
        cases = [
            ("*certificate verified*", "disconnect 1", True),
            ("*certificate verified*", "disconnect 1;server -delete 1", True),
            ("*connected using*", "disconnect 1;server -delete 1", True),
            ("*TLS: refusing*", "disconnect 1;server -delete 1", False),
            ("*certificate verified*", "disconnect 1;server -delete 1;server -add 127.0.0.1:+1", True),
        ]
        for pattern, action, trusted in cases:
            p = Peer(ctx)
            c = Client(home, cert=cert if trusted else None)
            c.send(f"/server -ADD 127.0.0.1:+{p.port}:must-not-leak")
            c.send(f'/^on ^window "{pattern}" {{{action}}}')
            c.send("/server 1")
            require(p.done.wait(6), "diagnostic hook did not close the connection")
            hook_saved = home / "hook-servers"
            c.send(f"/server -save {hook_saved}")
            c.send("/echo hook-survived")
            c.wait(b"hook-survived")
            if "-delete" in action:
                if f":+{p.port}" in hook_saved.read_text():
                    raise AssertionError(bytes(c.output))
            c.stop()
            p.close()
            require(not any(command in p.data for command in (b"PASS ", b"NICK ", b"USER ")), p.data)
        print("PASS TLS diagnostic hooks may close, delete and replace entries safely")

        p = Peer(reject_tls=True)
        c = Client(home, cert=cert)
        c.send(f"/server -ADD 127.0.0.1:+{p.port}:must-not-leak")
        hook_saved = home / "error-hook-servers"
        c.send('/^on ^window "*SSL connection failed*" {disconnect 1;server -delete 1}')
        c.send("/server 1")
        require(p.done.wait(6), "handshake error peer did not close")
        c.wait(b"wrong version number")
        c.send(f"/server -save {hook_saved}")
        c.send("/echo error-hook-survived")
        c.wait(b"error-hook-survived")
        if not hook_saved.exists():
            raise AssertionError(bytes(c.output))
        if f":+{p.port}" in hook_saved.read_text():
            raise AssertionError(bytes(c.output))
        c.stop()
        p.close()
        require(not any(command in p.data for command in (b"PASS ", b"NICK ", b"USER ")), p.data)
        print("PASS TLS handshake failure hook may delete its server safely")
