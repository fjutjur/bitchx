#!/usr/bin/env python3
"""Remote input that must not act for the user: files, status bar, server
lookup and the DCC partyline.  Usage: remote_consent.py /path/to/BitchX."""
import fcntl
import os
import pty
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

binary = os.path.abspath(sys.argv[1])
from network_regression import Client  # consumes binary path from argv


def listen(case):
    s = socket.socket()
    case.addCleanup(s.close)
    s.bind(("127.0.0.1", 0))
    s.listen(4)
    s.settimeout(5)
    return s, s.getsockname()[1]


class Loopback(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        self.dir = self.client.path / "dl"
        self.dir.mkdir()
        self.client.command(f"/set DCC_DLDIR {self.dir}")
        self.client.command("/set DCC_AUTOGET OFF")
        self.client.command("/set DCC_AUTORESUME OFF")
        self.client.barrier("settings")

    def tearDown(self):
        self.assertIsNone(self.client.process.poll(), self.client.output[-3000:])
        self.assertNotIn(b"runtime error:", self.client.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", self.client.output)

    def say(self, text, nick="peer"):
        self.client.send(f":{nick}!u@h PRIVMSG bxreview :{text}\r\n".encode())

    def not_connected(self, listener):
        self.assertEqual(select.select([listener], [], [], 0.7)[0], [], "client connected")


class Files(Loopback):
    def load_pack(self):
        pack = self.client.path / "pack.bin"
        pack.write_bytes(b"pack")
        (self.client.path / ".cdcc.save").write_text(
            f"#cdcc save file 1.0\n{pack}\ntest 1\n\n0 4 0.00 0 0 \n")
        self.client.command("/cdcc load")
        self.client.barrier("pack-loaded")
        self.assertIn(b"1 pack loaded", self.client.output.replace(b"\x02", b""))

    def test_remote_cdcc_resume_does_not_accept_an_offer(self):
        listener, port = listen(self)
        self.load_pack()
        mine = self.dir / "notes.txt"
        mine.write_bytes(b"mine")
        self.say(f"\x01DCC SEND notes.txt 2130706433 {port} 8\x01")
        self.say("cdcc resume #1")
        self.say(f"\x01DCC ACCEPT notes.txt {port} 4\x01")
        self.client.barrier("cdcc-done")
        self.not_connected(listener)
        self.assertEqual(mine.read_bytes(), b"mine")
        self.assertFalse([l for l in self.client.received if b"DCC RESUME" in l])

    def test_remote_cdcc_send_still_works(self):
        self.load_pack()
        self.say("cdcc send #1")
        self.client.wait_wire(lambda l: b"DCC SEND pack.bin" in l)

    def resend(self, name, size):
        listener, port = listen(self)
        self.say(f"\x01DCC RESEND {name} 2130706433 {port} {size}\x01")
        self.client.barrier("resend-" + name)
        return listener

    def test_resend_does_not_append_unasked(self):
        mine = self.dir / "notes.txt"
        mine.write_bytes(b"mine")
        self.client.command("/set DCC_AUTOGET ON")
        self.client.barrier("autoget")
        self.not_connected(self.resend("notes.txt", 8))
        self.assertEqual(mine.read_bytes(), b"mine")

    def test_exempt_nick_does_not_append_unasked(self):
        mine = self.dir / "notes.txt"
        mine.write_bytes(b"mine")
        self.client.command("/dcc exempt +peer")
        self.client.barrier("exempt")
        self.not_connected(self.resend("notes.txt", 8))
        self.assertEqual(mine.read_bytes(), b"mine")

    def test_resend_still_fetched(self):
        # a new file, and an existing one once the user allows it
        self.client.command("/set DCC_AUTOGET ON")
        self.client.barrier("autoget")
        self.resend("new.bin", 8).accept()[0].close()
        (self.dir / "old.bin").write_bytes(b"mine")
        self.client.command("/set DCC_AUTORESUME ON")
        self.client.barrier("autoresume")
        self.resend("old.bin", 8).accept()[0].close()


class OfferLine(Loopback):
    def offer_line(self, request, name, marker=b"request from"):
        start = len(self.client.output)
        self.say(f"\x01DCC {request}\x01")
        self.client.barrier("offer-" + name)
        plain = re.sub(rb"\x1b\[[0-9;]*m", b"", bytes(self.client.output[start:]))
        lines = [l for l in plain.splitlines() if marker in l]
        self.assertEqual(len(lines), 1, plain[-3000:])
        return lines[0]

    def test_file_name_cannot_fake_the_sender(self):
        line = self.offer_line('SEND "a friend ok@good.test" 2130706433 5000 8', "send")
        self.assertIn(b'("a_friend_ok@good.test") request from peer[u@h [127.0.0.1:5000]]', line)

    def test_chat_description_cannot_fake_the_sender(self):
        line = self.offer_line('CHAT "a friend ok@good.test" 2130706433 5000', "chat")
        self.assertIn(b"(a_friend_ok@good.test) request from peer[u@h [127.0.0.1:5000]]", line)

    def test_tab_in_a_name_cannot_fake_the_sender(self):
        line = self.offer_line("SEND a\tfriend\tok@good.test 2130706433 5000 8", "tab")
        self.assertIn(b'("a_friend_ok@good.test") request from peer[u@h [127.0.0.1:5000]]', line)

    def test_empty_description_keeps_its_place(self):
        # Only the part after the last slash is kept: here, nothing.
        self.client.command("/on #-dcc_request 1 * echo HOOK[$*]")
        self.client.barrier("hook-ready")   # the offer may be read before it otherwise
        for kind in ("CHAT", "BOT"):
            with self.subTest(kind=kind):
                line = self.offer_line(f"{kind} dir/ 2130706433 5000", kind,
                                       b"DCC " + kind.encode() + b" (")
                self.assertIn(b"(_) request from peer[u@h [127.0.0.1:5000]]", line)
                # the hook gets the name as it is
                self.assertIn(b"HOOK[peer " + kind.encode() + b"  0]", self.client.output)

    def test_other_file_names_keep_their_place(self):
        for name, shown in (("notes.txt", b'("notes.txt")'), ("dir/", b'("_")')):
            with self.subTest(name=name):
                line = self.offer_line(f"SEND {name} 2130706433 5000 8", "name")
                self.assertIn(b"DCC GET " + shown + b" request from peer[u@h [127.0.0.1:5000]]", line)

    def test_unknown_offer_names_the_sender(self):
        for request, shown in (
                ('SCHAT "a friend"', b"SCHAT (a_friend)"),
                ("SCHAT a\tfriend", b"SCHAT (a_friend)"),
                ("SCHAT dir/", b"SCHAT (_)"),
                ("X\tY\tZ name", b"X_Y_Z (name)")):
            with self.subTest(request=request):
                line = self.offer_line(request + " 2130706433 5000", "unknown", b"Unknown DCC")
                # nothing may follow the nick
                self.assertTrue(line.rstrip().endswith(b"Unknown DCC " + shown + b" received from peer"), line)

    def test_hook_gets_the_file_name_unchanged(self):
        self.client.command("/on #-dcc_request 1 * echo HOOK[$*]")
        self.client.barrier("hook-ready")   # the offer may be read before it otherwise
        self.offer_line('SEND "a friend.txt" 2130706433 5000 8', "hook")
        self.assertIn(b"HOOK[peer GET a friend.txt 8]", self.client.output)


class Partyline(Loopback):
    def chat(self, nick):
        listener, port = listen(self)
        self.say(f"\x01DCC CHAT chat 2130706433 {port}\x01", nick)
        self.client.barrier("offer-" + nick)
        self.client.command("/dcc chat " + nick)
        sock, _ = listener.accept()
        self.addCleanup(sock.close)
        sock.settimeout(5)
        self.client.barrier("chat-" + nick)
        return sock

    def silent(self, sock):
        self.client.barrier("silent")
        self.assertEqual(select.select([sock], [], [], 0.5)[0], [], "text was delivered")

    def test_partyline_is_closed_without_bot_mode(self):
        friend, peer = self.chat("friend"), self.chat("peer")
        peer.sendall(b".chat\n")
        self.assertIn(b"not open", peer.recv(4096))
        peer.sendall(b".cmsg friend injected\n")
        self.silent(friend)

    def test_cmsg_reaches_partyline_members_only(self):
        self.client.command("/set BOT_PASSWD sesame")
        friend, peer = self.chat("friend"), self.chat("peer")
        self.client.command("/set BOT_MODE ON")
        self.client.barrier("bot-mode")
        peer.sendall(b".chat sesame\n")
        self.assertIn(b"TwilightZone", peer.recv(4096))
        peer.sendall(b".cmsg friend injected\n")
        self.silent(friend)
        friend.sendall(b".chat sesame\n")
        self.assertIn(b"TwilightZone", friend.recv(4096))
        peer.sendall(b".cmsg friend welcome\n")
        self.assertIn(b"welcome", friend.recv(4096))


class ServerLookup(Loopback):
    def test_claimed_name_does_not_choose_the_server(self):
        c = self.client
        target, port = listen(self)
        # The connected server takes the name of a later entry.
        c.command(f"/server -add localhost {port}")
        c.send(b":localhost 004 bxreview localhost test-1 iow ovbnt\r\n"
               b"PING :claimed\r\n")
        c.wait_wire(lambda l: l.startswith(b"PONG ") and b"claimed" in l)
        c.command("/server localhost")
        sock, _ = target.accept()
        sock.close()

    def test_claimed_name_is_not_a_known_server(self):
        c = self.client
        c.send(b":claimed.invalid 004 bxreview claimed.invalid test-1 iow ovbnt\r\n")
        c.barrier("claimed")
        c.command(f"/server -add claimed.invalid {c.port}")
        c.command("/server")
        # -add moves commands to the new entry, so no barrier on the wire
        c.wait_output("listed")
        self.assertRegex(bytes(c.output), rb" 0\) 127\.0\.0\.1 ")
        self.assertRegex(bytes(c.output), rb" 1\) claimed\.invalid ")


class StatusBar(unittest.TestCase):
    def test_remote_text_is_not_expanded(self):
        listener, port = listen(self)
        home = tempfile.TemporaryDirectory(prefix="bitchx-status-")
        self.addCleanup(home.cleanup)
        os.mkdir(home.name + "/.BitchX", 0o700)
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 150, 0, 0))
        env = {k: v for k, v in os.environ.items() if not k.startswith("IRC")}
        env.update(HOME=home.name, IRCLIB=home.name, IRCPATH=home.name, TERM="xterm",
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1")
        child = subprocess.Popen([binary, "-A", "-q", "-n", "bxreview", f"127.0.0.1:{port}"],
                                 cwd=home.name, env=env, stdin=slave, stdout=slave,
                                 stderr=slave, start_new_session=True)
        os.close(slave)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        server, _ = listener.accept()
        self.addCleanup(server.close)
        out = bytearray()

        def plain(start=0):
            return re.sub(rb"\x1b(?:\[[0-9;?]*[A-Za-z]|\([A-Z0-9])", b"", bytes(out[start:]))

        def wait_for(text, start=0):
            end = time.monotonic() + 10
            while time.monotonic() < end:
                if text in plain(start):
                    return
                for fd in select.select([master, server], [], [], 0.1)[0]:
                    if fd is master:
                        out.extend(os.read(master, 65536))
                    else:
                        server.recv(65536)
            raise AssertionError((text, plain(start)[-2500:]))

        def type_line(text):
            os.write(master, text.encode() + b"\n")

        server.sendall(b":t 001 bxreview :hi\r\n:t 004 bxreview t v iow ov\r\n:t 376 bxreview :x\r\n:t NOTICE bxreview :READY\r\n")
        wait_for(b"READY")
        type_line("/set STATUS_DOES_EXPANDOS ON")
        type_line("/wset STATUS_USER1 U${40+3}U")
        type_line("/wset STATUS_FORMAT1 F${50+5}F %1 %C <%-> E")
        # the user's own text is still expanded
        wait_for(b"F55F U43U")
        start = len(out)
        server.sendall(b":bxreview!u@h JOIN :#z${41+1}q\r\n"
                       b":t 332 bxreview #z${41+1}q :top\\${60+6}ic ${70+7}\r\n")
        wait_for(b"top\\${60+6}ic ${70+7}", start)
        wait_for(b"#z${41+1}q", start)
        type_line("/eval echo S$statsparse(%1 %C)S")
        wait_for(b"SU43U", start)
        type_line("/wset STATUS_FORMAT1 G${50+5}G %1 %C <%-> E")      # redraw the bar
        wait_for(b"G55G U43U #z${41+1}q <top\\${60+6}ic ${70+7}> E", start)
        seen = plain(start)
        self.assertIsNone(child.poll())
        for evaluated in (b"#z42q", b"66ic", b"ic 77"):
            self.assertNotIn(evaluated, seen)


if __name__ == "__main__":
    unittest.main()
