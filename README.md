```
    ┌─ BitchX 1.2.1, the FJUTJUR fork
    └──» terminal IRC client ─┐

Forked from the SourceForge tree at eaf6456 (2019-12-28).
```

[Download FJUTJUR-2.4.0](../../releases/tag/FJUTJUR-2.4.0) · [Verify the source](doc/source-archive.txt) · [Upgrade notes](doc/fjutjur.txt)

![White and magenta BitchX and TunnelVision logos above a #unix chat about sendmail](doc/bitchx.png)

The staged session uses TunnelVision for the lower banner and status bar.
This separate script is not bundled with BitchX.

```
─── Changes since upstream ────────────────────────────────── ── ─ ─
 - Server TLS verifies the certificate before sending any IRC traffic;
   see doc/tls.txt. SASL PLAIN is sent only over verified TLS.
 - Fixes for server, channel, CTCP and DCC input cover overflows,
   command injection, use after free and control bytes reaching the
   terminal. See doc/threat-model.txt for the limits.
 - Saved settings, server lists and /SET LOG files must be regular
   files owned by you, with one link, no final symlink and mode 0600.
   Downloads have separate checks. Script $open() uses your umask.
 - Server connections no longer block input (through a SOCKS proxy the
   wait is bounded). Binding the configured local address fails closed.
   There is no built-in server list.
 - DCC chat, bot and file transfer writes no longer block. DCC -e and
   -ssl are removed; DCC is plaintext and unauthenticated.
 - /DETACH and scr-bx are gone. Use tmux or screen.
 - Dropped OS/2, native Windows, the GTK and PM front ends and
   twelve plugins.

─── Build and run ─────────────────────────────────────────── ── ─ ─
 Needs a C compiler, make, ncurses or termcap, and OpenSSL headers.
 make check needs python3 and the openssl command.
 configure tries the hardening flags (PIE, full RELRO, FORTIFY, stack
 protector and others) and keeps those the toolchain accepts;
 --disable-hardening builds without them.
 Tested on Linux x86_64 with glibc, GCC and Clang. See tests/README
 for checks that can be skipped.
 IPv6 off, unless configured with --enable-ipv6.

     ./configure --with-ssl
     make
     make check
     ./source/BitchX -N

 -N starts without auto-connecting. In the client, use the full
 host name and your network's TLS port. This example uses 6697.

     /server -SSL <hostname>:6697

 A port alone does not select TLS. A new server entry uses plaintext
 unless you ask for TLS. BitchX gives no warning before sending a
 server password over plaintext. Saved entries keep their TLS setting.
 Check doc/tls.txt before adding a certificate pin.

 BitchX -v shows the fork version. Date (20141114) is the original
 client's internal version, also available to scripts as $V.

 Plugins under dll/ are optional. Build them with --with-plugins.
 See dll/README for the scope of testing and known limitations.

 Put personal scripts in ~/.BitchX/scripts and load them by name.
 Since 2.4.0 the default LOAD_PATH omits the current directory.
 Use /load ./name for a local file. Check IRCPATH, saved settings
 and nested loads before upgrading. Scripts and plugins run with
 your permissions.

─── Documentation ─────────────────────────────────────────── ── ─ ─
 NEWS                    releases of this fork
 SECURITY.md             reporting security problems
 doc/fjutjur.txt         migration, behavior changes and rollback
 doc/tls.txt             TLS connections and certificate pins
 doc/native-display.txt  built-in artwork on UTF-8 terminals
 doc/threat-model.txt    what the fork defends against
 doc/advisories.txt      published BitchX advisories and their status in
                         this tree
 tests/README            running the regression suite
 dll/README              status of the inherited plugins
 doc/README-1.2.1        original 1.2.1 release notes and acknowledgements
 INSTALL                 building and installing
 doc/source-archive.txt  release tarballs and version checks
 doc/changelog           upstream development history

─── Security ──────────────────────────────────────────────── ── ─ ─
 Report security bugs privately to fjutjur@fjutjur.io.
 See SECURITY.md.

─── Contributing ──────────────────────────────────────────── ── ─ ─
 One change per patch. Keep copyright notices and file encodings
 intact, including CP437 artwork. Add a regression test where possible.
 Give the compiler, configure options and test results, including skips.
 Test on loopback only.

─── Credits ───────────────────────────────────────────────── ── ─ ─
 BitchX: Colten Edwards (panasync) and contributors.
 BitchX 1.2: Kevin Easton, Tim Cava and contributors.
 ircII: Michael Sandroff, Troy Rollo and Matthew Green.
 EPIC: Jeremy Nelson and EPIC Software Labs.
 Thanks to tunnelvision (oweff), ratatosk, and the artists, scripters,
 packagers and users who contributed to BitchX.

─── License ───────────────────────────────────────────────── ── ─ ─
 This is an independent fork. Original notices are kept in COPYRIGHT
 and individual files; some plugins carry their own notices (see
 dll/README). The client is under the 3-clause BSD license in COPYRIGHT.

                                                            /quit ─┐
                                           └─ Connection closed «──┘
```
