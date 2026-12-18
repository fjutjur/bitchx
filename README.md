```
    ┌─ BitchX 1.2.1, the FJUTJUR fork
    └──» terminal IRC client ─┐

BitchX 1.2.1, the terminal IRC client, forked from the SourceForge tree
at eaf6456 (2019-12-28). Commands, scripting and looks are as they
were, except as listed below.

FJUTJUR names the fork in version strings and release tags.
```

![BitchX /INFO 12 and TunnelVision in white and magenta above a simulated #unix conversation about sendmail](doc/bitchx.png)

BitchX with TunnelVision by oweff, using `/theme 13` and `/INFO 12`.
The session is simulated. TunnelVision is a separate script.

```
─── Changes since upstream ────────────────────────────────── ── ─ ─
 - Server TLS verifies the certificate before sending any IRC traffic;
   see doc/tls.txt. SASL PLAIN is sent only over verified TLS.
 - Input from servers, channels, CTCP and DCC peers is bounded and
   checked. Fixes cover overflows, command injection, use after free,
   and control bytes reaching the terminal.
 - Saved settings, server lists and /SET LOG files must be regular
   files owned by you, with one link, no final symlink and mode 0600.
   Downloads have separate checks. Script $open() uses your umask.
   See doc/threat-model.txt.
 - Server connections no longer block input (through a SOCKS proxy the
   wait is bounded). Binding the configured local address fails closed.
   There is no built-in server list.
 - DCC chat, bot and file transfer writes no longer block. DCC -e and
   -ssl are removed; DCC is plaintext and unauthenticated.
 - Native detach and scr-bx are removed (use tmux or screen). Code for
   OS/2, native Windows and the GTK and PM front ends is removed.
 - Regression suite under tests/, run by make check.

 NEWS has the changes by release; doc/fjutjur.txt has what you may
 notice.

─── Priorities ────────────────────────────────────────────── ── ─ ─
 - Security first: input, TLS, files.
 - The classic BitchX look, the scripting language and most commands
   stayed.
 - Support for OS/2 and native Windows is gone, along with twelve
   plugins.
 - Small patches on the upstream tree, with a test where one can reach
   the code.

─── Build and run ─────────────────────────────────────────── ── ─ ─
 Needs a C compiler, make, ncurses or termcap, and OpenSSL headers.
 configure tries the hardening flags (PIE, full RELRO, FORTIFY, stack
 protector and others) and keeps those the toolchain accepts;
 --disable-hardening builds without them.
 Tested on Linux x86_64 with glibc, GCC and Clang. See tests/README
 for checks that can be skipped.
 IPv6 off, unless configured with --enable-ipv6.

     ./configure --with-ssl
     make
     make check
     ./source/BitchX

 make check needs python3 and the openssl command; see tests/README.

 For TLS use /server -SSL <hostname>:6697 with your network's host
 and TLS port. Check doc/tls.txt before adding a certificate pin.
 A new server entry uses plaintext unless you ask for TLS. BitchX
 gives no warning before sending a server password over plaintext.
 Saved entries keep their TLS setting.

 Plugins under dll/ are optional. Build them with --with-plugins.
 See dll/README for the scope of testing and known limitations.

 Put personal scripts in ~/.BitchX/scripts and load them by name.
 To load a file from the current directory, use /load ./name.
 Scripts and plugins run with your permissions. See doc/fjutjur.txt
 if you set IRCPATH or LOAD_PATH.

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
 IRC input is treated as hostile. Report security problems privately to
 fjutjur@fjutjur.io; see SECURITY.md. Only the latest release is supported.

─── Contributing ──────────────────────────────────────────── ── ─ ─
 Keep each patch focused on one change. Preserve copyright notices
 and the original file encoding, including CP437 artwork. Include a
 regression test for fixes where possible. Give the compiler, configure
 options and test results, including skips. Use loopback peers for tests.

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
```
