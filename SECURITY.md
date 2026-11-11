# Security

IRC input is treated as hostile. Anything a server, a channel member, a
CTCP or DCC peer, or a TLS peer can send is expected to be handled without
memory errors, command execution or writes outside the files the user
chose. A case where that fails is a security bug.

## Supported versions

Only the latest release is supported. Releases are annotated tags named
`FJUTJUR-x.y.z`; `NEWS` lists them. Fixes are made on `master` and
released as a new tag. Older releases do not get fixes.

`/version` and `BitchX -v` show the exact version.

## Reporting

Send reports to fjutjur@fjutjur.io. GitHub private vulnerability
reporting is also enabled for this repository. Do not open a public issue
for a security problem.

Please include:

- the version (`BitchX -v`), or the commit if built between releases;
- operating system, compiler and `configure` options;
- what the attacker controls (server, channel text, CTCP, DCC, a local
  file, a local user) and what happens;
- the smallest input or steps that reproduce it. A loopback script or a
  raw line is best;
- sanitizer output or a backtrace, if you have one;
- whether the report or its details are already public.

Do not test against IRC networks or users you do not control. A local
server on loopback is enough to reproduce parser bugs.

## What to expect

This is a small project and gives no response deadlines. Reports are read
and answered by a maintainer. A confirmed problem is fixed on a topic
branch with a regression test, reviewed, and released as a new tag. The
fix is listed in `NEWS` and in `doc/advisories.txt`.

## Scope

In scope:

- the client (`source/`, `include/`) as built by
  `./configure --with-ssl` or `--without-ssl`;
- the `wserv` helper used by `/WINDOW CREATE`.

Best effort:

- plugins under `dll/`. They are inherited from upstream, are not built
  unless `--with-plugins` is given, and have not been reviewed by this
  fork;
- scripts under `script/` and third-party scripts.

Known limits, documented in `doc/fjutjur.txt` and not treated as new
reports:

- DCC over TLS is encrypted but does not authenticate the peer;
- `/dcc bot` accepts the first connection to its port and can run
  commands;
- `INPUT_ALIASES` expands text taken from other users. It is off by
  default and should stay off.

`doc/threat-model.txt` describes what the fork defends against.

## How the fork is made

The fork is written with AI coding agents under its owner's direction.
Changes are reviewed and tested before they are merged. No independent
human security audit has been done.
