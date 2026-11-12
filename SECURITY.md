# Security

IRC input is treated as hostile. Input from a server, channel member,
CTCP or DCC peer, or TLS peer must not cause memory errors or command
execution. It must not write outside the files the user chose.
Failures are security bugs.

## Supported versions

Only the latest release is supported. Releases are annotated tags named
`FJUTJUR-x.y.z`; `NEWS` lists them. Fixes are made on `master` and
released as a new tag. Older releases do not get fixes.

`/version` and `BitchX -v` show the exact version.

## Reporting

Send reports to fjutjur@fjutjur.io. Do not open a public issue for a
security problem.

Include:

- the version (`BitchX -v`), or the commit if built between releases;
- operating system, compiler and `configure` options;
- what the attacker controls (server, channel text, CTCP, DCC, a local
  file, a local user) and what happens;
- the smallest input or steps that reproduce it. A loopback script or
  raw line is preferred;
- sanitizer output or a backtrace, if available;
- whether the report or its details are already public.

Do not test against IRC networks or users you do not control. A local
server on loopback is enough to reproduce parser bugs.

There are no response deadlines. Fixes are listed in `NEWS`. Fixes for
published advisories are also listed in `doc/advisories.txt`.

## Scope

In scope:

- the client (`source/`, `include/`) built with
  `./configure --with-ssl` or `--without-ssl`;
- the `wserv` helper used by `/WINDOW CREATE`.

Best effort:

- plugins under `dll/`: inherited from upstream, built only with
  `--with-plugins`, and not reviewed by this fork;
- scripts under `script/` and third-party scripts.

Known limits, documented in `doc/fjutjur.txt` and `doc/threat-model.txt`,
are not treated as new reports:

- DCC over TLS is encrypted but does not authenticate the peer;
- `/dcc bot` accepts the first connection to its port and can run
  commands;
- a script or `/on` hook that changes state in the middle of a command
  (for example, deletes servers) is not defended against; your own
  scripts are trusted code;
- `INPUT_ALIASES` expands text taken from other users. It is off by
  default; leave it off.

`doc/threat-model.txt` describes what the fork defends against.

## How the fork is made

The fork is directed by its owner and written with AI coding agents.
No independent human security audit has been done.
