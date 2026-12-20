# Security

IRC input is treated as hostile. If input from a server, channel
member, CTCP or DCC peer, or TLS peer can crash the client, run
commands or write outside the files the user chose, that is a security
bug, subject to the known limits below.

## Supported versions

Only the latest release is supported. Releases are annotated tags named
`FJUTJUR-x.y.z`, listed in `NEWS`. Fixes are made on `master` and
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
- the smallest input or steps that reproduce the problem. A loopback
  script or raw line is preferred;
- sanitizer output or a backtrace, if available;
- whether the report or its details are already public.

Do not test against IRC networks or users you do not control. A local
server on loopback is enough to reproduce parser bugs.

No promises on response time. `NEWS` lists fixes.
`doc/advisories.txt` also lists fixes for published advisories.

## Scope

In scope:

- the client (`source/`, `include/`) built with
  `./configure --with-ssl` or `--without-ssl`;
- the `wserv` helper used by `/WINDOW CREATE`.

Best effort:

- plugins under `dll/`: inherited from upstream, built only with
  `--with-plugins`. See `dll/README` for the limited checks performed.
- scripts under `script/` and third-party scripts.

Known limits documented in `doc/fjutjur.txt` and `doc/threat-model.txt`
are not treated as new reports:

- DCC is plaintext and does not authenticate the peer;
- `/dcc bot` accepts the first connection to its port and can run
  commands;
- a script or `/on` hook that changes state during a command
  (for example, deletes servers) is not defended against; your own
  scripts are trusted code;
- `INPUT_ALIASES` expands text taken from other users. It is off by
  default; leave it off.

`doc/threat-model.txt` describes what the fork defends against.

## Review

Most patches in this fork were written and reviewed with AI coding
tools (Claude, Codex, Gemini), directed and reviewed by the maintainer;
commit trailers record which. No independent security audit has been
done. /sigh
