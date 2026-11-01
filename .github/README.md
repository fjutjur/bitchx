```
┌───────────────────────────────────────────────────────────────────────────┐
│                                                                           │
│               ▄▄▄▄    ██▓▄▄▄█████▓ ▄████▄   ██░ ██ ▒██   ██▒              │
│              ▓█████▄ ▓██▒▓  ██▒ ▓▒▒██▀ ▀█  ▓██░ ██▒▒▒ █ █ ▒░              │
│              ▒██▒ ▄██▒██▒▒ ▓██░ ▒░▒▓█    ▄ ▒██▀▀██░░░  █   ░              │
│              ▒██░█▀  ░██░░ ▓██▓ ░ ▒▓▓▄ ▄██▒░▓█ ░██  ░ █ █ ▒               │
│              ░▓█  ▀█▓░██░  ▒██▒ ░ ▒ ▓███▀ ░░▓█▒░██▓▒██▒ ▒██▒              │
│              ░▒▓███▀▒░▓    ▒ ░░   ░ ░▒ ▒  ░ ▒ ░░▒░▒▒▒ ░ ░▓ ░              │
│              ▒░▒   ░  ▒ ░    ░      ░  ▒    ▒ ░▒░ ░░░   ░▒ ░              │
│               ░    ░  ▒ ░  ░      ░         ░  ░░ ░ ░    ░                │
│               ░       ░           ░ ░       ░  ░  ░ ░    ░                │
│                    ░              ░                                       │
│                                                                           │
│                 ··· FJUTJUR fork ∙ 1.2.1-FJUTJUR-1.1.0 ···                │
└───────────────────────────────────────────────────────────────────────────┘
 ──[ about ]─────────────────────────────────────────────────────────────────
  what .......... fork of BitchX 1.2.1
  base .......... official SourceForge master eaf6456 (2019-12-28)
  release ....... FJUTJUR-1.1.0
 ──[ build ]─────────────────────────────────────────────────────────────────
  configure ..... ./configure --with-ssl && make
  run ........... ./source/BitchX
  docs .......... doc/fjutjur.txt ∙ doc/tls.txt
 ──[ changes ]───────────────────────────────────────────────────────────────
  input ......... server, DCC peer and user input validated; fixes for
                  remote crashes, buffer overflows and command injection
  tls ........... server certificates or pinned fingerprints verified
                  before sending anything
  signals ....... SIGHUP/SIGTERM/^C handled from the main loop
  dcc ........... records freed after hooks return
  features ...... retained and hardened
 ──[ scene ]─────────────────────────────────────────────────────────────────
  credits ....... ircii (michael sandroff ∙ troy rollo ∙ matthew green)
                  epic (jeremy nelson ∙ epic software labs)
                  bitchx (colten edwards ∙ panasync)
                  bitchx 1.2 (kevin easton ∙ tim cava)
                  tunnelvision (oweff) ∙ ratatosk
 ──[ license ]───────────────────────────────────────────────────────────────
  BSD ........... see COPYRIGHT; original copyright notices kept
 ────────────────────────────────────────────────────────────────────────────
```
