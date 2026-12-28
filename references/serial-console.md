# Serial console details

Read this before `run`, `push` or `send` with `scripts/newton-serial.py`. The safety rules are in "Serial console" in `../SKILL.md`.

- POSIX shells (OpenWrt ash, Linux, VyOS vbash): `run` wraps the command in start/end markers and
  writes the per-run real exit to stderr as `REMOTE-EXIT: 0|1` (stdout only carries the body inside
  the untrusted block); `push <local> <remote>` copies a text file (heredoc + byte-count check).
  Non-POSIX CLIs (RouterOS, IOS, Junos): add `--no-marker` (prompt detection).
- `send "<text>"` / `send --secret-file F` answers interactive prompts one at a time (first-boot wizards,
  installers); `--expect REGEX` stops early, `--wait S` bounds the capture.
- **(verified)** on a real serial console (Proxmox VM `ttyS0` via `socket://`): login, repeated
  commands, multi-line output, re-login after logout, timeout, refusals, no password in transcripts.
  **Not yet tested on a physical USB console cable or a router UART.**
- Hardware: USB-to-RJ45 console cable for enterprise gear (Cisco, Fortinet, Juniper, MikroTik);
  3.3V USB-TTL UART for consumer routers (case opened; never connect the adapter's VCC pin).
