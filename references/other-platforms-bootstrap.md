# Other platforms: first access (lab-verified, 2026-10-03)

Read this before first access to a MikroTik RouterOS or VyOS device.

| Platform | First access | Then | Notes |
|---|---|---|---|
| **MikroTik RouterOS 7** (CHR 7.24.5) | serial: `CHR Login:` → `admin` → blank password → license prompt (Enter shows it, `q` exits) → forced `new password>` / `repeat` (use `send --secret-file`) | SSH, password auth | Serial output is unreliable on RouterOS (horizontal line scrolling garbles echoes): use serial only to bootstrap, run with `--no-marker`, verify over SSH. Native safety net: Safe Mode (to be wired into the protocol). |
| **VyOS** (rolling 2026.10.01, minisig-verified) | ISO boots to a serial login (`vyos`/`vyos`); `install image` asks: continue, image name, password ×2, console (answer `S` for serial), disk, wipe confirm, use all space, boot config | SSH, password auth (`vyos` user) | Configure by pushing a vbash script (`source /opt/vyatta/etc/functions/script-template; configure; set ...; commit; save; exit`). Typing `?` opens context help, never send it raw. Native safety net: `commit-confirm` (to be wired in). |
