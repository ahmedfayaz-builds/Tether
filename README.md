# Tether

Clean-room Rust desktop workspace inspired by PuTTY and MobaXterm: a Rune-native multi-tab terminal workspace, SSH/SFTP/tunnel engines, PPK key tools, OpenSSH-agent-protocol agent, encrypted vault, macros, and diagnostics. One binary runs both the GUI and headless CLI.

See [`docs/re_matrix.md`](docs/re_matrix.md) for binary audit evidence, feature mapping, compatibility targets, verification results, and `UNVERIFIED_FROM_BINARY` items.

## Build

```powershell
cargo check
cargo build
cargo test
```

On Linux, install the udev headers first (needed by the `serialport` crate), for example `sudo apt-get install libudev-dev pkg-config` on Debian/Ubuntu. Windows and macOS need no extra system packages.

Default GUI rendering uses the native GPU-rendered [Rune](https://github.com/anomalyco/rune) framework, pinned to `dev` rev `3f9d33d8065f28a6d164a2b33dad06fbbf497d77`, with `ring` crypto. No system OpenSSL/libssh2 is required. Rune also renders the app headlessly to PNG and exposes its element tree for verification.

## Run

```powershell
cargo run                 # opens the GUI
cargo run -- gui          # explicit GUI
cargo run -- --help
```

### Headless CLI

```powershell
# Interactive SSH or one-shot command
tether ssh alice@example.com
tether ssh -P 2222 -i C:\keys\id.ppk alice@example.com "uname -a"
tether exec --password-file pw.txt alice@example.com "cat /etc/hostname"

# Tunnels
tether ssh -N -L 8080:127.0.0.1:80 alice@example.com
tether ssh -N -D 1080 alice@example.com
tether ssh -N -R 9000:127.0.0.1:9000 alice@example.com

# SFTP / SCP copy (SFTP by default; -O/--scp uses the SCP wire protocol)
tether sftp alice@example.com --list /var/log
tether sftp alice@example.com --get /etc/hosts C:\temp\hosts.txt
tether sftp alice@example.com --put .\local.bin /tmp/local.bin
tether scp -r .\site alice@example.com:/var/www/site
tether scp -O -r .\site alice@example.com:/var/www/site

# Keys (PPK v2/v3 + encrypted/unencrypted OpenSSH; RSA, Ed25519, ECDSA, DSA)
tether keygen generate -t ed25519 -C "me@laptop" -o id.ppk --encrypt --passphrase-env KEY_PASS
tether keygen generate -t ecdsa -C "me@laptop" -o id_ecdsa.ppk
tether keygen generate -t dsa -b 2048 -C "me@laptop" -o id_dsa.ppk
tether keygen generate -t rsa -b 3072 -o id_rsa.ppk
tether keygen inspect id.ppk --passphrase-env KEY_PASS
tether keygen convert id.ppk -O openssh -o id_openssh --passphrase-env KEY_PASS
tether keygen public id.ppk --passphrase-env KEY_PASS

# OpenSSH-agent-protocol agent over local IPC
tether agent start --socket tether-agent --key id.ppk
tether agent add --socket tether-agent --key second.ppk
tether agent list --socket tether-agent
tether agent remove --socket tether-agent --fingerprint SHA256:...
tether agent removeall --socket tether-agent

# Diagnostics
tether diag dns example.com
tether diag ports example.com --ports 22,80,443,8000-8010
tether diag ping 1.1.1.1
tether diag wake AA:BB:CC:DD:EE:FF --target 255.255.255.255
tether diag scan 192.168.1.0/24
tether diag oui dc:a6:32:67:f3:68
tether diag creds mikrotik --category router
tether tftp --bind 127.0.0.1:69 --root .\pub
tether http --bind 127.0.0.1:8080 --root .\pub

# Import/export sessions
tether import openssh C:\Users\me\.ssh\config
tether import putty-reg .\putty-sessions.reg
tether import mobaxterm .\MobaXterm.ini
tether export openssh .\sessions.sshconfig
tether export mobaxterm .\sessions.ini
tether export toml .\sessions-export.toml
```

Useful connection flags: `-l user`, `-P port`, `-i key.ppk`, `--protocol ssh|telnet|rlogin|raw|serial`, `--load saved-session`, `--password-file`, `--password-env`, `--key-passphrase-file`, `--key-passphrase-env`, `--strict-host-key`, `--host-key-fingerprint SHA256:...`, `--insecure-host-key`, `--known-hosts`, `--agent-socket`, `-A/--agent-forward`, `--proxy-jump user@jump:22`, `--proxy-command "ssh -W %h:%p jump"`, `--sshlog out.log`, `--sshrawlog out.raw`, `--x11`, `--share`, `--share-name`, `-nc host:port`, `--rdp`, `--vnc`; `tether share --name ops host` keeps a share broker running.

Secrets are never accepted as literal password CLI flags. Prefer `--password-env` with a file/env supplied by your secret manager, or a terminal prompt. `--insecure-host-key` is for labs/tests only.

## GUI

Launch `tether` (or `tether gui`). The Rune shell is built from `src/ui/`:

- **Typography**: bundled Geist variable font for UI and JetBrains Mono for terminal/command text (`assets/fonts/`, OFL).
- **Themes**: four first-party palettes — Obsidian (default, neutral obsidian with electric cobalt), Midnight Teal, Warm Charcoal and Light. Chrome stays monochrome with one accent; the palette is switched from Settings > Appearance or the command palette.
- **Top bar (52px)**: terminal mark and Tether wordmark, sidebar toggle, quiet tabs with status dots in a horizontally scrollable strip, quick-connect `+`, `Ctrl K` Search trigger and Settings. SFTP, Tunnels and Keychain live in the sidebar navigation and command palette.
- **Left sidebar (260px, collapsible)**: workspace header, icon + label navigation (Hosts, SFTP, Tunnels, Keychain, Snippets, Known hosts) with counts only when non-zero, host filter with new-host button, collapsible folder tree of saved hosts loaded from `sessions.toml`, quiet empty sidebar and section panels. Snippets can be added/removed inline and persist; Known hosts reads the real `known_hosts` file and supports remove/refresh.
- **Clean workspace**: starts with no demo data. With no tabs open it shows a left-aligned empty state with New host, Quick connect and a quiet local-files link. Opening a saved host creates a terminal tab and connects through the real `ssh` engine (`run_session`) in a background worker; the VT output renders live in the terminal with its own colours (16, 256 and true colour, bold/dim/italic/underline/reverse) and a cursor block. Click the terminal (or just start typing) and every key goes to the session: Ctrl-C, Tab, arrows, function keys, Esc, with application-cursor mode, bracketed paste (Ctrl+V or Ctrl+Shift+V on Windows, Ctrl+Shift+V on Linux, Shift+Insert, Cmd+V on macOS) and cursor-position replies, so vim, top and less work. The terminal grid follows the pane size and the server is told on every resize. App shortcuts move to Ctrl+Shift (Ctrl+Shift+K for the palette) while the terminal has the keyboard. A bottom command bar (Up/Down history, broadcast) still sends whole lines, with reconnect and close controls. Password sessions without a resolved vault secret prompt for a password kept in memory only. Tabs support arbitrary nested vertical/horizontal split panes, pane focus, collapse-on-close, and broadcast input to all live sessions.
- **Views**: dual-pane SFTP tab with real local and real remote SFTP workers (breadcrumbs, upload/download/new folder/delete/retry); Network Scanner & Default Credentials tab (subnet CIDR/range scan, Windows `SendARP` / ICMP sweep for silent hosts, 53k+ IEEE MA-L/MA-M/MA-S MAC OUI vendor detection, reverse DNS/mDNS/NetBIOS hostname lookup, SSH banner fingerprinting, searchable factory defaults by brand/model/type, one-click connect/save); Keys & Agent with real Ed25519/ECDSA/RSA key generation (PPK v3/v2, encrypted or plain OpenSSH, optional passphrase, real fingerprint/file write) and live agent identity list/remove/clear; Settings (Appearance theme picker + palette swatches, Terminal, Keybindings, Security & vault with vault unlock/lock/add/remove secret manager and `password_ref` resolution, Network).
- **Tunnels & diagnostics drawer**: saved forwards from `sessions.toml` with Add/Edit/Delete forward modal and live enable switches backed by `ssh::run_tunnel` workers; Diagnostics runs real TCP probes against saved SSH hosts and active forwards on a worker thread; Port scan, Network discovery shortcuts (Scanner / Defaults), and Wake-on-LAN quick actions.
- **Overlays**: fuzzy command palette (`Ctrl K`) with keyboard navigation and group icons (hosts, tabs, snippets, tunnels, known hosts, external X11/RDP/VNC hooks); profile modal with General, Auth & keys, Network & tunnels (ProxyJump/ProxyCommand and profile forwards) and Appearance tabs, persisted to `sessions.toml`; quick-connect modal; tunnel-forward modal; SSH password prompt; keyboard shortcuts `Ctrl N` (new host), `Ctrl Shift N` (quick connect), `Ctrl B` (sidebar), `Ctrl ,` (settings).
- **Icons and accessibility**: custom 24px-grid SVG icon catalog (`src/ui/icons.rs`), Rune tooltips through `help`, semantic roles/labels and a11y names on inputs/switches/buttons.

Config and vault locations:

- Sessions: `%APPDATA%\Tether\sessions.toml` on Windows (`$XDG_CONFIG_HOME/Tether` or `~/.config/Tether` on Unix).
- Vault: `%APPDATA%\Tether\vault.json` on Windows.
- Override config directory with `TETHER_CONFIG_DIR`, known_hosts with `TETHER_KNOWN_HOSTS`, agent socket with `TETHER_AGENT_SOCK`.
- Preview a state with `TETHER_UI_PREVIEW=settings|settings-terminal|settings-security|settings-keyboard|keys|sftp-tab|scanner|credentials|tunnels|palette|profile|quick|terminal|close-confirm|obsidian|midnight|charcoal|light`.

Headless Rune rendering (debug builds include the tooling CLI):

```powershell
$env:TETHER_UI_PREVIEW = "settings"
.\target\debug\tether.exe --snap out.png --size 1440x900
.\target\debug\tether.exe --list-scenes
```
## Architecture

| Module | Responsibility |
|---|---|
| `assets/fonts/` | Geist + JetBrains Mono variable fonts with OFL license files |
| `src/ui/theme.rs` | Obsidian / Midnight Teal / Warm Charcoal / Light palettes, swatches, radii, layout sizes, Rune text styles |
| `src/ui/icons.rs` | Static SVG icon catalog (`rune::Icon`) |
| `src/ui/state.rs` | Rune app state, config-backed sessions/tunnels/macros, real session worker + VT terminal, local SFTP browser, TCP diagnostics, palette, profile/quick forms, real keygen state, settings, poll/key handlers and tests |
| `src/ui/backend.rs` | Shared data records (key previews, agent records, diagnostics probes) |
| `src/ui/components/` | `tab_bar`, `sidebar`, `terminal_pane`, `sftp_drawer`, `tunnels_drawer`, `command_palette`, `profile_modal`, `keygen_view`, `settings_view`, shared Rune controls/helpers |
| `src/gui.rs` | Thin compatibility wrapper around `crate::ui::run` |
| `src/ssh.rs` | `russh` client, host-key handler, ProxyJump/ProxyCommand transport, PTY/exec/plain/serial sessions, multi-factor keyboard-interactive auth, tunnels, SFTP |
| `src/terminal.rs` | VT/ANSI screen model: SGR colors, cursor, scrollback, alt screen, selection |
| `src/ppk.rs` | PPK v2/v3 parser/writer (RSA, Ed25519, ECDSA P-256/384/521), Argon2id/AES-256-CBC/HMAC, encrypted/unencrypted OpenSSH helpers |
| `src/agent.rs` | OpenSSH-agent-protocol local IPC server/client |
| `src/config.rs` | TOML session store, ProxyCommand, quick connect, OpenSSH/PuTTY-reg/Moba-style import-export |
| `src/known_hosts.rs` | OpenSSH known_hosts parse, wildcard/hashed host matching, TOFU |
| `src/vault.rs` | Encrypted credential vault (Argon2id + AES-256-GCM) |
| `src/diag.rs` | DNS, TCP scan, ping, Wake-on-LAN magic packets |
| `src/netscan.rs` | Subnet/IP scanner, Windows `SendARP` / ICMP sweep, ARP parser, 53k+ IEEE MA-L/MA-M/MA-S OUI DB (`assets/oui.tsv`), reverse DNS/mDNS/NetBIOS lookup, SSH banner classification |
| `src/device_creds.rs` | Searchable default device credentials catalog by brand, model, and category |
| `src/tftp.rs` | RFC 1350 TFTP server with read/write, options and path guards |
| `src/http.rs` | Static HTTP file server with listings and traversal guards |
| `src/cli.rs` | Headless subcommands and SSH log writers |
| `src/telnet.rs` | Telnet IAC option filter |
| `src/integrations.rs` | Argv-safe external X11/RDP/VNC hooks |
| `docs/re_matrix.md` | PuTTY/MobaXterm audit evidence + revised feature status + Termius/Warp mapping + gaps |
| `docs/signpath.md` | SignPath Foundation free Windows code signing setup and secrets |
## Verification

```powershell
cargo check
cargo test --lib
cargo test --test ssh_integration
```

- 100+ unit tests: PPK v2/v3 + RSA/Ed25519/ECDSA/DSA, encrypted PuTTYgen-made key fixtures, MAC tamper, encrypted OpenSSH round-trip, imports, known_hosts (other key types, `@revoked`, mixed-case hashed hosts), terminal (alt-screen resize, OSC titles, oversized and private CSI), command blocks, OSC 133/633 exit codes, parameterized workflows, text editor, NFSv3 server, embedded X11 server, MAC OUI network scanner, default device credentials catalog, Telnet, vault, diagnostics + Wake-on-LAN, agent (including Pageant named-pipe name + identity/sign round-trip and WM_COPYDATA codec), config + ForwardAgent/ForwardX11 round-trip, X11 display/Xauthority parsing, CA host-certificate validation/mismatch, integrations hooks, ProxyCommand `%h`/`%p`/`%r` expansion, safe server file names for SCP/SFTP downloads, keyboard-interactive prompt fill, plus Rune UI state/runtime tests for clean empty startup, preview scenes, profile persistence/reload (including settings the GUI doesn't edit), strict host-key profiles, snippet add/run/delete, palette filtering/keyboard selection/clicking + history commands, SFTP local navigation, tunnel/agent toggles, split-tab both-worker close, quick-connect reconnect, terminal settings, real key generation to an owner-only temp file, refusing to overwrite an existing key file, quick connect validation, opened-session worker failure handling, theme palettes and headless Rune runtime click tests.
- 7 mock-SSH integration tests: exec + exit status, PTY stream/echo/close, local forward over `direct-tcpip`, shared-connection `-nc` direct-tcpip bridging, full shared exec/PTY multiplexing, two-round keyboard-interactive MFA, and SSH user-certificate auth.
- CLI smoke: PPK generate/inspect/convert (Ed25519/ECDSA/RSA), `ssh-keygen` fingerprint match for OpenSSH exports, raw TCP echo via `tether ssh --protocol raw`, DNS lookup, and encrypted PPK v2/v3 interop with PuTTYgen 0.81 in both directions (Ed25519, ECDSA, RSA, DSA).
- UI render verification: Rune headless `--snap` captures inspected at 1440x900 under Windows for the clean welcome workspace, Settings variants, Keys & Agent, local SFTP dual pane, Tunnels & diagnostics, palette, profile, quick connect and the Obsidian, Midnight Teal, Warm Charcoal and Light themes.

## Known gaps / not implemented

See `docs/feature_parity.md` for the current, code-checked feature table against MobaXterm, Termius, Tabby and the PuTTY tools (it supersedes the status columns in `docs/re_matrix.md`). Local shells (PowerShell, WSL) still run on pipes, so they get line editing from Tether rather than a real console. Highlights: Pageant tray UI/auto-start, restricted pipe ACL and server-side legacy `WM_COPYDATA` window (named pipe and `WM_COPYDATA` client transport are implemented), live end-to-end agent-forwarding and X11 forwarding verification (requires local X server), live external SFTP/remote-forward/SOCKS verification, serial hardware tests, Warp-style visual chained workflows and auto-installed shell integration (parameterized snippets, command blocks and OSC 133/633 exit metadata are implemented), Termius/Warp cloud sync/teams/AI agents, local shell/WSL is implemented with piped stdio (no ConPTY); XDMCP, embedded RDP/VNC engines (minimal embedded X11 server core is implemented), NFS mountd/portmapper/GUI controls (TCP NFSv3 subset implemented), MobaXterm plugin ecosystem, complete Moba INI compatibility, and UI import/export buttons. MobaXterm executable was not run; its findings are static/literal-based only.

---

Built by [ahmedfayaz.com](https://ahmedfayaz.com)
