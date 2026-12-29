# Feature parity: Tether vs MobaXterm, Termius, Tabby and the PuTTY tools

Checked on 2026-12-28 against `main` plus the fixes on `claude/feature-parity`.
Every status comes from reading Tether's code and tests, not from the README.
"Terminus" was taken to mean both **Termius** (the SSH client) and **Tabby**
(the terminal formerly called Terminus); both are covered.

Feature lists come from each product's own pages: MobaXterm's features page,
the Termius docs index, Tabby's README, and the PuTTY 0.81 manual.

**Status key**

- **Works**: a real code path, usually with a test.
- **Partial**: works for some cases; the note says what's missing.
- **Stub**: a setting or button exists but does nothing.
- **Missing**: no code.
- **Fixed here**: was broken, partial or a stub, and this branch fixes it (with a test where one fits).

Fix sizes: S = hours, M = a day or two, L = a week or more.

## The one gap that matters most

**The terminal does not send individual keystrokes.**
- **GUI:** typing goes through the command bar, which sends a whole line (`send_command`, `src/ui/state.rs`). `on_key` only handles shortcuts, so there's no Ctrl-C, no Tab completion and no arrow keys, and vim, top, less and htop can't be used.
- **Resize:** the GUI never sends `SessionCommand::Resize`.
- **CLI:** `tether ssh` doesn't put the local terminal in raw mode either.

Fixing this means routing key events to the PTY, sending a resize when the pane changes size, and adding raw mode with SIGWINCH to the CLI. It is size **L** and is listed below for you to choose.

## PuTTY suite

### PuTTY (GUI)

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| SSH-2 | Works | `ssh::run_pty_session`; tests `ssh_pty_stream_roundtrip_and_close`, `ssh_exec_roundtrip_and_exit_status` | |
| Exit status from real OpenSSH servers | **Fixed here** | `run_exec` and `run_pty_session` now keep reading after EOF; test `exec_keeps_exit_status_sent_after_eof` | OpenSSH sends EOF before exit-status, so the exit code used to be lost (`tether exec` returned 0) |
| Telnet | Partial | `telnet.rs` `TelnetFilter`; tests `strips_negotiation_and_answers`, `escapes_input_iac` | Refuses NAWS and TTYPE, so the server never learns the terminal size or type (M) |
| Rlogin | Partial | `ssh.rs` `run_plain_session` | Speed fixed at 9600 and no window-size message. The GUI shows it as Telnet (S) |
| Raw | Works | `run_plain_session` | |
| Serial | Partial | `run_serial_session` | Hard-wired to 8N1 with no flow control (M). **Fixed here:** `serial:///dev/ttyUSB0` lost its leading slash; the reader thread kept the port open after close; the fake "Serial framing" field is now read-only text |
| Saved sessions | Works | `ConfigStore`, `--load` | |
| PuTTY registry import | Partial | `config.rs` `import_putty_reg` | Host, user, key, protocol, port and compression only. Forwards, proxy, agent/X11 and serial settings are skipped (S) |
| Host-key checks (known_hosts, pinned, revoked, CA) | Works | tests `revoked_keys_are_refused`, `certificate_authority_trust_and_mismatch` | Unknown keys are trusted on first use without a prompt unless strict mode is on (M) |
| Local forward `-L` | Works | test `local_forward_bridges_direct_tcpip` | |
| Forward half-close | **Fixed here** | `bridge_channel`; test `local_forward_delivers_reply_after_client_half_close` | A reply sent after the client finished writing used to be dropped |
| Remote forward `-R` | Partial | `run_tunnel` | No test. Fails on a shared connection. Bind port 0 isn't handled (S) |
| Dynamic `-D` | Partial | SOCKS5 in `ssh.rs` | No SOCKS4/4a and no test (S) |
| X11 forwarding | Partial | `x11.rs`, `server_channel_open_x11` | `:0` maps to TCP 6000, not the Unix socket, so it fails on most Linux and macOS desktops. Sends the real cookie rather than a substitute (M) |
| Agent forwarding | Works | `ssh.rs` agent channel | Forwards Tether's own agent, not `$SSH_AUTH_SOCK` or Pageant |
| Proxy command / jump host | Works | `expand_proxy_command`, ProxyJump chain; test `proxy_command_tokens_expand` | SSH only |
| SOCKS / HTTP / Telnet proxy | Missing | | M |
| Keepalives | **Fixed here** (was Stub) | `ssh::client_config`; tests `client_config_applies_keepalive_and_compression`, `compression_and_keepalive_settings_still_connect` | `keepalive_secs` was saved but never used |
| Compression | **Fixed here** (was Stub) | same | The profile toggle did nothing; zlib is now preferred when it's on |
| Cipher / KEX / host-key preferences | Missing | russh defaults only | M |
| Keyboard-interactive / 2FA | Works | test `ssh_keyboard_interactive_multi_round` | |
| GSSAPI / Kerberos | Missing | | L |
| Connection sharing | Works | `share.rs`; tests `shared_connection_*` | On Linux the abstract socket has no peer check (security, M) |
| Raw keystrokes and resize | Missing | see top | L |
| Bell | Missing | BEL dropped in `terminal.rs` | S |
| Window title (OSC 0/2) | Stub | Parsed into `vt.title`, never shown | S |
| Mouse select / copy / paste | Missing | Only "copy all output"; the selection helpers in `terminal.rs` are unused | M |
| Scrollback | Works | test `terminal_pane_applies_font_and_scrollback_settings` | |
| Session logging to file | Missing in GUI | CLI `--sshlog` / `--sshrawlog` only | M |

### Plink (`tether ssh` / `tether exec`)

| Flag | Status | Notes |
|---|---|---|
| Protocol selection, `-P`, `-l`, `-i`, `--load` | Works | |
| Empty user name | **Fixed here** | Used to log in as `root`; now uses the local account name, as PuTTY and OpenSSH do |
| `-A`, `-share`, `--proxy-command`, `--proxy-jump` | Works | |
| `-t` | **Fixed here** (was Stub) | Parsed but never used; now requests a PTY for the command. Test `exec_requests_a_pty_only_when_asked` |
| `-L` / `-R` / `-D` | Partial | Each forward opens its own connection, and any forward means no shell (M) |
| `-N` | Works with forwards | |
| `-nc` | Partial | Only through an existing share (S) |
| `-T`, `-batch`, `-m`, `-C`, `-v` | Missing | S each |
| `-hostkey` | Works | SHA256 only |
| `-sshlog` / `-sshrawlog` | Partial | Event log and decrypted terminal data, interactive mode only |
| Exec stdin | Partial | stdin isn't forwarded, so `cat` on the remote waits forever (S) |

### PSCP (`tether scp`)

| Feature | Status | Notes |
|---|---|---|
| SFTP and SCP (`-O`) transfers, `-r`, `-P`, `-l`, `-i` | Works | Test `scp_wire_upload_download_and_recursive_roundtrip` |
| `--load`, proxy and strict-host-key flags | **Fixed here** | `profile_for_spec` ignored them. `--load` also wrongly forced key auth with no key |
| Safe server file names | Works | Test `server_file_names_cannot_escape_the_target_folder` |
| `-p` preserve times/modes | Missing | M |
| `-q`, `-batch`, `-ls`, remote wildcards | Missing | S each (`-ls` exists as `tether sftp --list`) |

### PSFTP (`tether sftp`)

| Feature | Status | Notes |
|---|---|---|
| `ls cd pwd put mkdir rm rmdir mv`, `-b` batch | Works | |
| Names with spaces (quotes) | **Fixed here** | Lines are now split with quoting |
| `get` of a folder / `get -r` | **Fixed here** | Used to fail on folders |
| `chmod`, `lcd`, `lpwd`, `!command` | **Fixed here** (were Missing) | |
| `mget`, `mput`, `-bc`, `-be` | Missing | S each |

### Pageant (`tether agent`)

| Feature | Status | Notes |
|---|---|---|
| Hold, list and sign keys | Works | Test `agent_add_list_sign_remove_roundtrip` |
| `agent add` over the protocol | Partial | Ed25519 and RSA only, not ECDSA or DSA (S/M) |
| RSA SHA-256/512 signature flags | Partial | An rsa-sha2-256 request is refused (S/M) |
| Decrypt keys on first use, `-c`, lock/unlock | Missing | S–M |
| Windows Pageant protocol / OpenSSH agent interop | Missing | M |

### PuTTYgen (`tether keygen`)

| Feature | Status | Notes |
|---|---|---|
| RSA, DSA, ECDSA 256/384/521, Ed25519 | Works | Interop with puttygen 0.81 in both directions (checked by hand); fixture tests |
| PPK v2/v3, new OpenSSH format, passphrase change | Works | |
| Ed448 | Missing | Needs ssh-key support (L) |
| Legacy PEM and ssh.com formats | Missing | M |
| RFC 4716 public key, MD5 fingerprint, change comment | Missing | S |

### pterm (local terminal)

| Feature | Status | Notes |
|---|---|---|
| Local shell / WSL / PowerShell | Partial | Plain pipes, not a PTY or ConPTY, so interactive programs misbehave (M/L) |

## MobaXterm

| Feature | Status | Notes |
|---|---|---|
| SSH, Telnet, Rlogin, Serial sessions | Works / Partial | See PuTTY above |
| RDP / VNC | Partial | Launches the system `mstsc` / `vncviewer`; nothing is embedded and nothing goes through the SSH gateway (L) |
| XDMCP, FTP | Missing | L |
| Sidebar with folders | Works | |
| Tags on hosts | **Fixed here** | Tags were editable and searchable but lost on restart. Test `profile_save_persists_fields_and_reloads` now checks them |
| Saved passwords with a master password | Works | Argon2id + AES-GCM vault; tests `vault_roundtrip_and_wrong_password`, `vault_save_load_is_owner_only` |
| Vault auto-lock | **Fixed here** (was Stub) | The 5/15/30 minute setting did nothing; now it locks after that long with no keyboard input, and the setting is saved. Test `vault_locks_after_idle_time` |
| Password prompt for Telnet | **Fixed here** | Asked for a password Telnet never used. The port now switches between 22 and 23 with the protocol |
| Macros | Partial | Records command-bar lines, not keystrokes |
| MultiExec (send to all) | Works | All-or-nothing, can't pick a subset (M) |
| Tabs, nested split panes | Works | Tests `nested_split_tree_inserts_and_collapses`, `split_pane_builds_nested_layout_and_close_collapses` |
| Commands shown twice | **Fixed here** | The command bar echoed every line and so did the remote shell. Only local shells echo now. Test `command_bar_echoes_only_for_local_shells` |
| Terminal size | **Fixed here** | Fixed at 100×30; now uses the saved size. Test `terminal_uses_the_saved_size`. Live resizing is still missing |
| Syntax highlighting with user rules | Missing | M |
| Jump host | Works (SSH) | Telnet, RDP and VNC can't go through it (M) |
| Tunnel manager | Works | Start, stop, add and edit |
| Tunnel autostart | **Fixed here** (was Stub) | Forwards that were running now start again when Tether opens. Test `running_forwards_are_saved_to_start_next_time` |
| Tunnel card | **Fixed here** | Showed a "0 ms" latency that was never measured. Local forwards now give the "Forward ready" message, and a stopped forward clears its switch |
| Embedded X server | Missing | L |
| SFTP browser | Partial | List, upload, download, mkdir, delete. **Fixed here:** downloading a folder failed. Still missing: rename, remote dates and permissions, one connection per tab instead of one per action (M) |
| SFTP follows the terminal folder | Partial | Guesses the folder from typed `cd` commands (M) |
| Drag and drop | Missing | M |
| Edit a remote file | Missing | M/L |
| TFTP and HTTP servers | Works (CLI only) | Tests in `tftp.rs`, `http.rs`. No GUI start/stop (M) |
| FTP, NFS, SSH, VNC and Telnet servers | Missing | L |
| Port scan, Wake-on-LAN | Works | CLI and GUI |
| Ping, DNS lookup | Partial | CLI only (S) |
| Import/export (PuTTY, OpenSSH, MobaXterm INI) | Partial | CLI only, no GUI buttons. MobaXterm INI covers SSH and Telnet only, and the type codes may be wrong (unconfirmed) |
| Themes | Partial | 4 presets, no custom colours |
| Settings > Network | **Fixed here** | Showed hard-coded "30 seconds" and "None"; now says where those values come from |
| Profile "Line height" and "Inherit global theme" | **Removed** (were Stubs) | Neither was saved or used |

## Termius

| Feature | Status | Notes |
|---|---|---|
| Hosts, groups, tags | Works | Tags fixed here |
| SSH, Telnet, Serial, SFTP, local terminal | Works / Partial | See above |
| Mosh | Missing | L |
| SSH keys and certificates | Works | Test `ssh_user_certificate_authentication` |
| FIDO2 / security keys | Missing | L |
| Identities (reusable user + key) | Partial | Only vault password references (M) |
| Port forwarding L/R/D | Works / Partial | See PuTTY |
| Snippets | Works | Test `snippets_persist_and_run_requires_live_terminal` |
| Snippets on chosen hosts | Partial | Only "send to all" (M) |
| Startup command | Works (PuTTY-style) | Runs instead of the shell, like PuTTY's "Remote command" |
| Autocomplete | Missing | M |
| Per-host environment variables | Missing | S–M |
| Session logs | Partial | CLI only |
| Sync, team vaults, cloud host import | Missing | L |
| Post-quantum key exchange | Missing | Needs a newer russh |

## Tabby (formerly Terminus)

| Feature | Status | Notes |
|---|---|---|
| VT220 terminal | Partial | Colours, alternate screen and scroll regions work. Missing: DEC line-drawing characters, and wide/combining characters take one cell (S–M) |
| Split panes, tabs | Works | |
| Quake-style console, progress detection | Missing | M |
| Alert when a session closes | Missing | S |
| Copy-on-select, right-click paste | Missing | M |
| Configurable shortcuts | Missing | The Keybindings page is a read-only list (M) |
| Shell profiles (PowerShell, WSL, CMD) | Partial | Piped, no ConPTY |
| Remembered tabs | Missing | S–M |
| Agent forwarding to Pageant / Windows OpenSSH agent | Missing | M |
| Login scripts (expect/send), Zmodem | Missing | M |
| Serial hex view, newline conversion, auto-reconnect | Missing | M each |
| Encrypted secrets | Works | Vault, auto-lock fixed here |
| Portable mode | Partial | `TETHER_CONFIG_DIR` only (S) |
| Plugins | Missing | L |

## README claims checked

The test counts were accurate. These claims were wrong and are now corrected or made true:

- **Sidebar width:** said 268px; it is 260px. Now corrected.
- **Profile settings "persisted":** tags were lost on restart, and line height and inherit-theme did nothing. Tags are fixed; the other two are removed.
- **Settings > Network:** showed values that weren't applied. Keepalive is now applied and the rows say where the values come from.
- **Security auto-lock:** did nothing. It works now.
- **Saved tunnel switches:** never started on launch. They do now.
- **"Live terminal":** commands showed twice, and there are no raw keystrokes. The double echo is fixed; keystrokes are still listed as missing.
- **`docs/re_matrix.md`:** its status columns are out of date and it now points here.

## Still open, largest first

1. **Raw keystrokes and live resize** in the GUI terminal, plus raw mode in `tether ssh` (L).
2. **Mouse selection, copy and paste** in the terminal (M).
3. **A real PTY / ConPTY for local shells**, so PowerShell, WSL and vim work properly (M/L).
4. **Lock down the agent and share sockets** on Linux with a peer check or a 0700 file socket (M, security).
5. **SFTP browser:** one connection per tab, rename, dates, drag and drop, edit-in-place (M).
6. **Host-key prompt** on first connect instead of trusting silently (M).
7. **X11 over Unix sockets** with a substitute cookie (M).
8. **Telnet NAWS/TTYPE** and serial framing options (M).
9. **GUI import/export and session logging** (M).
10. **Embedded RDP/VNC, X server, Mosh, sync, plugins** (L each).
