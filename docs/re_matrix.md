# Reverse-Engineering & Feature Matrix

> **Status columns here are out of date** (for example, agent forwarding, X11 forwarding, connection sharing, ProxyCommand and the SCP wire protocol are now implemented). See [`feature_parity.md`](feature_parity.md) for the current, code-checked table. This file is kept for its sources and method.

Audit date: 2026-12-22. Scope: clean-room Tether implementation inspired by the PuTTY 0.85 suite and MobaXterm Home 26.7. No licensing/activation checks were targeted, bypassed, patched, or reverse-engineered. MobaXterm was inspected statically only; it was not launched. No proprietary payloads were extracted for redistribution.

## 1. Evidence sources and tooling

`./binaries/` was empty at session start. Official packages were downloaded into it:

| Package | Source | Local files |
|---|---|---|
| PuTTY 0.85 (2026-08-16) | `https://the.earth.li/~sgtatham/putty/latest/w64/putty.zip`, `.../puttytel.exe` | `binaries/putty/*.exe`, `PUTTY.CHM`, `putty.zip` |
| MobaXterm Home 26.7 portable | `https://download.mobatek.net/2672026112783353/MobaXterm_Portable_v26.7.zip` | `binaries/mobaxterm/MobaXterm_Personal_26.7.exe`, `CygUtils64.plugin`, zip |

Static commands run against the supplied/downloaded artifacts:

```powershell
Get-FileHash <file> -Algorithm SHA256
file <file>                                  # Git for Windows file(1)
objdump -p <file>                            # PE headers, imports, resources
objdump -h <file>                            # PE sections
strings.exe -n 4..8 <file> | Select-String ...   # dialog/INI/CLI literals
(Get-Item <file>).VersionInfo                # version resources
7z l binaries/putty/PUTTY.CHM
7z x -o%TEMP%\putty_chm binaries/putty/PUTTY.CHM   # PuTTY HTML documentation
7z l binaries/mobaxterm/CygUtils64.plugin
```

Interactive CLI probes (no credentials, no network):

```powershell
PLINK.EXE -V ; PLINK.EXE --help
PSCP.EXE -V ; PSCP.EXE -h
PSFTP.EXE -V ; PSFTP.EXE -h
```

`radare2`, `rizin`, and Ghidra were not installed on this host. PE `objdump`, `strings`, version resources, and PuTTY's official HTML/CHM docs and MIT-licensed source (`sshpubk.c`, `cmdgen.c`) were used instead. Protocol details for PPK, agent, and OpenSSH files were cross-checked against those docs/source and RFCs rather than copied from any GPL/proprietary component.

## 2. Binary inventory

### 2.1 PuTTY suite 0.85

All binaries are PE32+ x86-64, Windows. Hashes are SHA-256 of the local files.

| Binary | Size | Subsystem | SHA-256 | Imports (DLLs) | Observed role / surface |
|---|---:|---|---|---|---|
| `PUTTY.EXE` | 1,706,136 | GUI | `D01FDB5AAE8F112526040A39B0BFB9E27D813003178645E65F8D1CFDB2A26C87` | ADVAPI32, COMDLG32, GDI32, IMM32, KERNEL32, ole32, SHELL32, USER32 | SSH/Telnet/Rlogin/Serial/Raw GUI client; embedded help; config dialogs; registry session storage |
| `PUTTYGEN.EXE` | 1,011,856 | GUI | `CAA8870591712C44DCC76A639AE6723C62167EAB6C4F1CB436B3A05D61741302` | ADVAPI32, COMDLG32, GDI32, KERNEL32, SHELL32, USER32 | Key generation/conversion; embedded help; PPK/OpenSSH output |
| `PAGEANT.EXE` | 933,000 | GUI | `3BD76B57FCD09ACC948268C753EA2077B0C557CA435323301A9B572661F98ECD` | ADVAPI32, COMDLG32, GDI32, KERNEL32, SHELL32, USER32 | SSH authentication agent; tray/window UI; named-pipe and Pageant IPC |
| `PLINK.EXE` | 1,036,448 | Console | `969F36879D5716AA1A9811F43A6A6510E8F08372DBEB9695B810B9C776F39C75` | ADVAPI32, KERNEL32, USER32 | Headless SSH/Telnet/Rlogin/Raw/Serial client; forwarding |
| `PSCP.EXE` | 1,035,400 | Console | `4275310C04B4DD00CC139F93B932267DF7816FDA8E362D4A845660129264F3A1` | ADVAPI32, KERNEL32, USER32 | CLI SCP/SFTP file copy |
| `PSFTP.EXE` | 1,053,336 | Console | `3930EC27082481EA955890202F19B4CB34310FA872888064CBED4A2DD16FFE6D` | ADVAPI32, KERNEL32, USER32 | Interactive/batch SFTP client |
| `puttytel.exe` | 1,133,696 | GUI | `72035854B1EAC31F957092F24471FA1D2D023BA39E25596F73F39E796827FD20` | ADVAPI32, COMDLG32, GDI32, IMM32, KERNEL32, ole32, SHELL32, USER32 | Telnet-only GUI client; embedded help |
| `PUTTY.CHM` | 365,163 | CHM | (documentation only) | none | 554 compressed HTML docs; used to confirm CLI/Pageant/PPK behavior |

Version resource: every executable reports `Release 0.85`; `PLINK -V`, `PSCP -V`, `PSFTP -V` report compiler `clang 14.0.6`, source commit `a3cce3a48d4ab12e0fccb32998b9042d4f7c3ff1`. Package `putty.zip` is 4,096,601 bytes.

#### CLI flags observed in runtime output / embedded docs

- `plink [options] [user@]host [command]`: `-V`, `-pgpfp`, `-v`, `-load`, `-ssh`, `-telnet`, `-rlogin`, `-raw`, `-serial`, `-ssh-connection`, `-P`, `-l`, `-batch`, `-proxycmd`, `-preconnectcommand`, `-sercfg`, `-pwfile`, `-D`, `-L`, `-R`, `-X/-x`, `-A/-a`, `-t/-T`, `-1/-2`, `-4/-6`, `-C`, `-i`, `-noagent/-agent`, `-no-trivial-auth`, `-noshare/-share`, `-hostkey`, `-sanitise-std*`, `-no-antispoof`, `-m`, `-s`, `-N`, `-nc`, `-sshlog`, `-sshrawlog`, `-logoverwrite`, `-logappend`, `-shareexists`.
- `pscp [options] [user@]host:source target` (or reverse / `-ls`): `-V`, `-pgpfp`, `-p`, `-q`, `-r`, `-v`, `-load`, `-P`, `-l`, `-pwfile`, `-1/-2`, `-ssh/-ssh-connection`, `-4/-6`, `-C`, `-i`, `-noagent/-agent`, `-no-trivial-auth`, `-hostkey`, `-batch`, `-no-sanitise-stderr`, `-proxycmd`, `-preconnectcommand`, `-unsafe`, `-sftp`, `-scp`, `-sshlog`, `-sshrawlog`, `-logoverwrite/-logappend`.
- `psftp [options] [user@]host`: same connection/auth/log flags plus `-b file`, `-bc`, `-be`; exit-status and wildcard behavior follow interactive/batch mode.
- `puttygen` (from `PUTTY.CHM` and `cmdgen.c`): `-t` (rsa, dsa, ecdsa, eddsa, ed25519, ed448, rsa1), `-b`, `-C`, `-P`, `-O` (private, private-openssh, private-openssh-new, private-sshcom, public, public-openssh, fingerprint, cert-info, text), `-o`, `-l`, `-L`, `-p`, `--old-passphrase file`, `--new-passphrase file`, `--ppk-param key=value,...` (version, kdf, memory, time/passes, parallelism), `-E sha256|md5`.
- `pageant` (from CHM): positional PPK files load on startup (including into an existing Pageant), `--keylist`, `--encrypted` (deferred decryption), `--unix <path>` for WSL1/Unix-domain socket integration, `--display`, and process-ACL restriction options.

#### Registry / IPC / format literals found by `strings`

| Literal | Interpretation | Status |
|---|---|---|
| `Software\SimonTatham\PuTTY\Sessions`, `SshHostKeys`, `SshHostCAs`, `Jumplist` | Registry roots for saved sessions, trusted host keys, host CAs, jump list | Observed in binary; session value names cross-checked from source/docs |
| `\\.\pipe\pageant.%s.%s`, `PageantRequest%08x`, `Local\pageant-mutex.%s` | Named-pipe/mutex/shared-memory IPC machinery for Pageant and Windows OpenSSH interop | Observed strings; exact message framing not recovered statically |
| `Pageant has %zu SSH-2 keys`, `Pageant has %zu SSH-1 keys`, `reply: SSH2_AGENT_SUCCESS + key list`, `Received broken key list from agent`, `add-ppk: %s %s` | Agent identity list/sign/add diagnostics | Observed; used to confirm agent feature surface |
| `PuTTY-User-Key-File-2`, `PuTTY-User-Key-File-3`, PPK headers, `Argon2-*`, `Private-MAC` | PPK formats | Exact layout confirmed against MIT `sshpubk.c` (see §4) |
| `ProxyCommand`, `ProxyHost`, `ProxyPort`, `Compression`, `PublicKeyFile`, `PortNumber`, `HostName` | Config semantics | Observed lexically / from docs; used for `.reg` import |

### 2.2 MobaXterm Home 26.7

| File | Size | Type / architecture | SHA-256 | Notes |
|---|---:|---|---|---|
| `MobaXterm_Personal_26.7.exe` | 16,582,792 | PE32 GUI, Intel 80386 (32-bit), 8 sections | `E369CF998F0370A878396CA2D1AA1709B8203038F098C08AA3ED0C87FA1A48DE` | Version `26.7.0.5580`; Company Mobatek; description MobaXterm |
| `CygUtils64.plugin` | 13,685,524 | ZIP plugin archive | `ED70D968AB73AFDC6A98D4F6A4728784287376D70E546A45816529ED377AF75A` | Not extracted for payload analysis; archive comment notes Cygwin/GPL/mixed third-party licenses |
| `MobaXterm_Portable_v26.7.zip` | 25,294,995 | ZIP distribution | not needed for feature claims | Contains the two files above |

PE layout of the main EXE: `CODE` 0x746930 bytes; `DATA` 0x8D68C; `.idata` 0x4732; `.rdata` 0x18; `.rsrc` 0x7F4D02. Observed imports (unique-ish): `kernel32`, `user32`, `gdi32`, `advapi32`, `ole32`, `oleaut32`, `comctl32`, `imm32`, `shell32`, `comdlg32`, `ws2_32`, `gdiplus`, `crypt32`. The compact `CODE` section plus ~8 MiB `.rsrc` and embedded string table are consistent with a Delphi/native GUI binary carrying many dialogs, icons, and help/documentation resources; no packer signature was established by static inspection.

#### Strings-derived workflow surface (static only; exact behavior UNVERIFIED_FROM_BINARY)

| Observed literals / published changelog evidence | Workflow inferred |
|---|---|
| `Bookmarks`, `Bookmarks_0`, `SubRep`, `#109#0%`, `#100#2%`, `Custom.bookmarks.ini`, `Import sessions from file`, `Clear saved sessions`, `SharedSessions`, `AutoRefreshSharedSessions` | Sidebar session tree, folders, SSH/Telnet bookmarks, import/export, shared sessions |
| `TabSessionShow`, `TabSessionX`, `SessionsDots`, `sTabSessions`, `TreeSessions*`; changelog: MultiExec, Multi-Split View | Tabs, session indicators, multi-exec, split view |
| Changelog: SSH browser, Follow terminal, SFTP drag/drop, saved browser columns; `SSHBrowser`-related config strings | Integrated SFTP browser following terminal path |
| `macros`, `runmacro`; changelog: macro recording, startup macro | Saved macros/snippets |
| `MobaSSHTunnel`, `NoMobaSSHTunnel`, `[MoTTY-Tunnel]`, `[Gateway-Component]`, `[Tunnel-Component]`; changelog: Duplicate tunnel | Graphical local/remote/dynamic SSH tunnel manager |
| `Network/ports scanner`, `listports`, `MobAgent`, `UseInternalMobAgent`, `MobAgentKeys` | Port scan, wake-on-LAN, internal agent |
| `-exec`, `-openfolder`, `-newtab`, `-bookmark`, `-bookmark2`, `-bookmarkf`, `-protocolHandler`, `-listports`, `-config`, `-doc`, `-shortcuts`, `-runmacro`, `-hideterm`, `-noX`, `-viewonly`, `-disabletopbar`, `-mxtprofile` | Command-line automation and session launch switches |
| INI/resource literals: `[Bookmarks]`, `[macros]`, `[passwords]`, `[credentials]`, `[colors]`, `[connection]`, `[Customization]`, `[ImportExportSpecials]`, `[libdefaults]`, `[options]`, `[ssh_hostkeys]`, `[MoTTY]`, `[MoTTY-Gateway]`, `[MoTTY-Tunnel]` | INI sections for sessions, macros, credentials, SSH host keys, MoTTY gateway/tunnel data |
| Changelog (official page): OSC 52, Sixel, bracketed paste, dark mode, RDP/VNC/X11 tabs, WSL, embedded Cygwin utilities, paste-risk detection | Terminal feature bar and integration surface |

Exact CLI argument semantics, all INI value grammars, and dialog behavior were not dynamically verified: `MobaXterm_Personal_26.7.exe` was not executed. Anything beyond observed literals and the published changelog is marked `UNVERIFIED_FROM_BINARY`.

## 3. Feature matrix: capability to Tether module

Status legend: **Verified** = automated test/CLI/GUI smoke evidence in this session; **Implemented** = code + build + unit coverage where noted, runtime path limited; **Partial** = subset implemented, gap stated; **External** = hook only, backend not bundled; **Not implemented** = explicitly out of scope/roadmap.

### 3.1 PuTTY suite capabilities

| Capability (reference) | Tether module | Status | Evidence / gap |
|---|---|---|---|
| SSH-2 interactive PTY session (`putty`, `plink`, `puttytel` core) | `src/ssh.rs::run_pty_session` | Verified | Mock russh SSH server integration test: PTY request, shell banner, input echo, close |
| SSH remote command + exit status (`plink host cmd`) | `src/ssh.rs::run_exec`, CLI `exec`/`ssh host cmd` | Verified | Integration test returns stdout and exit code 7; auth rejection tested |
| SSH auth: password, private key (PPK/OpenSSH), agent, none | `src/ssh.rs::connect_authenticated`, `src/agent.rs` | Partial/Verified | Password verified integration; Ed25519/RSA key serialization verified; publickey/agent code paths compile; agent sign/list verified in unit test. Keyboard-interactive not implemented |
| Known-host verification (`known_hosts`, TOFU, pinned) | `src/known_hosts.rs`, `ClientHandler::check_server_key` | Implemented/Verified | Unit tests: plain, `[host]:port`, wildcard/negation, hashed host, mismatch; TOFU append; GUI default TOFU, per-profile strict, CLI `--strict-host-key`/`--host-key-fingerprint`/`--insecure-host-key`; exact PuTTY registry host-key format not imported |
| Telnet client (`puttytel`, `plink -telnet`) | `src/telnet.rs`, `src/ssh.rs::run_plain_session` | Partial/Verified | IAC option filtering/subnegotiation/escaping unit tests; CLI raw TCP echo verified end-to-end. Rlogin handshake implemented, not runtime-verified |
| Raw TCP and serial sessions | `run_plain_session`, `run_serial_session` | Partial/Verified | Raw path verified by local echo CLI test; Serial uses `serialport` 8N1/baud config but no hardware test (`UNVERIFIED_FROM_BINARY` for real devices) |
| Rlogin session | `run_plain_session` initial handshake | Partial | Handshake bytes follow RFC 1282; no live rlogind verification |
| Session profiles, folder tree, quick connect | `src/config.rs`, GUI sidebar | Verified | TOML store unit test; GUI screenshot smoke test; quick-connect parser tests; profile editor supports categories Session/Connection/Terminal/Auth/SSH |
| PuTTY registry session import | `import_putty_reg` | Verified | Unit test parses percent-encoded session name, HostName, UserName, dword port, compression |
| OpenSSH config import/export | `import_openssh_config`, `export_openssh_config` | Verified | Unit round-trip; handles Host aliases, HostName, User, Port, IdentityFile, ProxyJump, Compression, ServerAliveInterval |
| Key generation (RSA, Ed25519) | `src/ppk.rs::generate_key`, CLI `keygen generate` | Verified | Unit RSA/Ed25519 tests; RSA 2048 and Ed25519 generated via CLI |
| PPK v2/v3 parse/write, encrypted/unencrypted | `src/ppk.rs` | Verified | v2/v3 Ed25519 encrypted + RSA v3 unencrypted unit round-trips; MAC tamper; independent Python recomputation of v2 MAC; exact spec from PuTTY 0.85 `sshpubk.c`. Direct `puttygen.exe` CLI cross-run did not produce usable CLI output in this non-console environment (`UNVERIFIED_FROM_BINARY` for direct binary interop) |
| OpenSSH private/public import/export | `ssh_key::PrivateKey::from_openssh` / `to_openssh` | Verified (unencrypted) | Ed25519 and RSA OpenSSH exports fingerprinted by `ssh-keygen -lf`, matching Tether fingerprints. Encrypted OpenSSH import/export is not implemented |
| Agent identity list/sign/add/remove | `src/agent.rs` | Verified (protocol) | Unit test starts local IPC agent, adds Ed25519 identity, lists it, signs data and verifies signature, removes it. RSA add/sign implemented; RSA-SHA2-256 sign flags rejected explicitly |
| Pageant-compatible Windows agent IPC | `src/agent.rs::serve_pipe` / `pageant_pipe_name` / `pageant_copydata_query`, CLI `agent start --pageant [--openssh-config FILE]`, agent socket `pageant-legacy` | Partial | Serves SSH agent protocol on PuTTY's derived `\\.\pipe\pageant.<user>.<hash>` named pipe (PuTTY 0.75+ / Windows OpenSSH `IdentityAgent`), and queries a running legacy Pageant through `PageantRequest%08x` shared memory + `FindWindow`/`SendMessageA(WM_COPYDATA)`. No Pageant server window, tray UI, restricted pipe ACL or registry auto-start. |
| Agent forwarding (`plink -A`) | — | Not implemented | CLI accepts `-A` and prints an explicit warning; no `auth-agent@openssh.com` channel forwarding |
| CLI parity (`plink`/`pscp`/`psftp` style) | `src/cli.rs` | Implemented/Verified | `ssh`, `exec`, `sftp`, `scp`, `keygen`, `agent`, `diag`, `import`, `export`; help and raw path run; exec/PTY/fwd verified via library integration test |
| SCP/SFTP transfer (`pscp`, `psftp`) | `src/ssh.rs::SftpClient`, CLI `sftp`/`scp` | Implemented, not live-verified | Non-blocking SFTP list/get/put/mkdir/rm/rmdir/rename and recursive up/down; SCP CLI maps both directions onto SFTP. No live SFTP server integration in this environment; SCP wire protocol itself is not implemented (SFTP transport is used) |
| X11 forwarding | — | Not implemented | GUI/CLI show X11 as an optional external hook; no SSH X11 channel handling |
| Connection sharing / multiplexing (`plink -share`, `-nc`) | — | Not implemented | Each terminal, SFTP operation, and tunnel opens its own SSH connection |
| Proxy command / ProxyJump | config fields | Partial | ProxyJump imported/edited/exported and persisted; not executed. `ProxyCommand` is not implemented |
| Logging (`-sshlog`, `-sshrawlog`) | GUI log drawer, CLI stderr status | Partial | Session status/errors are logged in GUI memory; protocol-level transcript logging files are not implemented |

### 3.2 MobaXterm-style workflows

| Capability | Tether module | Status | Evidence / gap |
|---|---|---|---|
| Multi-tabbed terminal workspace | `src/ui/components/tab_bar.rs`, `src/ui/state.rs` | Verified (render + state tests) | 52px quiet top bar with flat terminal glyph, status dots, scrollable/close tabs, quick-connect `+`, `Ctrl K` Search trigger and Settings; clean left-aligned welcome workspace when no tabs are open; Rune headless captures inspected |
| Split panes (arbitrary recursive) | — | Not implemented | Split controls were removed; tabs are single-content |
| Left sidebar session manager + quick-connect | `src/ui/components/sidebar.rs` | Verified (render + state tests) | 268px collapsible sidebar, filter input, vertical nav with icons/counts for Hosts/SFTP/Tunnels/Keychain/Snippets, saved hosts loaded from `sessions.toml` in collapsible folders, clean empty state with New host, active tunnel/key/snippet panels, inline add/delete snippets, no duplicate empty-state card, quick-connect modal |
| Command palette | `src/ui/components/command_palette.rs`, `state.rs` | Verified (render + runtime + state tests) | `Ctrl/Cmd+K` toggles overlay; fuzzy filter across saved hosts, tabs, snippets, tunnels and UI commands; group icons, hints and keyboard footer; Up/Down/Enter/Esc navigation implemented and covered by state tests; headless Rune runtime test clicks a result |
| Terminal session + quick command bar | `src/ui/components/terminal_pane.rs`, `state.rs` | Verified (worker plumbing + render) | Opening a saved host spawns `ssh::run_session` in a background worker with a Rune waker; `WorkerEvent` data feeds the `terminal::Terminal` VT model rendered live; Enter/command bar sends input to the live channel; reconnect/close controls; clean connecting/error/disconnected states |
| Integrated SFTP browser (drawer + dual-pane pane) | `src/ui/components/sftp_drawer.rs`, `src/ui/state.rs` | Partial (local real, remote pending) | SFTP tab: real local filesystem browser on the left (hidden files excluded, breadcrumbs, live directory listing) and a clean remote pane placeholder awaiting remote SFTP wiring. SFTP drawer shows local files and opens the tab. CLI/engine `SftpClient` is separate and verified by CLI tests |
| Saved macros / snippets | `src/ui/state.rs`, sidebar + palette | Verified (persistence + run path) | Snippets load from and persist to `sessions.toml`; add/delete inline in sidebar or run from sidebar/palette when a live terminal is connected |
| Tunnel manager (local/remote/dynamic) | `src/ui/components/tunnels_drawer.rs`, `src/ui/state.rs` | Partial | Saved forwards from `sessions.toml` render with kind badges, bind → dest, session and enable switches (in-memory toggle); clean empty state; engine `run_tunnel` verified separately by mock-SSH integration test |
| Basic network diagnostics | `src/ui/components/tunnels_drawer.rs`, `src/ui/state.rs` | Verified (worker + unit) | Run checks performs real TCP connect probes with 600 ms timeout on a background thread against saved SSH hosts and active forwards, reporting healthy/slow/down latency rows; CLI `diag` verified DNS/TCP scan |
| Optional X11/RDP/VNC hooks | `src/integrations.rs` | External (not surfaced in UI) | Backend helper launches `ssh -X -Y host`, `mstsc /v:host`, `vncviewer host`; unit tested. Minimal embedded X11 core server is in `src/xserver.rs`; no embedded RDP/VNC engines. |
| Encrypted credential/session vault | `src/vault.rs`, `src/ui/components/settings_view.rs` | Engine verified; UI preferences only | Vault engine (AES-256-GCM + Argon2id) unit-tested with wrong-password rejection. Settings shows Security & vault preferences (vault enable, auto-lock, confirm close) as UI state; secrets are not stored in `sessions.toml` |
| Keygen & agent manager view | `src/ui/components/keygen_view.rs`, `src/ui/state.rs` | Verified (real keygen + unit) | Real Ed25519/RSA generation via `ppk::generate_key`, PPK v3/v2/OpenSSH export, optional passphrase, actual fingerprint/public key, file written to output path; clean empty agent state with no fabricated keys; agent controls remain available when keys exist |
| Local terminal / WSL / Cygwin utilities | — | Not implemented | No embedded shell/plugin ecosystem |
| Embedded HTTP/TFTP/NFS servers, MobaTextEditor, apt | Partial | TFTP, HTTP and TCP-only NFSv3 subset servers are implemented via CLI; no GUI controls, mountd/portmapper, MobaTextEditor or MobApt. |

## 4. Wire and file compatibility targets

| Format / protocol | Target | Tether implementation | Verification |
|---|---|---|---|
| PPK v2 (RSA, Ed25519) | `PuTTY-User-Key-File-2`, `none` or `aes256-cbc`; SHA-1 counter KDF `SHA1(uint32_be(ctr) ‖ passphrase)` truncated to 32-byte key, zero IV; MAC key `SHA1("putty-private-key-file-mac-key" ‖ passphrase)`; HMAC-SHA1 over five SSH strings (algorithm, encryption, comment, public blob, encrypted private blob); SHA-1-derived zero-block padding | `src/ppk.rs` | Unit encrypted/unencrypted round-trip, tamper rejection; independent Python recomputation of MAC/decrypt; spec matched to PuTTY 0.85 `sshpubk.c` |
| PPK v3 (RSA, Ed25519) | `PuTTY-User-Key-File-3`; Argon2d/i/id parameters stored as `Key-Derivation`, `Argon2-Memory`, `Argon2-Passes`, `Argon2-Parallelism`, `Argon2-Salt`; 80-byte Argon2 output = AES-256 key (32) + IV (16) + HMAC-SHA256 key (32); HMAC-SHA256 over same five strings | `src/ppk.rs` | Unit encrypted/unencrypted round-trips (writer uses Argon2id, 8192 KiB, 13 passes, parallelism 1, 16-byte random salt); independent MAC/decrypt check for v2; direct binary interop is `UNVERIFIED_FROM_BINARY` |
| PPK private blobs | RSA: mpint `d`, `p`, `q`, `iqmp` as SSH strings. Ed25519: fixed 32-byte little-endian private seed as a 4-byte-length-prefixed string. Private blob is padded with first bytes of SHA-1(unpadded blob) only when encrypted | `src/ppk.rs` | Unit RSA/Ed25519 tests; RSA/Ed25519 outputs convert to OpenSSH and match `ssh-keygen` fingerprints |
| OpenSSH private/public keys | `-----BEGIN OPENSSH PRIVATE KEY-----`, unencrypted | `ssh-key` 0.6.7 via `ppk.rs` / `cli.rs` | `ssh-keygen -lf` matches Tether fingerprint for Ed25519 and RSA; encrypted OpenSSH files unsupported |
| OpenSSH `known_hosts` | plain, `[host]:port`, wildcard/negation patterns, `|1|salt|hash` hashed hosts; key-type-specific mismatch | `src/known_hosts.rs` | Unit tests; appends `host key-type base64 comment` on TOFU |
| OpenSSH `config` | Host blocks; HostName/User/Port/IdentityFile/ProxyJump/Compression/ServerAliveInterval; export aliases | `src/config.rs` | Unit round-trip; wildcard `Host *` skipped on import |
| PuTTY `.reg` export | `[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\<name>]` percent-encoded names; HostName/UserName/PublicKeyFile/Protocol/PortNumber(dword)/Compression | `src/config.rs::import_putty_reg` | Unit test; only import, no registry write |
| SSH agent protocol | OpenSSH agent: `REQUEST_IDENTITIES(11)`, `IDENTITIES_ANSWER(12)`, `SIGN_REQUEST(13)`, `SIGN_RESPONSE(14)`, `ADD_IDENTITY(17)`, `ADD_ID_CONSTRAINED(25)`, `REMOVE_IDENTITY(18)`, `REMOVE_ALL(19)`; 4-byte length-prefixed frames | `src/agent.rs` | Unit add/list/sign/verify/remove; local IPC uses interprocess (named pipe on Windows, filesystem socket on Unix). No Pageant window protocol |
| SSH transport | RFC 4251-4254 via `russh` 0.54: password/publickey/agent auth, PTY, exec, shell, direct-tcpip, tcpip-forward, SFTP subsystem | `src/ssh.rs` | Mock-server integration tests verify exec/exit-status, PTY stream, local forward. Remote forward/SOCKS implementation compiles but no live test |
| SFTP | version 3 via `russh-sftp` 2.4: open/read/write/create/truncate/remove/mkdir/rmdir/rename/read_dir/canonicalize | `src/ssh.rs::SftpClient` | Build-verified only; no live SFTP server test (`UNVERIFIED_RUNTIME`) |
| Tether TOML | `sessions.toml` version 1 with sessions, tunnels, macros, settings; passwords only as vault references | `src/config.rs` | Unit save/load, no plaintext password field |
| Tether vault | JSON envelope `{version:1,kdf:"argon2id",memory_kib,passes,parallelism,salt,nonce,ciphertext}`; plaintext is JSON map | `src/vault.rs` | Unit round-trip |
| MobaXterm INI (best-effort) | Export `[Bookmarks]`, `SubRep=...`, `<name>=#109#0%host%port%user%%%` and `#100#2%` for telnet; import tolerant `%` parsing | `src/config.rs` | Unit round-trip of Tether's own subset. Actual Moba value grammar beyond observed literals is `UNVERIFIED_FROM_BINARY`; not claimed fully compatible |
| `tether.ini`-style export | No separate format; INI export is the Moba-style subset | `src/config.rs` | — |

## 5. Tether architecture

Single binary (`tether`) + library, one Rune-native GUI target (pinned `dev` rev `3f9d33d8065f28a6d164a2b33dad06fbbf497d77`).

```
Cargo.toml
src/
  main.rs          clap dispatch -> CLI or GUI
  lib.rs           module wiring
  cli.rs           ssh, exec, sftp, scp, keygen, agent, diag, import, export, gui; forwards Rune tooling flags
  gui.rs           compatibility wrapper: re-exports crate::ui::run
  ui/
    mod.rs         Rune AppSpec bootstrap (bundled Geist + JetBrains Mono fonts, scenes, poll, on_key, setup waker, headless tooling)
    theme.rs       Obsidian/Midnight Teal/Warm Charcoal/Light palettes, swatches, radii, layout sizes, Rune text styles
    icons.rs       static SVG Icon catalog (24px grid)
    state.rs       App state, config-backed sessions/tunnels/macros, SSH session worker + VT terminal,
                   local SFTP browser, TCP diagnostics worker, palette, profile/quick forms, real keygen, settings, handlers
    backend.rs     shared data records (key previews, agent records, diagnostics probes)
    components/
      mod.rs             shared controls/helpers, shell assembly, welcome view, status bar, toast, drawer frame
      tab_bar.rs         52px top bar, protocol tiles, scrollable/close tabs, actions
      sidebar.rs         collapsible sidebar, nav, filter, folder tree, clean empty states, snippet form
      terminal_pane.rs   live VT terminal view, pane header, quick command bar
      sftp_drawer.rs     local SFTP drawer + dual-pane local/remote view
      tunnels_drawer.rs  saved forward cards + real diagnostics probes
      command_palette.rs Ctrl/Cmd+K fuzzy palette overlay with keyboard navigation
      profile_modal.rs   profile editor tabs + quick-connect modal
      keygen_view.rs     real keygen form + agent empty/list view
      settings_view.rs   two-column settings (theme picker, terminal/keybindings/security/network)
  ssh.rs           russh client, host-key handler, PTY/exec/plain/serial sessions, tunnels,
                   SFTP client
  agent.rs         OpenSSH-agent protocol server/client over local IPC; key add/list/sign/remove
  ppk.rs           PPK v2/v3 + OpenSSH key helpers; Argon2id/AES-CBC/HMAC
  known_hosts.rs   OpenSSH known_hosts parse/match/TOFU/pin
  telnet.rs        Telnet IAC option filter
  terminal.rs      VT/ANSI parser, screen/scrollback/style/alt-screen/resize/selection
  config.rs        session/tunnel/macro/settings store, quick-connect, import/export
  vault.rs         encrypted credential vault
  diag.rs          DNS, bounded TCP scan, OS ping
  integrations.rs  optional external X11/RDP/VNC launch hooks
tests/
  ssh_integration.rs   mock russh server tests for exec, PTY, direct-tcpip forward
docs/
  re_matrix.md
```

Key design choices:

- The redesigned UI uses the native GPU-rendered Rune framework (`rune` git dependency pinned to rev `3f9d33d8065f28a6d164a2b33dad06fbbf497d77`), with bundled Geist and JetBrains Mono fonts, static SVG icons (`rune::Icon`), Rune text editing, spring motion, shadows, semantic accessibility and headless `--snap`/`--tree` tooling. `src/ui/theme.rs` provides four palettes based on layered dark surfaces: Obsidian (`#0F1115` bg, `#161920` surface, `#1E222B` elevated, `#2A2F3A` border, `#E6E8EC` text, `#8E95A2` muted, `#4F8CFF` cobalt accent), Midnight Teal (`#0B1114`/`#111A1F`/`#19262C`/`#23353E`, `#E4EFF2`, `#7E97A1`, `#2DD4BF`), Warm Charcoal (`#141210`/`#1C1917`/`#292524`/`#35302E`, `#F5F2EB`, `#A8A29E`, `#F59E0B`), and Light. Colors are authored as sRGB hex and decoded into Rune's linear color space; semantic success/warning/error/info stay desaturated.
- UI state is decoupled from protocol engines while staying real: `App` in `src/ui/state.rs` loads saved sessions, tunnels and macros from `ConfigStore`, persists profile/snippet/theme/settings changes back to `sessions.toml`, spawns background `ssh::run_session` workers whose events wake the app through Rune's waker, streams bytes into `terminal::Terminal`, runs real TCP diagnostics workers, and generates real keys through `ppk::generate_key`/`save_ppk`.
- The previous `iced` shell was replaced by `src/ui/`; `src/gui.rs` remains a one-line compatibility re-export so `tether gui` and default launch open the Rune shell. There is no seeded demo data: the app opens to a clean welcome workspace and empty states until the user adds hosts or saves snippets.
- Terminal output is live VT text from `terminal::Terminal`; the command bar sends input to the active session channel, and reconnect replaces the worker. Remote SFTP listings, tunnel activation through the UI, and vault unlock/manage flows remain follow-up work.
- Secrets: CLI/backend `sessions.toml` never contains passwords; the vault engine is encrypted (`vault.json`). In the UI prototype, profile/auth forms store no secrets and the Settings security view exposes preferences as UI toggles.
- Host keys (CLI/engine): default TOFU writing OpenSSH `known_hosts`; strict or fingerprint-pinned modes available; `--insecure-host-key` is an explicit test override.
- CLI password material accepts `--password-file`/`--password-env` and `--key-passphrase-file`/`--key-passphrase-env`; terminal prompt via `rpassword` is used only if stdin is a TTY. Passwords are never accepted as literal flags.

## 6. Phase 3 execution record and verification plan

### Milestone A — Rune shell + session store + config/PPK parsers + tests — COMPLETE

Evidence:

```text
cargo check            # clean
cargo test --lib       # 41 passed, 0 failed
cargo test --test ssh_integration  # 3 passed, 0 failed
cargo build            # succeeded: target/debug/tether.exe
```

Unit tests cover: PPK v2/v3 Ed25519 encrypted round-trips, RSA v3 unencrypted round-trip, MAC tamper rejection, quick-connect parsing, TOML store round-trip without password field, OpenSSH config import/export, PuTTY `.reg` import, Moba INI subset export/import, known_hosts matching (plain/port/wildcard/negation/hashed/mismatch), Telnet IAC filter, terminal text/CRLF/scrollback/UTF-8 split/SGR/cursor/erase/alt-screen/selection/resize, vault encrypt/decrypt/wrong passphrase, DNS/port scan, agent add/list/sign/verify/remove, external hook command construction, and Rune UI tests (clean empty startup, preview scenes/themes, profile persistence/reload, snippet add/run/delete, palette filtering/keyboard selection, SFTP local navigation, tunnel/agent toggles, real key generation to a temp file, quick connect, spawned session worker failure handling, and a headless Rune runtime click test).

CLI key evidence:

- `tether keygen generate -t ed25519 ... --encrypt` and RSA 2048 generation; `keygen inspect`; `keygen convert -O openssh`; `ssh-keygen -lf` printed matching `SHA256` fingerprints for both Ed25519 and RSA.
- Independent Python recomputation of PPK v2 MAC and AES-CBC plaintext matched the file's `Private-MAC`; plaintext began with `00 00 00 20` (Ed25519 private string length 32) followed by 32 key bytes and 12 padding bytes. (A pip-installed `puttykeys` 1.0.3 rejected the MAC; inspecting that package showed its own alternate MAC construction, so it was not used as the oracle.)
- `tether diag dns localhost` returned `127.0.0.1:80` and `[::1]:80`.
- `tether ssh --protocol raw 127.0.0.1:<echo-port>` with piped stdin echoed `hello raw` end-to-end.
- UI render verification (Rune headless `--snap` at 1440x900, captures inspected): clean welcome workspace in Obsidian, Midnight Teal, Warm Charcoal and Light themes, Settings (Appearance theme picker, Terminal), Keys & Agent with empty agent state, SFTP local dual pane, Tunnels & diagnostics empty state, command palette and clean profile modal. `tether --list-scenes` returns all 14 scenes; `cargo test --test ssh_integration` reports 3 passed.

### Milestone B — SSH PTY + port forwarding + SFTP transfer engine — PARTIAL/VERIFIED

`cargo test --test ssh_integration` result: **3 passed** against an in-process russh mock server:

1. `ssh_exec_roundtrip_and_exit_status` — password auth accepted; `run_exec("echo hi")` returned stdout `ok:echo hi\n` and exit status `7`; wrong password rejected.
2. `ssh_pty_stream_roundtrip_and_close` — PTY + shell request; received `shell-ready`; sent `echo-me`, received echo; close delivered `WorkerEvent::Closed`.
3. `local_forward_bridges_direct_tcpip` — local listener on ephemeral port; accepted TCP client; mock server's `direct-tcpip` callback sent `proxied-through-ssh`; client read it; stop command shut down tunnel.

Not yet runtime-verified: live SFTP subsystem/transfers, remote `-R` forwarding, dynamic SOCKS5 end-to-end, public-key/agent SSH authentication against a real server, serial hardware, rlogin. These paths compile and are covered by lower-level tests where possible, but remain runtime gaps.

### Milestone C — agent integration, macros, split tabs, CLI subcommands — COMPLETE (with explicit feature gaps)

- Agent protocol and local IPC verified by unit test; CLI `agent start/list/add/remove/removeall` wired to it. The Keys & Agent view has no fabricated agent keys (clean empty state); live `agent::serve` listing is a follow-up.
- Rune `src/ui/` shell implements tabs, sidebar, live terminal sessions through `ssh::run_session` + VT model, local SFTP browser, tunnels & diagnostics drawer, command palette with keyboard navigation, profile/quick-connect modals, real keygen, two-column settings, four bundled themes (Obsidian, Midnight Teal, Warm Charcoal, Light), Geist/JetBrains Mono fonts and persistence of profiles/snippets/theme/settings to `sessions.toml`. No seeded demo data is shipped.
- CLI subcommands present and unchanged: `ssh`, `exec`, `sftp`, `scp`, `keygen`, `agent`, `diag`, `import`, `export`, `gui` (and GUI is default with no subcommand). `tether gui` launches the new `crate::ui` shell.

## 7. `UNVERIFIED_FROM_BINARY` items and known gaps

Marked explicitly rather than guessed:

1. **MobaXterm CLI option semantics** (`-exec`, `-bookmark`, `-bookmark2`, `-bookmarkf`, `-openfolder`, `-newtab`, `-runmacro`, `-protocolHandler`, etc.): literals observed in strings, but exact parsing/exit behavior was not dynamically verified. Tether implements equivalent clean-room flags in its own CLI/GUI workflow, not Moba's argument grammar.
2. **MobaXterm INI complete schema**: observed section names and `#109#0%` / `#100#2%` / `SubRep` literals only. Tether's INI import/export handles the observed subset and marks it best-effort. Password/credential encoding, master-password format, shared-session format, and all per-session fields are not claimed compatible.
3. **Pageant `WM_COPYDATA` / `PageantRequest%08x` server window and security descriptors**: Tether implements both the modern Pageant named-pipe transport (`\\.\pipe\pageant.<user>.<hash>`) and a legacy client query transport (`PageantRequest%08x` mapping + `WM_COPYDATA`), but does not implement Pageant's server window/tray, ACL setup or registry auto-start.
4. **PuTTY `SshHostCAs` / certificate handling** and host-CA policy: observed strings only; Tether does not implement SSH certificates or CA trust.
5. **MobaXterm embedded `.rsrc` dialogs/icons**: resource section presence and size measured; individual dialogs were not extracted or replicated.
6. **Direct `puttygen.exe` command-line cross-check**: this Windows GUI-subsystem binary did not yield usable console output or files under the non-console harness invocation; `--help`/generation probes were abandoned after it opened UI/dialog state, then the process was terminated. PPK correctness therefore rests on the PuTTY 0.85 `sshpubk.c` specification, independent Python MAC/decrypt checks, and `ssh-keygen` validation of the OpenSSH conversions.
7. **MobaXterm executable was not run**; all Moba claims are static (PE headers, strings, official changelog). Licensing/activation were not inspected or touched.

Feature gaps intentionally left out or partial:

- UI gaps: remote SFTP listings, tunnel activation from the UI, live agent/vault management and profile-auth password prompts are not wired yet. Saved hosts, forwards and snippets load from `sessions.toml`; profile/snippet/theme/settings edits persist back. `src/ssh.rs::SftpClient`, `run_tunnel`, `src/agent.rs`, `src/ppk.rs`, `src/vault.rs`, `src/diag.rs` remain available for CLI/library use.
- UI interactions (palette keyboard/click, theme switching, profile save, snippet add/run/delete, real key generation, local SFTP navigation, diagnostics worker, session worker failure handling) are covered by state and headless Rune runtime tests; visual states were rendered headlessly with Rune `--snap` and inspected.
- SSH certificates, keyboard-interactive auth, ProxyCommand execution, ProxyJump execution, connection multiplexing/sharing, `-nc`, agent forwarding (`-A`), X11 forwarding.
- SCP wire protocol (Tether's `scp` command transfers via SFTP instead), live SFTP verification, remote/dynamic tunnel live verification, serial hardware verification.
- Encrypted OpenSSH private key import/export; ECDSA/DSA PPK algorithms (RSA and Ed25519 only).
- Pageant tray UI, server-side `WM_COPYDATA` window/ACL and registry auto-start; registry host-key import and PuTTY registry writes.
- MobaXterm Cygwin/plugin ecosystem, XDMCP, RDP/VNC engines, local servers, multi-exec, keystroke macro recorder, session password recovery/export, shared-session live sync.
- SFTP "follow terminal path" (Moba follows `cd` via terminal hints); Tether only follows on connect/manual refresh.
- Protocol-level transcript files (`-sshlog`/`-sshrawlog`).

## 8. Compliance and security notes

- Static analysis only on locally obtained official packages; MobaXterm was never executed or patched. No activation/licensing checks were sought.
- No secrets are logged by Tether. `sessions.toml` stores only `password_ref`/key paths; the vault is opt-in and AES-256-GCM/Argon2id encrypted. CLI accepts secret files/environment variables, not literal password arguments.
- Host-key checking defaults to TOFU in GUI/CLI; strict and fingerprint-pinned modes are available. `--insecure-host-key` is explicit and intended only for tests/lab automation. Users should prefer strict/pinned keys for production.
- The only external subprocesses are OS `ping` (diagnostics), `mstsc`/`vncviewer`/`ssh` (explicit optional integration buttons), and none are launched with a shell. Arguments are passed as separate argv entries. SSRF-like port scanning is bounded to 4096 ports with 50 ms-30 s per-port timeout caps; DNS/connect timeouts are bounded.
- Downloaded binaries in `binaries/` are third-party artifacts (PuTTY MIT; MobaXterm Home under its own terms) and are not part of Tether's source license.

## 9. Revision 2026-12-23 — current implementation status

This section supersedes the earlier baseline statuses in sections 3 and 7 where they conflict. The original audit evidence in sections 1, 2, 4 and 5 remains valid.

### 9.1 Implemented since the baseline audit

| Capability | Module / surface | Status | Evidence / remaining limit |
|---|---|---|---|
| Encrypted OpenSSH private keys | `src/ppk.rs::load_private_key_text`, `save_openssh_text` | Implemented | Encrypt/decrypt round-trip unit test; CLI `keygen inspect/convert/generate` passes passphrase through. |
| ECDSA P-256/P-384/P-521 keys | `src/ppk.rs`, `src/ui/backend.rs` | Implemented | ECDSA PPK v3 decrypt/encrypt and encrypted OpenSSH round-trip unit test; keygen UI + CLI support `-t ecdsa`. DSA PPK remains unsupported. |
| DSA PPK keys | `src/ppk.rs` DSA decode/encode/keygen, CLI `keygen generate -t dsa`, UI Keys & Agent algorithm picker | Implemented (unit + CLI smoke) | PuTTY DSA private blob mpint `x`; PPK v3 encrypted round-trip and OpenSSH conversion tested; keygen supports 1024/2048/3072-bit DSA. Legacy DSA is deprecated by OpenSSH servers, but PuTTY PPK compatibility is preserved. |
| ProxyJump and ProxyCommand execution | `src/ssh.rs::connect_authenticated`, `parse_jump_hop`, `parse_proxy_hops`, `spawn_proxy_command`; `src/config.rs::proxy_command`; CLI `--proxy-jump`, `--proxy-command` | Implemented | Recursive ProxyJump chain and stdio ProxyCommand transport via `connect_stream`; config TOML/OpenSSH import-export; no live hop verification in this environment. |
| Protocol transcript logging | CLI `--sshlog`, `--sshrawlog`; session sink wrappers | Implemented | Writes session output transcripts from interactive sessions; raw-frame capture is not a full wire-level packet trace. |
| Keyboard-interactive SSH auth (multi-factor) | `src/ssh.rs::try_keyboard_interactive`, `KeyboardHandler`/`KeyboardChallenge`; CLI terminal prompts; UI `KeyboardPromptState` modal | Implemented (integration-tested) | Supports multi-round and multi-prompt challenges (password via hidden input, OTP/echo prompts), with cancellation; single-secret fallback retained for non-interactive callers. Mock-SSH integration test covers two-round MFA success and wrong second factor rejection; UI prompt event round-trip/cancel unit test. |
| Real remote SFTP in UI + local browser | `src/ui/state.rs` SFTP ops, `components/sftp_drawer.rs` | Implemented | Background `SftpClient` worker lists/uploads/downloads/mkdir/deletes; dual-pane local/remote table with breadcrumbs, loading, error and retry states. Live-server verification still absent here. |
| Tunnel activation and editor UI | `src/ui/state.rs::toggle_tunnel/save_tunnel/delete_tunnel`, `components/tunnels_drawer.rs::modal` | Implemented | Add/Edit/Delete forward modal and live `ssh::run_tunnel` workers with stop channels; persists forwards to `sessions.toml`. |
| Recursive split panes and broadcast input | `src/ui/state.rs::PaneNode`, `split_pane/select_pane/close_pane/toggle_broadcast`, `components/terminal_pane.rs` recursive renderer | Implemented (state + render tests) | Arbitrary nested vertical/horizontal pane trees with per-pane live SSH workers, active-pane tracking, collapse-on-close, and broadcast to all live panes. Tests cover tree insert/collapse and nested render; render snapshot checked. |
| Vault unlock and secret manager | `src/ui/state.rs` vault methods, `components/settings_view.rs::security` | Implemented | Unlock/create vault, add/remove secrets, lock, resolve `password_ref` for password sessions/forwards/SFTP; Argon2id + AES-256-GCM engine. |
| Password auth prompt | `PasswordPrompt`, `profile_modal::password_view` | Implemented | Prompts when a Password session has no resolved vault secret; submit starts/reconnects with the entered password kept in memory only. |
| Known hosts manager | Real `known_hosts` sidebar section + palette action | Implemented | Reads `known_hosts`, shows trusted keys, supports remove + refresh. |
| SSH host certificate / CA trust | `src/known_hosts.rs::check_certificate_text/check_certificate`, `src/ssh.rs::host_key_status_for_openssh`, `@cert-authority` known_hosts entries | Implemented (unit-tested) | Parses OpenSSH host certificates, verifies CA signature/fingerprint, validity window, host certificate type, critical options and principals; mismatch reports expected CA entries. Unit tests cover trusted CA, wrong CA, wrong principal, expired cert, plain-entry rejection, and ssh.rs status routing. Live server-presented host-certificate KEX remains unverified against real OpenSSH; no CA enrollment UI yet. |
| SSH user certificates | `SessionProfile::certificate_path`, `src/ssh.rs::try_publickey` (`authenticate_openssh_cert`), CLI `--cert`, UI profile Certificate file, OpenSSH `CertificateFile` import/export | Implemented (integration-tested) | Uses private key + OpenSSH user certificate; mock-SSH integration test covers accepted principal and rejected principal. OpenSSH config round-trip test covers `CertificateFile`. |
| Live agent identities | `refresh_agent`, `toggle_agent_key`, `agent_remove_all`, `AppEvent::Agent` | Implemented | Queries OpenSSH-agent-protocol local IPC; removes individual/all identities; clean unreachable state. Supports Pageant named pipe when `TETHER_AGENT_SOCK` or profile `agent_socket` is a `\\.\pipe\...` path. |
| Live diagnostics, port scanner, Wake-on-LAN | `src/diag.rs`, tunnels drawer scan/WoL, CLI `diag wake` | Implemented | Real async TCP scans on worker thread, magic-packet builder/sender with unit test, palette/external hooks. |
| Embedded TFTP server | `src/tftp.rs`, CLI `tether tftp --bind ADDR --root DIR` | Implemented (unit-tested) | RFC 1350 RRQ/WRQ with octet + netascii modes, per-transfer TID sockets, timeout/retransmit, error packets, `blksize`/`timeout`/`tsize` option negotiation, and root/path-traversal protection. Unit test covers read, write, options, and traversal rejection; GUI controls remain absent. |
| Embedded NFSv3 server | `src/nfs.rs`, CLI `tether nfs --bind ADDR --root DIR` | Implemented (unit-tested) | TCP-only ONC-RPC/NFSv3 subset: NULL, GETATTR, LOOKUP, READ, WRITE, CREATE, REMOVE, READDIR with opaque path handles, canonicalized export-root containment, traversal/control-char/NUL rejection and size caps. Unit tests cover handle guards and an RPC round-trip (create/write/read/lookup/getattr/readdir/remove). No portmapper/mountd, LOCK, ACL, UDP, READDIRPLUS, symlink creation or GUI controls. |
| Embedded HTTP server | `src/http.rs`, CLI `tether http --bind ADDR --root DIR` | Implemented (unit-tested) | Static GET/HEAD file server with index.html, directory listings, MIME types, percent-decoding, root canonicalization and traversal rejection. Unit test covers GET, HEAD, index, 404 and encoded traversal. |
| Pageant legacy WM_COPYDATA client | `agent::pageant_copydata_query` / `pageant_copydata_exists`, `encode_copydata_query`, `decode_copydata_response`, agent socket `pageant-legacy` (or `pageant-wm`), `AgentStream::Legacy` duplex shim | Implemented (codec unit-tested on Windows; live Pageant query requires real Pageant) | Derives `PageantRequest%08x` from thread id, creates a `CreateFileMappingA` shared view, writes the 4-byte length-prefixed agent frame, calls `FindWindowA("Pageant","Pageant")` + `SendMessageA(WM_COPYDATA)` with `AGENT_COPYDATA_ID`, reads/validates the length-prefixed response, and bridges it into the async agent stream. Unit test covers map-name format, frame encoding, size limits and response length/truncation validation. |
| Pageant-compatible named pipe | `agent::pageant_pipe_name`, `agent::serve_pipe`, `agent::serve_pageant`, CLI `agent start --pageant` / `--openssh-config` | Implemented (unit-tested on Windows) | Derives `\\.\pipe\pageant.<user>.<sha256(CryptProtectMemory("Pageant"))>` matching PuTTY 0.75+/Windows OpenSSH, serves identity/sign/add/remove over the pipe, and acts as client for `\\.\pipe\...` sockets. Tests cover pipe-name shape and identity/sign round-trip. Legacy server-side `WM_COPYDATA` not supported; pipe ACL is default rather than PuTTY's restricted descriptor. |
| SFTP follow terminal `cd` | `follow_command_cd` + SFTP remote header toggle | Implemented (unit-tested) | Command-bar `cd` updates remote SFTP path (absolute/relative/`..`/home), refreshes the SFTP tab and persists `sftp_follow`; toggle in Remote header. |
| Local shell / WSL sessions | `Protocol::Local`, `src/ssh.rs::run_local_session`, CLI `--protocol local`, profile Local protocol | Implemented (unit-tested) | Spawns a local shell process with piped stdio; supports default shell, explicit command specs (quote-aware), `wsl`, and `wsl:<distro>` targets. Unit test runs a local command and checks output; UI Local protocol button added. Not a real Windows ConPTY/Unix PTY (pipes; no resize). |
| Macro recorder | `recording_macro`/`recorded_commands`, `toggle_macro_recording`, command palette action | Implemented (unit-tested) | Captures commands submitted from command bar into a persisted snippet; stop creates Macro N; palette start/stop. |
| Terminal keyword colouring | `components/terminal_pane.rs` line heuristics | Partial | Colors error/warn/success/comment/diff/prompt lines; not full syntax definitions. |
| Warp-style command blocks | `state::CommandBlock`, `TerminalPane::begin_block/append_block_output/select_prev_block/select_next_block`, `state::BlockOutputParser`, `components/terminal_pane.rs::blocks_view`, quick-bar Blocks toggle | Implemented (unit-tested) | Commands submitted from the command bar create blocks capturing ANSI-stripped output; Blocks view shows command/output cards with exit status badge/dot, Prev/Next selection and Copy command / Copy output. Streaming parser recognizes OSC 133 `D;<exit>` and OSC 633 `D;<exit>` (BEL or ST terminated, split across chunks) to set `exit_code` and finish the block, stripping A/B/C/D markers from output. Unit tests cover capture, escape stripping, navigation, send_command block creation, toggle, split-chunk exit codes and OSC 133 A/B/C/D stripping. Shell must emit OSC 133/633 markers (no auto-installed shell integration). |
| External X11/RDP/VNC hooks | `src/ui/state.rs::launch_external`, command palette actions, `src/integrations.rs` | External | Launches OS `ssh -X`, `mstsc`, `vncviewer` argv-safely; no embedded server/viewer engine. |
| Command history navigation | `handle_history_key` + terminal input Up/Down | Implemented | In-memory last 200 commands per app session. |
| Agent forwarding (`-A`, `ForwardAgent yes`) | `src/ssh.rs::server_channel_open_agent_forward`, `profile.agent_forward`, CLI `-A`, profile Auth toggle, OpenSSH import/export | Implemented (compile-verified) | Requests `auth-agent@openssh.com`, bridges server channels to local agent IPC; config/OpenSSH round-trip tested. No live forwarded-agent integration test yet. |
| Embedded X11 server | `src/xserver.rs`, CLI `tether x-server --display N [--bind ADDR] --size WxH`, palette toggle "Start embedded X11 server" | Implemented (unit-tested) | Minimal X11 core-protocol TCP server: display-number/socket-path/window-size guards, connection setup for MSB/LSB clients with one 24-bit TrueColor root window, and core requests CreateWindow, DestroyWindow, Map/UnmapWindow, GetGeometry, GetInputFocus, CreateGC, InternAtom, QueryExtension, NoOperation with BadDrawable/BadValue/BadWindow/BadAccess/BadRequest errors and client cap. Tests cover guards and a real TCP setup/root-geometry/error round-trip. Limits: no XDMCP, Unix-socket listener, GLX/RENDER/XKB/XTEST/compositing or real drawing; XDMCP remains absent. |
| X11 forwarding (`-X`/`--x11`, `ForwardX11 yes`) | `src/x11.rs`, `src/ssh.rs::server_channel_open_x11`, profile Auth toggle, CLI `-X/--x11`, OpenSSH import/export | Implemented (compile-verified) | DISPLAY parsing, Xauthority cookie lookup, `request_x11` request, and server X11 channel relay to local TCP display; unit tests cover display and Xauthority parsing. Requires a local X server (or the embedded minimal X11 server core); live end-to-end display test absent. |
| Connection sharing / multiplexing (`--share`, `--nc`) | `src/share.rs`, `src/ssh.rs::connect_authenticated/run_share_master/run_exec_shared/run_pty_shared`, CLI `--share`, `--share-name`, `-nc host:port` | Implemented (integration-tested) | Broker serves direct-tcpip (`-nc`), exec, and PTY/shell channels over a framed local IPC protocol; subsequent CLI `ssh --share`/`exec --share` reuse an existing share. Mock-SSH integration tests cover broker + `-nc`, multiplexed exec with exit status, and multiplexed PTY shell I/O. |
| SCP wire protocol | `src/ssh.rs::scp_upload/scp_download` (`scp -t`/`scp -f` over SSH exec), CLI `scp -O/--scp`, `--sftp` default | Implemented (wire-tested) | Streams C/D/T/E records over an exec channel with ack framing, recursive upload/download, modes (applied on Unix), and filename traversal checks. Unit tests cover upload, download, recursive directory round-trip and unsafe-name rejection; live OpenSSH `scp` interop still absent in this environment. |
| Terminal clipboard and typography settings | `terminal_pane.rs` uses Rune `Tx::copy`; font size + scrollback settings wired to new panes | Implemented | Pane copy writes pane output to system clipboard; Settings terminal size/scrollback apply to newly created panes; unit test covers pane options. |
| Built-in text editor | `src/editor.rs` (`TextDocument`, `open_local`/`save_local`, `open_remote`/`save_remote`), `SftpClient::read_file/write_file`, `ui::state::EditorState`, `components/editor_modal.rs`, SFTP local/remote Edit buttons | Implemented (local unit-tested; remote compile-verified) | Opens UTF-8 text up to 2 MiB, rejects binary/NUL/invalid UTF-8 and directories; Save writes local files via same-directory temp+rename and detects external modification (`Force save` override); remote open/save reuse SFTP read/write with path guards and conflict check by saved-content hash; dirty close guard requires Save or explicit Discard. Unit tests cover local round-trip, binary/size/directory/conflict guards, remote path validation and UI dirty-close guard. Remote SFTP editor flow has no live mock-SFTP test yet. |
| Quick-connect reconnect and split lifecycle | `reconnect_pane`, `start_password_session`, `close_live_id` | Implemented (fixed) | Quick-connect tabs reconnect from stored profile; closing a split tab closes both primary and secondary workers; secondary events no longer overwrite tab title/status. |
| Import/export/backup | CLI `import putty-reg|openssh|mobaxterm`, `export openssh|mobaxterm|toml` | Implemented (CLI) | Local backup/restore via TOML/OpenSSH/Moba subset; not a cloud sync service. UI buttons for import/export are not wired. |
| Unslop UI + clean startup | `src/ui/` | Verified | 14 headless preview scenes, four palettes, bundled Geist/JetBrains Mono fonts, real workers, no demo data. |

### 9.2 Termius feature mapping

| Termius capability | Tether surface | Status | Gap |
|---|---|---|---|
| Cross-platform SSH client with tabbed sessions | Rune GUI + `src/ssh.rs` | Implemented (Windows build verified) | macOS/Linux not built/tested in this session. |
| Hosts, folders, tags, quick connect | `sessions.toml`, sidebar tree/filter, quick-connect | Implemented | Tag editing UI is minimal; tags persist in model/import. |
| Keychain / identity manager | Keys & Agent, `src/ppk.rs`, `src/agent.rs` | Implemented | No cloud-synced encrypted keychain; PPK/OpenSSH files + local agent. |
| Snippets / workflows | Snippets sidebar + palette + `sessions.toml` macros | Implemented | No chained multi-step workflows or variable prompts. |
| SFTP client | Dual-pane SFTP tab + CLI `sftp`/`scp` | Implemented | Remote drag-and-drop is not implemented; buttons + local upload picker. |
| Port forwarding manager | Tunnels drawer add/edit/delete + live workers | Implemented | No auto-reconnect health loop for forwards. |
| Known hosts / host-key trust | Known hosts manager + `src/known_hosts.rs` | Implemented | No SSH certificate/CA trust. |
| Vault / secrets | Vault engine + Settings security UI + `password_ref` | Implemented | Vault auto-lock timer is a preference only (no idle lock daemon yet). |
| Sync / backup | CLI export/import TOML/OpenSSH/Moba | Partial | Local file backup only; no Termius cloud account sync or team sharing. |
| AI / autocomplete / teams | — | Not implemented | No AI service, team collaboration, or device sync backend. |

### 9.3 Warp feature mapping

| Warp capability | Tether surface | Status | Gap |
|---|---|---|---|
| Modern tabbed terminal, themes, command palette | Rune shell, 4 palettes, Ctrl+K palette | Implemented | — |
| Command history / blocks | Quick-bar history Up/Down, scrollback VT model, `CommandBlock` blocks view, OSC 133/633 `D` exit-code parser | Implemented (unit-tested) | Structured cards with output/copy/navigation and per-command exit status from OSC 133/633 markers; sessions without shell integration show running/done. No prompt/command-phase UI from A/B/C markers. |
| Workflows / saved commands | Snippets + command palette, `WorkflowPrompt`, `extract_placeholders`, `render_workflow_template`, `components/profile_modal.rs::workflow_view` | Implemented (unit-tested) | Snippets persist in config; `{{name}}` and `{{name=default}}` placeholders open a modal prompting for inputs, substitute values (trimmed, empty falls back to default, unknown tokens preserved), then submit the rendered command and create a command block. Command palette hints list required inputs. No visual chained multi-step workflow builder. |
| Split panes / broadcast | 2-pane split + broadcast input | Implemented | Arbitrary nested recursive split trees not implemented. |
| AI command suggestions / agent mode | — | Not implemented | No LLM integration or offline model; Tether is local-first. |
| Shared sessions / collaboration | — | Not implemented | No realtime multiplayer or cloud session sharing. |
| SSH + SFTP + forwarding integrated in terminal | SSH worker, SFTP tab, tunnels drawer | Implemented | Live external-server verification unavailable here. |
| Local shell / WSL | `Protocol::Local`, `src/ssh.rs::run_local_session` | Partial | Local shell process with piped stdio; supports `wsl`/`wsl:<distro>`; not a real ConPTY/PTY. |

### 9.4 Remaining gaps (honest list)

- Pageant tray UI/auto-start and server-side legacy `WM_COPYDATA` window; named pipe and legacy `WM_COPYDATA` client transport are implemented.
- Live host-certificate KEX, live end-to-end agent-forwarding, X11 forwarding, and OpenSSH scp interoperability verification.
- Live external SFTP/remote-forward/dynamic SOCKS verification, serial hardware tests.
- Warp-style automatic shell-integration installer and a visual chained multi-step workflow builder; OSC 133/633 exit-code metadata, command blocks and parameterized `{{placeholder}}` snippets are implemented (shell must emit the markers).
- Termius/Warp cloud sync, teams, realtime shared sessions, AI agent/autocomplete.
- MobaXterm Cygwin plugin ecosystem, XDMCP, embedded RDP/VNC engines, complete Moba INI/credential format, shared-session live sync.
- UI buttons for import/export and vault idle auto-lock timer.
- SSH keygen CLI still needs explicit DSA decision; PuTTY `rsa1`/SSH-1 legacy protocol intentionally not supported.

### 9.5 Verification for this revision

- `cargo check --message-format short` clean.
- `cargo test --lib`: 83 passed (includes ECDSA + DSA PPK/OpenSSH round-trip, SCP wire upload/download/recursive test, Wake-on-LAN packet test, keyboard-interactive prompt test, agent-forwarding + ForwardX11 config/OpenSSH round-trip, X11 display/Xauthority parsing, CA host-certificate trust/mismatch cases, shared-connection direct-tcpip, split-tab both-worker close, quick-connect reconnect, history palette dedupe, terminal settings, command-block capture/navigation, OSC 133/633 exit-code and marker stripping, parameterized workflow substitution/prompt flow, Pageant pipe name/round-trip, Pageant WM_COPYDATA frame codec, text editor local round-trip/guards/dirty close, NFSv3 handle guards and RPC round-trip, embedded X11 server guards and setup/geometry round-trip, plus existing tests).
- `cargo test --test ssh_integration`: 7 passed (adds shared connection `-nc` direct-tcpip bridge, full exec/PTY multiplexing, and two-round keyboard-interactive MFA plus SSH user-certificate auth tests).
- Rune headless scenes remain available via `TETHER_UI_PREVIEW=... tether --snap out.png --size 1440x900`.