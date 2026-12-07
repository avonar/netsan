# netsan

Sanitizes network configs before an LLM agent sees them: secrets are removed, public
IPs and identifying names become consistent, reversible pseudonyms. Go stdlib only.

> **Scope.** This tool solves one specific problem and was not designed as an extensible
> framework: its purpose is to demonstrate the approach. That said, suggestions for
> improvement are welcome — feel free to open an issue or a PR.

```sh
go build -o netsan ./cmd/netsan
netsan sanitize < config.gateway.json > for-agent.json   # format auto-detected
netsan sanitize -f lines < edgeos-set.txt                # EdgeOS/VyOS set commands, config.boot
netsan sanitize -f ini < wg0.conf                        # wg-quick, NM keyfiles, networkd
netsan reveal < agent-answer.txt                         # for the human only
```

State (mapping + HMAC key) lives in `$NETSAN_STATE` or `~/Library/Application Support/netsan/state.json`
(`~/.config/netsan/` on Linux), mode 0600. It must not be readable by the agent.

## What happens to a value

| Key (normalized, any format) | Value becomes |
|---|---|
| `*password*`, `*secret*`, `privatekey`, `presharedkey`, `psk`, `community`, `key`, `token`, `x_*` (UniFi), … | `[redacted]`; an absolute file path is kept. Under JSON objects the first-level child keys are redacted too (`"community": {"<name>": …}`) |
| `publickey`, `hostname`, `user`, `ssid`, `mac`, `contact`, `location`, … | `id#…` token (same input → same token) |
| `description`, `comment`, `alias`, `note`, … | `text#…` token (`-keep-text` keeps it, still scanned) |
| anything | public IPs/prefixes → pseudonyms in 240.0.0.0/5 and 3fff::/20; private, CGNAT, link-local, documentation ranges kept; WireGuard-shaped keys → `wgkey#…`; DNS names → `host#…`; e-mails and URI users → `id#…`; URI passwords, PEM private keys, crypt hashes, long hex, known token formats, high-entropy strings → `[redacted]` |

Keys are classified by name, so this works on JSON the tool has never seen.
Path syntaxes (`set a b c value`, config.boot) read each token as the value of the
token before it, so `peer <pubkey> allowed-ips …` and `community <name> …` are handled.

## Guarantees and limits

- Output is refused (exit 2, nothing on stdout) if any known real address, in dotted,
  reversed, dashed or hex form, or any removed secret of 8+ chars is still present.
- Structure is preserved only for public prefixes the mapper has seen (interface
  addresses, routes, AllowedIPs). Addresses in a known prefix keep their host bits; a
  standalone address keeps its last octet / IPv6 interface ID inside a random /24 or /64.
- A real address inside 240/4 or 3fff::/20, and 6to4/Teredo/NAT64 addresses, are redacted.
- Secret detection outside named fields is heuristic. A password in a free-text field
  survives only with `-keep-text` and only if it looks like ordinary text.
- `reveal` output must never go back to the agent.

## Gateway: the agent queries hosts without ever holding credentials

```
Claude Code ──MCP stdio──► sudo -n -u netsan netsan serve ──ssh over your master──► diag@host (forced command)
you, in a terminal ───────► sudo -u netsan netsan connect HOST   (password goes keyboard → ssh)
```

The agent gets two tools: `list_targets` and `run(target, check)`. A check is an id
from a fixed catalog (`deploy/config.example.json`); there are no free arguments.
stdout and stderr both go through `Sanitize`; a canary hit returns a fixed refusal.

Credentials never pass through the agent:
- `serve` only multiplexes over an existing SSH master socket with `BatchMode=yes`. If
  there is none, the agent is told to ask you to run `netsan connect`.
- `connect` refuses to run without a real terminal, takes no password flag or env var, and
  inherits your terminal so ssh reads the password/passphrase/2FA from `/dev/tty`.
- Keys, `known_hosts`, sockets and the mapping state belong to the `netsan` user (0700).
  The agent runs as you and cannot read them. If it calls `sudo -n -u netsan netsan serve`
  itself, it only gets sanitized output again.
- Run `connect` in a separate terminal window, not as `! cmd` inside Claude Code: that
  would put ssh banners and errors into the conversation.

### Setup (macOS; Linux: `useradd --system --home-dir /opt/netsan --shell /usr/sbin/nologin netsan`)

```sh
go build -o netsan ./cmd/netsan && sudo install -m 755 netsan /usr/local/bin/netsan
sudo sysadminctl -addUser netsan -home /opt/netsan -password "$(openssl rand -base64 24)"
sudo dscl . create /Users/netsan IsHidden 1
sudo install -d -o netsan -m 700 /opt/netsan /opt/netsan/ctl
sudo install -o netsan -m 600 deploy/config.example.json /opt/netsan/config.json      # edit
sudo install -o netsan -m 600 deploy/ssh_config.example /opt/netsan/ssh_config       # edit
sudo -u netsan ssh-keygen -t ed25519 -f /opt/netsan/id_ed25519   # set a passphrase if you like
```

`/etc/sudoers.d/netsan` (edit with `sudo visudo -f /etc/sudoers.d/netsan`):
```
youruser ALL=(netsan) NOPASSWD: /usr/local/bin/netsan serve -config /opt/netsan/config.json -state /opt/netsan/state.json
```
Only `serve` is passwordless. `connect`, `disconnect`, `status` and `reveal` go through
your normal sudo password: `sudo -u netsan netsan connect -config /opt/netsan/config.json edge1`.

`.mcp.json` in the project where the agent works:
```json
{"mcpServers": {"netsan": {"command": "sudo", "args": ["-n", "-u", "netsan",
  "/usr/local/bin/netsan", "serve", "-config", "/opt/netsan/config.json", "-state", "/opt/netsan/state.json"]}}}
```

On each target, a `diag` user with the public key restricted by `deploy/diag-allow.sh`
(see the comment in it) and, for `wg`/`nft`, a sudoers line limited to exactly those
commands. The forced command applies to key logins only: with a remote password login
the catalog in `serve` is the only restriction, so prefer a key with a passphrase.

Limits: the EdgeOS commands in the example (`vyatta-op-cmd-wrapper`) are not yet verified
on a real router. Long control_dir paths are rejected (unix socket path limit).
