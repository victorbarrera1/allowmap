# allowmap

**Your agent's sandbox only lets traffic out to the hosts you allow. Which hosts does `npm ci` need? Your tests? That SDK? allowmap runs the command and writes the list for you.**

allowmap records every host a command actually reaches, then exports the allowlist for Claude Code's Bash sandbox, a Codex cloud environment or a devcontainer firewall. On Linux it also catches the programs that **skip your proxy settings**, which fail inside a proxy-based sandbox even when their host is allowed.

[![ci](https://github.com/victorbarrera1/allowmap/actions/workflows/ci.yml/badge.svg)](https://github.com/victorbarrera1/allowmap/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

![allowmap recording the hosts of an install and a test, flagging a Node fetch that skips the proxy, and exporting Claude Code settings](docs/demo.gif)

```bash
uvx --from git+https://github.com/victorbarrera1/allowmap allowmap run -- npm ci
```

No certificates, no root, no config. HTTPS is tunnelled, never decrypted: allowmap only sees host names. Standard library only.

## Why

Locking an agent's network down is the advice everywhere, and every guide stops at the same step: *now write your allowlist*.

- **Claude Code's Bash sandbox** sends commands' traffic through a proxy that checks each host against `sandbox.network.allowedDomains`, which starts empty ([docs](https://code.claude.com/docs/en/sandbox-setup)). Programs that ignore proxy variables, such as most database drivers, fail even for allowed hosts ([docs](https://code.claude.com/docs/en/sandbox-reference)).
- **Codex cloud** blocks internet access during the agent phase unless you pick a preset or add domains to the environment ([docs](https://learn.chatgpt.com/docs/cloud/internet-access)).
- **Devcontainers** with a default-deny firewall need the same list, written as a script.

People write these lists by guessing, then find the missing host when an install fails halfway through a task. A list that's too wide (`github.com` for everything) defeats the point: anything a command can read, it can send to a host you allow.

allowmap replaces the guess with a recording of what your commands do.

## Usage

```bash
allowmap run -- npm ci                      # record; adds to .allowmap.json
allowmap run --label test -- npm test       # label each step
allowmap run --label build -- docker build .
allowmap                                    # what was recorded, by step
allowmap export claude                      # settings snippet
allowmap export claude --write              # merge into .claude/settings.local.json
allowmap export codex                       # one domain per line, for Codex cloud
allowmap export devcontainer > .devcontainer/init-firewall.sh
allowmap export json                        # everything, for scripts
allowmap verify -- npm test                 # re-run with only the recorded hosts allowed
allowmap verify --allow '*.amazonaws.com' -- npm test
```

`verify` re-runs a command behind a proxy that refuses every other host, so you know the list is enough before an agent finds out. It exits `1` if anything was refused or went out without the proxy.

Commit `.allowmap.json` if you like: it is a readable record of what your project talks to, by step.

### Example

```
$ allowmap
4 host(s) from 3 command(s) in .allowmap.json:

  github.com              :443         2×  git
  registry.npmjs.org      :443         3×  install, test  ⚠ skipped the proxy (test)
  pypi.org                :443         1×  install
  files.pythonhosted.org  :443         1×  install
```

The warning above is real: Node's built-in `fetch()` ignores `HTTPS_PROXY` unless `NODE_USE_ENV_PROXY=1` is set, so a test that fetches from the npm registry works on your laptop and fails in a proxy-based sandbox even with `registry.npmjs.org` allowed.

## How it works

1. allowmap starts a small proxy on `127.0.0.1` and runs your command with every common proxy setting pointing at it: `HTTP(S)_PROXY` and lowercase forms, npm, Yarn, Cargo and global-agent variables. `NO_PROXY` is narrowed to localhost.
2. HTTPS requests arrive as `CONNECT host:443` and are tunnelled untouched; plain HTTP is forwarded. Each host is written down. If your machine already uses a proxy, requests go on through it, and its `NO_PROXY` list is respected.
3. On Linux with `strace` installed, allowmap also watches `connect()` calls and DNS answers of the whole process tree. A public address reached directly, not through the proxy, is reported with the host name it was resolved from.

## Formats

| Format | Output |
|---|---|
| `claude` | `{"sandbox": {"network": {"allowedDomains": [...]}}}`, or merged into a settings file with `--write` |
| `codex` | One domain per line, to paste into the environment's additional allowed domains |
| `devcontainer` | A bash script that sets an `ipset` + `iptables` default-deny firewall for the recorded domains (needs `iptables`, `ipset` and `dig` in the image, and root) |
| `json` | Hosts, ports, methods, labels, counts and the commands that were recorded |
| `text` | The table above |

Exact host names are exported. Add wildcards such as `*.example.com` yourself if a service rotates subdomains; `verify --allow` takes the same syntax as Claude Code.

## Limits

- Only traffic that goes through the proxy is recorded by host name. Without strace (macOS, Windows), direct connections are not seen at all.
- A command that pins a certificate or speaks a non-HTTP protocol through `ALL_PROXY` (SOCKS) is not covered.
- Hosts change with caches: a warm npm or pip cache needs fewer hosts. Record from a clean cache (`npm ci --cache "$(mktemp -d)"`, `pip --no-cache-dir`) for the list a fresh sandbox needs.
- The devcontainer script resolves domains when the container starts. Services behind CDNs change addresses; re-run it if a host stops working.

## Related tools

- [sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) enforces a network allowlist for any process; allowmap tells you what to put in it.
- [sandtest](https://github.com/victorbarrera1/sandtest) finds tests that break without network or with a different environment.

## Contributing

Reports of hosts allowmap missed or misnamed are the most useful thing you can send. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
