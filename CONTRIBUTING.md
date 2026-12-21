# Contributing to allowmap

Thanks for helping. The most useful contribution is a **command where allowmap gets it wrong**: a host it missed, a connection it blamed on the wrong host, or a tool whose proxy setting it doesn't know. Open an issue with the command and the output.

## Set up

```bash
git clone https://github.com/victorbarrera1/allowmap
cd allowmap
python -m venv .venv && . .venv/bin/activate
pip install -e . pytest ruff
python -m pytest -q
```

Install `strace` on Linux to run the tests for connections that skip the proxy; they skip themselves without it.

## Branches

The project uses git flow:

- `main` holds released versions only, each with a tag (`v0.1.0`).
- `develop` is where work comes together.
- Start new work on `feature/<short-name>` from `develop`, and open the pull request against `develop`.
- Bug fixes for a release go on `fix/<short-name>`.
- Releases are cut on `release/<version>`, merged into `main` and tagged, then merged back into `develop`.

Merges use `git merge --no-ff` so each feature stays visible in the history.

## Commits

Small commits, one topic each, in the form `type(scope): description`. Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`. Keep each commit green: tests and `ruff check` pass.

## Rules for the code

- No runtime dependencies. Standard library only, Python 3.10+.
- Never decrypt traffic and never need root. allowmap sees host names and nothing else.
- Tests run offline: use local servers and `.invalid` host names, never the internet.

## Before you open a pull request

```bash
ruff format src tests scripts
ruff check src tests scripts
python -m pytest -q
```

If you change the output, regenerate the demo with `pip install pillow && python scripts/demo_gif.py`.
