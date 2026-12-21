# Notes for coding agents

- Python 3.10+, standard library only. No runtime dependencies.
- Run the tests with `python -m pytest -q`. They must not use the internet: use local servers and `.invalid` hosts.
- Lint with `ruff check src tests scripts` and `ruff format --check src tests scripts`.
- strace tests skip themselves when strace is missing; a skip is not a failure.
- Branches: work on `feature/<name>` from `develop`. Commit messages: `type(scope): description`.
