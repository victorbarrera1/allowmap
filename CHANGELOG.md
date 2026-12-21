# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-21

### Added

- `allowmap run`: runs a command behind a local recording proxy and stores every host in `.allowmap.json`, labelled by step. Chains to an existing proxy and respects its `NO_PROXY`.
- Detection of connections that skip the proxy, with the host name from DNS answers, using strace on Linux.
- `allowmap export` for Claude Code (`sandbox.network.allowedDomains`, with `--write` to merge into a settings file), Codex cloud, a devcontainer firewall script, JSON and text.
- `allowmap verify`: re-runs a command allowing only the recorded hosts (plus `--allow`, with `*.domain` wildcards) and reports anything refused.
