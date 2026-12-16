# Security Policy

## Educational Sandbox & Local-Only Notice

This repository is an educational training sandbox for the [Security Testing course](https://learn.jonsalud.net/security-testing/). It contains **intentional security vulnerabilities** (across Web, API, AuthZ, and mock LLM/RAG/MCP flows) for local lab exercises (`127.0.0.1` only) and must never be deployed as a production system.

All security checks, scripts, and proxy tests must target your own local `127.0.0.1` instance only. Intentional lab vulnerabilities are out of scope for vulnerability reports.

## Reporting Unintentional Security Issues

If you find an unintentional vulnerability in the sandbox runner, build scripts, dependencies, or CI workflows, please report it privately rather than opening a public issue:

- Use **GitHub Private Vulnerability Reporting** on this repository (if enabled), or
- Email `me@jonsalud.net` with a description and reproduction steps.
