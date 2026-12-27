# Security Policy

## Supported Versions

`ackbird` is currently in active pre-`1.0` development. Only the `main` branch (and, once published, the latest stable release) receives security fixes.

| Version | Supported |
| ------- | --------- |
| `main`  | Yes       |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report them privately using GitHub **Private Vulnerability Reporting**:

- Go to the **Security** tab of `G-Arantd/ackbird` → **Advisories** → **Report a vulnerability**.

When reporting, please include as much relevant information as possible:

- A clear description of the vulnerability and its potential impact
- Steps to reproduce (for example, sample channel `.yml` config, HTTP request/payload, or proof of concept)
- Affected Go version, operating system, and environment details
- Any suggested mitigation or fix (optional)

## Response Process

`ackbird` is maintained on a best-effort basis:

- We aim to acknowledge receipt of security reports within **5 business days**, though response times may vary.
- Once confirmed, we will investigate, develop a fix, and coordinate disclosure before public announcement.
- Credit will be given to the reporter in the security advisory unless you prefer to remain anonymous.

## Scope

**In scope:**
- Bypassing channel validation, allowed HTTP methods, or limits (`max_body_size`, `read_timeout`)
- Secret or sensitive data leaks (e.g., `ACKBIRD_SECRET_KEY`, headers configured in `capture.redact`)
- HTTP header / CRLF injection or path traversal during configuration loading
- Vulnerabilities in dependencies declared in `go.mod`

**Out of scope:**
- Issues resulting from insecure operator deployment (e.g., exposing HTTP without TLS directly to the internet, or weak file permissions on `.env` or database files)
