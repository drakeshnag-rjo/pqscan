# pqscan

Open-source post-quantum readiness scanner. Finds where you use quantum-vulnerable crypto and whether your servers already negotiate post-quantum key exchange.

- **`pqscan tls`**: probes TLS endpoints for ML-KEM hybrid key exchange (`X25519MLKEM768` and friends), TLS versions, cipher and certificate; scores 0-100 (A-F).
- **`pqscan certs`**: inventories X.509 files (PEM/DER): algorithm, key size, quantum status, expiry.
- **`pqscan code`**: heuristic scan of source and config for RSA/ECC/DH, legacy TLS, weak hashes.
- **CycloneDX 1.6 CBOM** output (`--format cbom`) for compliance and tooling.

## Install and run

```bash
pip install -e .            # needs Python 3.10+ and `cryptography` 43+
pqscan tls example.com cloudflare.com:443 -v
pqscan tls -f hosts.txt --format md -o report.md
pqscan tls api.internal:8443 --profile internal --data-lifetime-years 15
pqscan tls -f hosts.txt --fail-under 70      # CI gate, see exit codes below
pqscan certs /etc/ssl/internal --format cbom -o certs.cbom.json
pqscan code ./my-repo
```

`pqscan code` sanitizes what it prints: terminal escape sequences are stripped and anything that looks like a key, token or password is replaced with `[redacted]` (JSON findings carry a `redacted: true` flag).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Input or output error, such as a missing path |
| 2 | Invalid command line, or with `--fail-under`: a score is below the threshold |
| 3 | With `--fail-under`: a target was invalid, unreachable or only partly assessed (`--allow-inconclusive` turns this off) |

Targets that cannot be fully assessed get grade `?` and no score.

## How the PQ probe works

Python's `ssl` cannot pick key-exchange groups, and your local OpenSSL may predate ML-KEM. `pqscan` sends a minimal TLS 1.3 ClientHello offering exactly one group with an *empty key share*. A server that supports the group replies with a HelloRetryRequest naming it; one that does not sends an alert. No ML-KEM operations are needed, so results do not depend on your local crypto library. Probes are read-only (no data is sent after the hello).

## Scoring

Severity weights: critical 40, high 25, medium 10, low 3. Key points:
- No PQ key exchange is **high**. It becomes **critical** when `--data-lifetime-years + --migration-years > --crqc-years` (Mosca's inequality; defaults 5 and 10).
- Quantum-vulnerable certificates are **low** for `--profile public` (no browser-trusted PQ certificates exist yet) and **medium** for `--profile internal` (you can migrate private PKI now).

## Tests

```bash
pip install -e .[dev] && pytest
```
Integration tests start a local TLS server (Python/OpenSSL, and a Go 1.24 server if `go` is installed) with and without PQ groups.

## Limits (v0.1)

- Probes the group list in `probe.py`; pure ML-KEM and non-standard codepoints may change as standards settle.
- Only the leaf certificate is analysed for live endpoints; chain analysis is on the roadmap.
- STARTTLS (SMTP/IMAP), SSH, and IPsec/VPN scanning are not implemented yet.
- `pqscan code` is regex-based and produces false positives.
- Servers that drop the connection or send an unrelated alert on unknown groups show as `error`; the post-quantum result is then reported as inconclusive.

## Roadmap

1. Certificate chain and CT-log inventory, STARTTLS, SSH (`mlkem768x25519`) probes
2. Container, Kubernetes and cloud-KMS discovery; SARIF output
3. Private PQ CA + ACME server (step 2 of the product plan)

License: Apache-2.0
