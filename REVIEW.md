# pqscan v0.1 review (2026-12-03)

## Update: all 14 bugs below are fixed
Changes are in the working tree, not committed. With regression tests added: 31 passed, 2 skipped (Go not installed); ruff check and format clean. The text below describes the code **before** the fixes, so its line numbers refer to the original commit. The design points and security notes are still open.

Behaviour changes to know about:
- `--fail-under` now exits 3 when a target is invalid, unreachable or only partly assessed, unless `--allow-inconclusive` is given.
- Such targets have `score: null` and grade `?` in reports.
- A missing input path exits 1.
- The minimum `cryptography` version is now 43.

## Verdict
The core idea works: the raw ClientHello probe correctly told apart a PQ-enabled and a classical-only local server. It is not yet safe to use as a CI gate or compliance report, because several paths report a clean or wrong result instead of failing.

## What was run
| Check | Result |
|---|---|
| pytest (Python 3.14, OpenSSL 3.5.7, cryptography 51.0.0) | 12 passed, 2 skipped (Go not installed) |
| ruff check and format --check | clean |
| Reproductions against local servers and temporary files | see "Confirmed" below |

Not run: the Go integration tests, scans of real internet hosts, CycloneDX schema validation of the CBOM.

## Confirmed bugs

### High: wrong or falsely clean results
| # | Bug | Where | Evidence | Fix |
|---|---|---|---|---|
| 1 | `--fail-under` passes when targets are unreachable | `cli.py:156` | Unreachable host: exit 0 | Fail (separate exit code) on unreachable or inconclusive targets; add an opt-out flag |
| 2 | A TLS 1.0-only server shows as "unreachable", so it passes the gate | `tls_scan.py:69-73` | Local TLSv1 server: exit 0 | If the default handshake fails, still run legacy and group probes |
| 3 | A server with an ML-DSA certificate is reported as having no PQ key exchange | `probe.py:76` (no ML-DSA signature algorithms offered) | X25519MLKEM768 got `handshake_failure` | Offer 0x0904-0x0906 and the other missing schemes |
| 4 | ML-DSA public keys are classed `unknown` with current `cryptography` | `certs.py:27-53` | Label `MLDSA65PublicKey`, status `unknown` | Map by public key OID before the type checks |
| 5 | `code` finds nothing if any parent folder is named `build`, `dist`, `vendor`, etc. | `code_scan.py:112` | `genrsa` file under `build/repo`: 0 findings | Apply skip list to paths relative to the scan root |
| 6 | Modern `ssl_protocols TLSv1.2 TLSv1.3;` is flagged high as legacy TLS | `code_scan.py:78` | `TLS-OLD-PROTO` raised | Use `TLSv1(?![.\d_])` style matching |
| 7 | One bad target aborts the whole scan | `tls_scan.py:29`, `probe.py:71`, `tls_scan.py:105` | `host:abc` raises ValueError; `a..com` raises UnicodeError in the probe | Validate per target and return an error row |
| 8 | `certs` and `code` accept a nonexistent path as an empty, successful scan | `certs.py:105`, `code_scan.py:109` | `certs` on missing path: exit 0, "0 certificate(s)" | Exit non-zero |

### Medium
| # | Bug | Where | Fix |
|---|---|---|---|
| 9 | All probes erroring still reports "No ML-KEM hybrid group accepted" (score 75, B) | `score.py:106-133` | Add an inconclusive finding and no grade |
| 10 | Alerts such as `internal_error` and `unrecognized_name` count as "unsupported" | `probe.py:99-105` | Treat them as inconclusive |
| 11 | CBOM gives an ML-DSA signature quantum level 0 when the subject key is classical | `cbom.py:39-41` | Derive the level from `signature_quantum_status` |
| 12 | `certs` table silently drops files it could not parse | `cli.py:161-178` | List or count the errors |
| 13 | Files are read and written with the Windows default code page, garbling UTF-8 snippets | `code_scan.py:117`, `cli.py:21,92` | Pass `encoding="utf-8"` |
| 14 | `test_scan_python_server[default]` assumes OpenSSL 3.5+. On OpenSSL 3.0.16 the default server does not offer X25519MLKEM768, so CI on such a runner would fail | `tests/test_pqscan.py:203` | Condition on `ssl.OPENSSL_VERSION_INFO` |

## Design points (judgement calls)
- An expired certificate alone still scores 60 (C). Consider capping the grade on any critical finding.
- Pure ML-KEM-512 and ML-KEM-1024 groups are not probed.

Fixed since review:
- `Makefile` now works on Windows (`scripts\demo.py` replaces the bash/`pkill` demo target).
- `.ruff_cache/` is in `.gitignore`.

## Security notes
- Certificate verification is disabled on purpose (inspection only). Reports do not say whether a certificate is trusted or matches the hostname; that is worth adding.
- ~~`code` prints matched source lines unfiltered~~ Fixed: snippets are sanitized (terminal escapes and control characters stripped) and likely secrets are replaced with `[redacted]`; findings carry a `redacted` flag and the table shows `[redacted]`. Masking is a heuristic, so treat `code` reports as unsafe to share verbatim.

## Suggested order
1. Bugs 1, 2, 7, 8, 9, 10: make failures visible.
2. Bugs 3, 4, 11: make PQ detection correct.
3. Bugs 5, 6, 12, 13, 14, each with a regression test.
4. Then the README roadmap: certificate chains, STARTTLS and SSH probes, SARIF.
