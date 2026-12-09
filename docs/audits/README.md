# Security audits

The reports of the security audits of this repository, and what became of
each finding. A finding is closed by a change that carries a test failing
before it and passing after it, or answered here with the evidence when
the change it recommends is not made.

| Date       | Scope                                                     | Report                                                   |
| ---------- | --------------------------------------------------------- | -------------------------------------------------------- |
| 2026-10-13 | first wave of fixes (OAUTH-*, F-*, I-* identifiers)        | not available: only the commit messages of the fixes cite it |
| 2026-10-21 | second wave of fixes (core, stores, OIDC client, provider) | not available: only the commit messages of the fixes cite it |
| 2026-12-09 | the library at `db3f468`, by reading the code              | [2026-12-09-library-audit.md](2026-12-09-library-audit.md) |

## Findings of 2026-12-09

Status: **closed** (fixed, with its test), **partly closed** (what remains
is said), **open** (scheduled), **not a library change** (with the reason).

| ID     | Severity | Subject                                                        | Status |
| ------ | -------- | -------------------------------------------------------------- | ------ |
| SRV-01 | Medium   | OIDF suite and e2e evidence older than the fixes, not in CI    | Closed: rerun at HEAD under `Profile20` and `Profile20BCP`, results in [oidc-conformance.md](../oidc-conformance.md#results); the `Conformance` workflow runs the OP and RP plans and `make e2e-oidc` every week and on every release tag; the mutation claim is now tooled (`make mutation`) |
| SRV-02 | Medium   | No revocation by session or subject; one `Extension`; lifetime capping not contractual | Open |
| SRV-03 | Medium   | ID Token signing keys cannot stay in a KMS or HSM               | Open |
| SRV-04 | Low      | `/introspect` open by default to every confidential client      | Open |
| SRV-05 | Low      | An empty `AuthMethods()` allows every method                    | Open |
| SRV-06 | Low      | `sub == client_id` refused for the implicit flow only           | Open |
| SRV-07 | Low      | No guard against a `Storage` returning `(nil, nil)`             | Open |
| SRV-08 | Low      | No rate limiting, no success events on the OAuth 2.0 endpoints  | Open |
| SRV-09 | Info     | Strict rotation without grace period                            | Open: documented behaviour (RFC 9700 §4.14.2) |
| SRV-10 | Info     | `TrustedRedirect` nil by default                                | Open: documented in LIMITATIONS.md |
| SRV-11 | Info     | Fuzzing limited to the seeds; coverage without floor            | Partly closed: the `Fuzz` workflow fuzzes every target every week and keeps the corpus; CI fails below the coverage floor (`scripts/coverage-floor.txt`) or below 80% in a package. New targets (`/authorize`, `/token`, `clientauth`, scopes) are open |
| SRV-12 | Info     | Mixed clocks in the SQL and Redis stores                        | Open |
| FED-01 | High     | Platform integration finding                                    | Not a library change: about the consuming platform |
| FED-02 | Medium   | No identity validation hook before an identity is declared verified | Open |
| FED-03 | Medium   | Third-party initiated login (`initiate_login_uri`) not supported | Open |
| FED-04 | Medium   | No interoperability evidence with Entra ID, Google Workspace, Okta, AD FS | Open: needs test tenants |
| FED-05 | Low      | OIDC login CSRF through a leaked authorization URL, undocumented | Open |
| FED-06 | Low      | Unhardened copy of the strict JSON parser in `oidc/client`      | Open |
| FED-07 | Low      | Fixed or long key trust windows; discovery never refreshed      | Open |
| FED-08 | Low      | `outbound`: ports not restricted                                | Open |
| FED-09 | Low      | SAML `ResponseOrigins` off by default                           | Open |
| FED-10 | Low      | Unbounded SAML memory store                                     | Open |
| FED-11 | Info     | Little fuzzing, not run in CI                                   | Partly closed: as SRV-11; targets for the OIDC callback, `decodeStrict`, the JOSE header and `CompleteLogin` end to end are open |
| FED-12 | Info     | Process maturity and dependencies                               | Partly closed: the behaviours of gosaml2 and goxmldsig the wrapping defence relies on are described in [saml-sp.md §3.7](../saml-sp.md#37-what-the-verifier-libraries-are-relied-on-for), and `TestCorpus` fails when their versions differ from those the corpus was generated with. Open: an external review, a tagged release |
| FED-13 | Info     | No diagnostic API for a connection test                         | Open |
