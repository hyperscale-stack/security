# Security audit of 2026-12-09: library parts

> Translated from the French original. Audit of `github.com/hyperscale-stack/security` at commit `db3f468` (2026-10-21), carried out on 2026-12-09 by reading the code only: nothing was compiled or run. Line numbers refer to `db3f468`. This copy keeps the two parts about the library — the OAuth 2.0 server, OpenID Provider, JWT and core (findings SRV-01 to SRV-12), and inbound federation: OIDC client, SAML SP and `outbound` (FED-01 to FED-13). The part about the consuming platform's upgrade and the platform-specific content are left out. How each finding was handled is tracked in [README.md](README.md).

# Part B — OAuth 2.0 server, OpenID Provider, JWT and core

Detailed report of the sub-agent, reviewed and consolidated.

## Audit 02 — OAuth 2.0 authorization server, OpenID Provider, JWT and core

- Audited version: `security-latest`, branch `master`, HEAD `db3f468` (2026-10-21). Paths are relative to `security-latest/` unless stated otherwise.
- Scope: `oauth2` (server, `clientauth`, `grant`, `pkce`, `token`, `storage/memory`, `storetest`, `store/sql`, `store/redis`), `oidc/provider`, `jwt`, root module (engine, decision, `attempt`), `voter`, `throttle`, `session`, `password`, `basic`, `bearer`, `http`, `grpc`, `connectrpc`.
- Method: **static** audit (reading the code, `git log/show/diff`, `grep`). No compilation or execution: Go 1.27.3 unavailable in the container. Everything that depends on execution is marked "To verify" and deferred to §8.

---

### 1. Summary and verdict

The server code is defensive and careful. The default profile (`Profile20BCP`) enforces PKCE S256 and exact `redirect_uri` matching, refuses the implicit and password flows, and puts `iss` (RFC 9207) in every authorization response. Codes are single-use, consumed atomically in SQL as in Redis, and a proven replay revokes the issued tokens. Refresh tokens rotate with reuse detection and transactional revocation of the family. On the JWT side, each key is bound to a single `alg`, `none` and HS/RS confusion are impossible, and `jwk`/`jku`/`x5u`/`x5c`/`crit` are refused. Requests are bounded and client authentication failures are indistinguishable on the wire. **I found no Critical or High vulnerability by reading the code.**

The findings fall into two categories:
- **functional gaps that matter for the consuming platform**: no binding of tokens to the session and no revocation by session or by user; a single `Extension`, taken by the OpenID Provider; ID Token keys impossible to keep in a KMS/HSM; no audit events;
- **incomplete assurance**: the OpenID Foundation suite and the e2e tests ran only once, on 2026-10-12, before two waves of breaking fixes (+7,967/−1,294 lines of production code in `oauth2`, `oidc/provider` and `jwt` since), and never in CI.

Eight fixes from the "security audit" waves were sampled: all are tested. Only one is incomplete (F-08, §6).

**Verdict: not ready for production on the current evidence, but adoptable as the consuming platform's authorization server**, on three conditions:
1. replay the checks of §8 on HEAD (`-race` tests, real backends, OIDF suite, e2e);
2. add an application layer to bind token families to the session and cap lifetimes (the platform's session-capping requirement);
3. define an `IntrospectionPolicy` and rate limiting in front.

No tag is published: pin a commit and follow its fixes.

Out of scope, worth flagging: fixes that predate the audited range and matter to any consumer pinned to an older commit include `86b44eb` (an empty secret passed `client_secret_basic` against a client without a secret, `DefaultClient.SecretMatches` comparing `""` to `""`), `c3b2963` (introspection without checking the caller), `d8ccbb5` (code replay without revocation) and `90a38d1` (mandatory rotation).

---

### 2. Findings

| ID | Severity | Status | Title |
| --- | --- | --- | --- |
| SRV-01 | Medium | Confirmed | OIDF conformance and e2e evidence predates the two waves of fixes, outside CI |
| SRV-02 | Medium | Confirmed | No binding of tokens to a session, no revocation by session or by subject; a single `Extension`; lifetime capping not contractual |
| SRV-03 | Medium | Confirmed | ID Token signing keys cannot be externalised (KMS/HSM refused), contrary to the documentation |
| SRV-04 | Low | Confirmed | `/introspect` open by default to any confidential client |
| SRV-05 | Low | Confirmed | Empty `AuthMethods()` allows any authentication method (fail-open) |
| SRV-06 | Low | Confirmed | F-08 fix limited to the implicit flow; `ErrSubjectIsClient` godoc inaccurate |
| SRV-07 | Low | Confirmed | No guard against a `Storage` returning `(nil, nil)`: panic in `/token`, `/revoke`, `/introspect` |
| SRV-08 | Low | Confirmed | Neither attempt limiting nor audit events (successes) on the OAuth 2.0 endpoints |
| SRV-09 | Info | Confirmed | Strict rotation without a grace period: two concurrent refreshes from a BFF revoke the session |
| SRV-10 | Info | Confirmed | `TrustedRedirect` nil by default: documented deviation from the MUST of RFC 9700 §4.11.2 |
| SRV-11 | Info | Confirmed | Fuzzing limited to seeds in CI, without a corpus; coverage measured without a threshold |
| SRV-12 | Info | Confirmed | Mixed clocks: `ServerConfig.Now` in the grants, `time.Now()` in the stores |

#### SRV-01 — OIDF conformance and e2e evidence predates the waves of fixes, outside CI
- **Severity**: Medium (assurance, not a vulnerability). **Status**: Confirmed.
- **Locations**: `docs/oidc-conformance.md:221-223` ("Run of 2026-10-12 … Go 1.26.5"), `:333` (only line of the release checklist, commit `ce1c2fa`), `:183` ("opt-in and never part of CI"), `:140` ("26 mutants"); `internal/interop/oidcstack/conformance/op_test.go:76` (OP under `oauth2.Profile20`); `LIMITATIONS.md:249`; `.github/workflows/go.yml` (no conformance or e2e job).
- **Description**:
  - The only run of the OIDF suite 5.3.2 (`11999aa`) and of the 21 e2e scenarios dates from 2026-10-12. It ran on `ce1c2fa`, **absent from the history of `master`** (`git cat-file -t ce1c2fa` fails), with Go 1.26.5 while the module requires 1.27.3.
  - Two waves of breaking changes have landed since (10-13 and 10-21). They change exactly what the suite observes: `#_` added to redirects, issuer validated with a raw 500, http refused outside loopback, `jku`/`jwk` headers refused, missing `response_type` → `invalid_request`, code lifetime capped. Measurement: `git diff --shortstat c5c2ac3 HEAD -- oauth2 oidc/provider jwt ':!*_test.go'` gives 100 files, +7,967/−1,294.
  - The OP is tested only under `Profile20`, not under the default profile.
  - The claim "26 mutants, all detected" is neither tooled nor archived in the repository.
  - The audit reports (identifiers `OAUTH-01`, `F-03`, `D-10`…) are not in the repository: only the commit messages cite them.
- **Failure scenario**: an observable regression (`prompt=none`, `codereuse`, `refresh`, discovery) introduced by the waves would be detected by no automated run other than the unit tests.
- **Recommendation**:
  - rerun `make conformance` and `make e2e-oidc` on `db3f468` (§8) and record the result;
  - add a scheduled or tag-triggered CI job for the OP Basic plan, and a pass of the `oidcc-codereuse` and `oidcc-refresh-token` modules under `Profile20BCP`;
  - tool the mutations (gremlins, go-mutesting) or withdraw the claim;
  - add the audit reports to `docs/`.

#### SRV-02 — No session binding, no revocation by session or subject; a single `Extension`; lifetime capping not contractual
- **Severity**: Medium (for the consuming platform: its session-capping and session-revocation requirements). **Status**: Confirmed.
- **Locations**:
  - `oauth2/storage.go:113-120`: the only revocation offered, `RevokeRefreshFamily(familyID)`;
  - `oauth2/grant/authorization_code.go:96`: family derived from the code hash, invisible to the application;
  - `oauth2/grant/grant.go:53-64`: `RefreshFamilyTTL` runs from the start of the family, and "Access tokens are not capped";
  - `oauth2/grant/issue.go:101-124` (`mintAccess` signs before persistence) and `:69-73` (response built from the pointer passed to the store);
  - `oauth2/grant/refresh_token.go:261`;
  - `oidc/provider/provider.go:270`: refusal of an `Extension` already present;
  - `LIMITATIONS.md:238-239`: "revoke the end-user's token families too", with no way to find them.
- **Description**:
  - Tokens know the client, the subject, the issuer and the family, but not the login session.
  - No API lists or revokes the families of a subject or a session.
  - The only protocol extension point, `ServerConfig.Extension`, is occupied by `oidcprovider.New`: the application cannot add its own grant context to it.
  - The grants compute expirations (`now + AccessTTL`, `refreshExpiry`) without a policy hook.
- **Failure scenario (the platform's session-capping requirement)**:
  - Without a session → families index kept by the application, a logout or a deactivation leaves the refresh tokens valid for up to 8 h.
  - With `RefreshFamilyTTL` equal to the session lifetime, an access token issued shortly before the end outlives the session by up to `AccessTTL`.
  - The platform currently caps by mutating `ExpiresAt` in its `Storage`. This workaround relies on an undocumented side effect (the response is built from the pointer passed to the store). It is impossible with JWT access tokens, whose `exp` is signed before `SaveTokenPair`.
- **Recommendation**:
  - Library:
    - an application grant context persisted with the family, composable with the OP's;
    - an `ExpiryPolicy` hook applied before issuance;
    - revocation by subject, by session or by client in the `Storage` contract, with a `storetest` case.
  - The platform, in the meantime:
    - a `Storage` wrapper that passes `storetest.RunConformance`;
    - a session → families index, and `RevokeRefreshFamily` on logout;
    - `RefreshFamilyTTL` equal to the session lifetime;
    - opaque access tokens as long as capping goes through the store.

#### SRV-03 — ID Token signing keys cannot be externalised
- **Severity**: Medium. **Status**: Confirmed.
- **Locations**:
  - `jwt/keyvalidate.go:285-302`: `PrivateKey.Public` accepts only `*rsa.PrivateKey`, `*ecdsa.PrivateKey` and `ed25519.PrivateKey`;
  - `oidc/provider/keys.go:144`: `validSigningKey` calls `k.Public()`;
  - `oidc/provider/keys.go:231`: `KeyRing.Validate` is rerun on every use (`:193` for `StaticKeys`);
  - compare with `jwt/keyvalidate.go:80-81`: `NewSigner` does accept a `jose.OpaqueSigner`;
  - `docs/oidc-provider.md:310-311`: "Cache in the implementation (a KMS, a database)".
- **Description**: a `KeyRing.Signing` containing a `jose.OpaqueSigner`, or any remote key behind `crypto.Signer`, fails `KeyRing.Validate`. Every OpenID request and every `/token` then answer `server_error`: the failure is closed, but the configuration is unusable. The ID Token private key must therefore live in the process memory, whereas JWT access tokens do accept an opaque signer.
- **Scenario**: the platform's requirement to keep keys in an HSM or KMS cannot be met for the OP; a memory dump exposes the ID Token signing key.
- **Recommendation**:
  - accept `jose.OpaqueSigner` in `KeyRing.Signing` by deriving the public key through `OpaqueSigner.Public()`, as `validateOpaqueSigner` does;
  - add a test with `cryptosigner.Opaque` and correct the documentation;
  - the platform: load the keys from the vault at startup and organise rotation through `KeyRing.Published`.

#### SRV-04 — `/introspect` open by default to any confidential client
- **Severity**: Low. **Status**: Confirmed.
- **Locations**: `oauth2/introspect_endpoint.go:211-218`, `oauth2/server.go:108-115`.
- **Description**: without an `IntrospectionPolicy`, any authenticated confidential client of the issuer obtains `sub`, `scope`, `client_id`, `aud` and `exp` of **any** active access token. This permissive default contrasts with the "fail-closed" policy of the rest of the server. It is documented only in the godoc and in the operator checklist of `docs/security-considerations.md`, not in `LIMITATIONS.md`.
- **Scenario**: a confidential client A, another application or integrator, that obtains an access token of B (log, leak) uses it as a validity oracle and learns its subject and scope.
- **Recommendation**: if the platform exposes `/introspect`, define a policy that admits only clients marked "resource server" and refuses refresh tokens. On the library side, refuse by default, or at least record it in `LIMITATIONS.md`.

#### SRV-05 — Empty `AuthMethods()` allows any method
- **Severity**: Low. **Status**: Confirmed.
- **Locations**: `oauth2/clientauth/clientauth.go:76-91`, `oauth2/client.go:85-88`.
- **Description**: since `9fd4552`, empty `GrantTypes()` and `Scopes()` allow nothing. Conversely, an empty `AuthMethods()` allows `client_secret_basic` and `client_secret_post`.
- **Scenario**: a client intended for `client_secret_basic` also accepts the secret in the body, which proxies or a WAF may log. A public client given a secret by mistake can authenticate with the secret.
- **Recommendation**: require a non-empty list, or document it. For the platform, always fill in `AuthMethods()`: `client_secret_basic` only for the BFF.

#### SRV-06 — F-08 fix limited to the implicit flow
- **Severity**: Low. **Status**: Confirmed.
- **Locations**:
  - `oauth2/errors.go:211-222`: "the resource-owner grants of /token refuse the same tokens";
  - `oauth2/authorize_endpoint.go:1169-1173`: the only check, in the implicit flow;
  - `oauth2/grant/authorization_code.go:121` and `oauth2/grant/legacy_password.go:92`: `issueTokenPair` without a check;
  - `docs/security-considerations.md:565-571`, contradicted by `:204-206`.
- **Description**: the invariant "`sub == client_id` ⇔ token without a resource owner" is guaranteed only for the implicit flow, itself restricted to `Profile20`. The code exchange, the refresh and the password grant issue without a check a user token whose `sub` equals the client ID. The godoc of the error claims the opposite; `LIMITATIONS.md:38-47` acknowledges it.
- **Scenario**: a resource server relying on `jwtsec.AccessTokenPrincipal.SubjectIsClient()` wrongly classifies this user token as a machine token.
- **Recommendation**: apply the refusal in `issueTokenPair` and on refresh, or correct the godoc. For the platform, keep disjoint identifier spaces (user UUID versus client prefix).

#### SRV-07 — No guard on `Storage` return values
- **Severity**: Low (robustness). **Status**: Confirmed.
- **Locations**: `oauth2/grant/authorization_code.go:98,113,143-144`; `oauth2/grant/refresh_token.go:96-101`; `oauth2/introspect_endpoint.go:158-160,180-182`; `oauth2/revoke_endpoint.go:131-133,140-145`. The OP, for its part, protects itself: `oidc/provider/userinfo.go:225` (`errNoAccessToken`).
- **Description**: a custom store that returns `(nil, nil)` instead of the contractual error causes a nil dereference. `net/http` recovers the panic, logs the stack and closes the connection.
- **Scenario**: the platform implements its own `Storage`. A "not found" mistranslated during the migration makes `/token` crash repeatedly.
- **Recommendation**: add `if code == nil` / `rt == nil` / `at == nil` → `invalid_grant` or `server_error`. On the platform side, run `storetest.RunConformance` against the in-house store (33 cases, including `AuthorizationCodeUnknown`).

#### SRV-08 — Neither attempt limiting nor audit events on the OAuth 2.0 endpoints
- **Severity**: Low. **Status**: Confirmed.
- **Locations**: `oauth2/hook.go:47` (only hook: `ErrorHook`); `LIMITATIONS.md:14-18`, `:631-633`.
- **Description**: `/token`, `/revoke` and `/introspect` take no `security.AttemptLimiter`. No hook exists for successes: code issued, tokens issued or rotated, revocation, reuse detected. The latter case goes only through `OnError`.
- **Recommendation**:
  - limiting by `client_id` and source address in front or in middleware (the platform already rate-limits `/revoke`);
  - audit traceability (a platform requirement) through a wrapper of `Storage` and of the handlers;
  - on the library side, a typed `EventHook`.

#### SRV-09 — Strict rotation without a grace period
- **Severity**: Info. **Status**: Confirmed (contract I4).
- **Locations**: `oauth2/storage.go:167-172`, `oauth2/store/sql/store.go:463-464,501-512`, `docs/security-considerations.md:775-780`.
- **Description**: if the BFF refreshes twice in parallel with the same refresh token, the second call is treated as a reuse and the whole family is revoked. The behaviour conforms to RFC 9700 §4.14.2 and is documented, but the user is logged out.
- **Recommendation**: serialise refreshes per session in the BFF (single-flight) and test it.

#### SRV-10 — `TrustedRedirect` nil by default
- **Severity**: Info. **Status**: Confirmed.
- **Locations**: `oauth2/authorize_endpoint.go:578-580`, `LIMITATIONS.md:104`.
- **Description**: without a hook, errors detected before authentication are redirected to any registered client. This is a documented deviation from the MUST of RFC 9700 §4.11.2, acceptable as long as all clients are registered by the platform.
- **Recommendation**: set `TrustedRedirect` as soon as a third-party client is registered.

#### SRV-11 — Fuzzing limited to seeds, coverage without a threshold
- **Severity**: Info. **Status**: Confirmed.
- **Locations**:
  - 12 `Fuzz*` targets in scope: `jwt/fuzz_test.go` (3), `jwt/strictjson_internal_test.go`, `jwt/jwks_internal_test.go`, `oauth2/redirect_uri_internal_test.go` (2), `oidc/provider/langtag_internal_test.go` (2), `session/fuzz_test.go`, `password/refusals_test.go`, `basic/strict_test.go`;
  - no `testdata/fuzz/`; no `-fuzz` option in the `Makefile` or in CI;
  - `.github/workflows/go.yml:63`: Coveralls upload with `continue-on-error`, without a threshold; yet `CLAUDE.md:36` requires "never below 80%".
- **Description**: only the seeds run, as unit tests. No target covers the parsing of `/authorize` and `/token`, `clientauth.decodeBasic` or `scopes.Parse`.
- **Recommendation**: a scheduled fuzzing job with a versioned corpus, targets on these parsers, and a blocking coverage threshold.

#### SRV-12 — Mixed clocks
- **Severity**: Info. **Status**: Confirmed.
- **Locations**: `oauth2/store/sql/store.go:341,437,502` and `oauth2/store/redis/codec.go:226-232` use `time.Now()`; the grants use `ServerConfig.Now`.
- **Description**: retention and revocation date of families, and Redis TTL, follow the wall clock; expirations follow the injected clock. No effect in production, but the frozen-clock tests do not cover retention.
- **Recommendation**: inject the clock into the stores (`WithClock`).

---

### 3. Protocol conformance (verified in the code)

| Requirement | State | Evidence in the code |
| --- | --- | --- |
| RFC 6749 §3.1.2: exact `redirect_uri`, registered URI validated, no redirect to an unknown URI | Conformant. Exact comparison; only the port of `http://127.0.0.1` and `[::1]` URIs may vary (RFC 8252 §7.3); raw 400 otherwise | `oauth2/redirect_uri.go:192-264`, `oauth2/authorize_endpoint.go:463-468` |
| RFC 6749 §4.1.2: code ≤ 10 min, single use, 256 bits | Conformant. TTL capped (panic beyond), `crypto/rand` 32 bytes | `oauth2/authorize_endpoint.go:384-389,1338-1345` |
| RFC 6749 §4.1.3: `redirect_uri` of the exchange | Conformant (required if present at authorization) | `oauth2/grant/authorization_code.go` (`redirectURIMatches`) |
| RFC 6749 §2.3: a single client authentication method | Conformant | `oauth2/client_issuer.go:153-166` |
| RFC 6749 §5.2: `invalid_client` as 401 with `WWW-Authenticate` | Conformant, identical response whatever the failure | `oauth2/token_endpoint.go:247-251`, `oauth2/client_issuer.go:84-90` |
| Implicit flow and password grant | Refused outside `Profile20` (refused at startup) | `oauth2/server.go:269-284`, `oauth2/authorize_endpoint.go:372-375` |
| RFC 7636: S256 or plain | S256 always; **plain only under `Profile20`** (refused under BCP and 2.1); syntax of the verifier and the challenge; constant-time comparison; PKCE required for every non-confidential client, whatever the profile; downgrade refused | `oauth2/authorize_endpoint.go:1079-1110`, `oauth2/pkce/pkce.go`, `oauth2/grant/authorization_code.go:117-119,201-245` |
| RFC 7009 | Conformant, with a deliberate deviation: another client's token gets 200 with no effect. Revoking an access token revokes its family; 503 if the outcome is uncertain | `oauth2/revoke_endpoint.go:128-213` |
| RFC 7662 | Confidential callers only; bound to the issuer; refresh tokens visible to their own client only; permissive default for access tokens (SRV-04); no `iss` member | `oauth2/introspect_endpoint.go:108-228` |
| RFC 8414 | Document that truly reflects the server; GET and HEAD | `oauth2/metadata_endpoint.go` |
| RFC 9207 | `iss` in every authorization response, errors included; `authorization_response_iss_parameter_supported: true` | `oauth2/authorize_endpoint.go:588-595`, `oauth2/metadata_endpoint.go:126` |
| RFC 9068 | `typ: at+jwt`; `iss`, `sub`, `aud`, `client_id`, `iat`, `exp`, `jti` required; `BearerVerifier` enforces `typ`, `iss`, `aud`, `exp`, `sub` | `jwt/oauth2_adapter.go:43-117`, `jwt/bearer_adapter.go:111-191` |
| RFC 9700 | Exact `redirect_uri`; http limited to loopback; no implicit or password; PKCE; rotation and reuse (§4.14.2); absolute family lifetime (`RefreshFamilyTTL`, optional); mix-up defense through `iss`; code replay revoked if proven; `#_` (§4.1.3); 303 on POST (§4.12); anti-framing (§4.16). Deviations: §4.11.2 optional (SRV-10), §4.15 partial (SRV-06), no sender-constraint (rotation instead, allowed by §4.14.2) | `oauth2/redirect_uri.go:83-89`, `oauth2/authorize_endpoint.go:1303-1317`, `oauth2/grant/refresh_token.go` |
| OIDC Core: ID Token | `iss`, `sub`, `aud` = client_id, `iat`, `exp`, `auth_time` (always), `nonce` (code exchange only, §12.2), `acr`, `amr`, `at_hash`. No `azp` (single audience: allowed); no `c_hash` (no hybrid); `typ: JWT`; `alg` per client, RS256 by default; protocol claims cannot be overwritten | `oidc/provider/idtoken.go:239-314`, `oidc/provider/client.go:26-39` |
| `nonce`, `prompt`, `max_age` | `nonce` bounded (512 bytes, UTF-8, no NUL); `prompt=none` exclusive, unknown values ignored; `prompt=login` and `max_age` applied to the second of `auth_time` | `oidc/provider/request.go:261-358`, `oidc/provider/interaction.go:385-446` |
| `id_token_hint` | Signature by a key of the issuer, `typ` JWT or absent (an `at+jwt` is refused), exact `iss`, client present in `aud`, `sub` ≤ 255 bytes; expiration deliberately not checked (§3.1.2.2) | `oidc/provider/hint.go:43-78` |
| Stable `sub` | Supplied by the application; 1 to 255 printable ASCII characters; identical in the ID Token and at UserInfo | `oidc/provider/authorize.go:111-130`, `oidc/provider/userinfo.go` (`claims[claimSub] = at.Subject`) |
| UserInfo | Bearer in the header or in the form body, refused in the query; `openid` required; OpenID grant context required; client still registered; no CORS | `oidc/provider/userinfo.go` |
| Discovery and JWKS | Public keys only, `max-age=300`, issuers with a path | `oidc/provider/discovery.go:100-122`, `oidc/provider/jwks.go` |
| `offline_access` (§11), refresh (§12.2) | Ignored outside the code flow; `prompt=consent` required; `auth_time` kept; user rechecked on every exchange | `oidc/provider/authorize.go:153-191`, `oidc/provider/idtoken.go:43-104` |
| `initiate_login_uri` (Core §4) | Absent. It is an RP parameter: not applicable on the OP side; on the client side, see the other agent | — |
| RFC 8725 | `alg` allowlist without `none` or HS by default; key bound to a single `alg`, HMAC as `[]byte` only (no HS/RS confusion); `jwk`, `x5c`, `jku`, `x5u`, `crit`, `b64` refused before go-jose; explicit `typ`; unique `kid`; header ≤ 4 KiB, token ≤ 16 KiB; strict JSON; RSA 2048–4096 bits | `jwt/algorithm.go:51`, `jwt/compact.go:35-137`, `jwt/keyvalidate.go:143-161`, `jwt/verify_signature.go:91-113` |

**Implementation.**
- **Randomness and storage at rest.** `crypto/rand` randomness everywhere (256-bit code, opaque tokens 128 bits minimum and 256 by default, `jti`, families). Codes and tokens stored as SHA-256 (zero-key HMAC), never in clear (case `TokensAreNeverStoredRaw`). `DefaultClient` keeps its secret in clear, which is documented.
- **Constant-time comparisons**: client secrets, PKCE, CSRF, Argon2id.
- **Passwords**: Argon2id 19 MiB, t=2, p=1 by default, cost bounded before any computation, rehash if the parameters change. bcrypt refuses beyond 72 bytes and bounds the cost.
- **Sessions**: AES-256-GCM with a key derived by HKDF, associated data binding the cookie's name and purpose, `__Host-` by default, new identifier at login, `Rotate`, masked CSRF. Stateless: revocation through `WithValidator` only.
- **Atomicity**:
  - SQL: `UPDATE … consumed = 0` decides the winner by `RowsAffected`; `SELECT … FOR UPDATE` on the family and the token; PostgreSQL in READ COMMITTED; InnoDB and strict `sql_mode` checked.
  - Redis: Lua scripts, a nonce so that a resend is not taken for a replay, Cluster and Ring refused.
- **SQL injection**: none. All queries are parameterised; only DDL constants are concatenated.
- **Logs and OTel**: `oauth2` and `oidc/provider` open no span. JWT spans carry only `alg`, `kid` and truncated `iss`; the session exposes only identifier hashes. Errors contain no secret (verified by `grep` of the `Errorf`s). Records being issued contain the raw tokens, which is documented.
- **Panics**: only at construction, except SRV-07.
- **Denial of service**: sizes bounded everywhere (request 64 KiB, `state` 4096, `nonce` 512, `client_id` 255, `scope` 100 tokens and 4096 bytes, `claims` 4096, hint 16 KiB, UserInfo body 16 KiB).

---

### 4. Tests and assurance

**Official OpenID Foundation conformance suite.**
- Yes, the real suite 5.3.2 (`11999aa`), driven by `internal/interop/oidcstack/conformance`, but **only locally and opt-in** (`make conformance`), **never in CI**, without certification, and only once, on 10-12, before the two waves (SRV-01).
- OP plans, under `Profile20`:
  - `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`: 29 passed, 4 to review, 1 warning, 1 skipped;
  - `oidcc-config-certification-test-plan` on the root issuer and on `/tenant-a`.
- Not played, because not supported: Implicit, Hybrid, Dynamic, Form Post OP, logout, FAPI. The four RP plans belong to the other agent.

**Interoperability, in CI on every PR through `make test`.**
- OP against `coreos/go-oidc/v3` v3.21.0 and `golang.org/x/oauth2` v0.37.0: `internal/interop/oidcop`, 18 tests.
- Client against the library's OP, attacks included: `internal/interop/oidcstack`, 43 tests.
- Stores on real engines: CI job "Store suites (real backends)" on every PR (PostgreSQL 16, MySQL 8.0 and 8.4, MariaDB 11.4, Redis 7.4), tests with `-race`, failure if a test is skipped.

**Negative tests**: numerous and targeted, for example:
- `oauth2/request_bounds_test.go` (657 lines);
- `oauth2/client_auth_failure_test.go:153`, `oauth2/issuer_isolation_test.go:65`, `oauth2/trusted_redirect_test.go`;
- `oauth2/grant/authorization_code_downgrade_test.go`, `oauth2/grant/authorization_code_replay_test.go` (including 16 concurrent exchanges);
- `jwt/forge_test.go`, `jwt/key_headers_test.go`;
- `oidcstack : TestResignedIDTokensAreRefused` (20 variants);
- `oauth2/storetest`: 33 contract cases, including races, and a self-test against lying stores.

**Tooling.**
- Fuzzing: 12 targets in scope, only the seeds in CI (SRV-11).
- `-race`: yes, in `make test` and `test-backends`, in CI.
- govulncheck: `govulncheck.yml` on push, PR and weekly, `-test`, each module with `GOWORK=off`.
- OSV-Scanner: same workflow, no active exception in `osv-scanner.toml`.
- golangci-lint with gosec: in CI.
- Coverage: measured and sent to Coveralls, **without a threshold** (SRV-11).

**What runs only locally**: the OIDF suite, the Tales and Chrome e2e tests (`make e2e-oidc`, 21 scenarios), the chromedp browser tests, live discovery, fuzzing beyond the seeds, and mutations. The release workflow replays build, test, lint, govulncheck and OSV, but neither the backends nor conformance.

**Number of tests** (top-level `Test*` functions, excluding `t.Run` subtests; `Fuzz*` in parentheses):

| Package | Test (Fuzz) | Test lines | Package | Test (Fuzz) | Test lines |
| --- | --- | --- | --- | --- | --- |
| root `security` | 82 | 2,528 | `oidc/provider` | 145 (2) | 7,244 |
| `oauth2` | 241 (2) | 13,219 | `jwt` | 154 (5) | 7,364 |
| `oauth2/grant` | 114 | 4,321 | `session` | 86 (1) | 3,149 |
| `oauth2/clientauth` | 16 | 701 | `password` | 39 (1) | 1,026 |
| `oauth2/pkce` | 14 | 321 | `basic` | 66 (1) | 2,315 |
| `oauth2/token` | 9 | 148 | `bearer` | 27 | 677 |
| `oauth2/internal/{param,scopes}` | 2 + 5 | 261 | `http` | 56 | 1,957 |
| `oauth2/storage/memory` | 2 | 80 | `grpc` | 42 | 1,722 |
| `oauth2/store/sql` | 55 | 2,317 | `connectrpc` | 49 | 1,634 |
| `oauth2/store/redis` | 33 | 1,441 | `throttle` | 26 | 1,006 |
| `oauth2/storetest` | 3 (33 cases) | 294 | `voter` | 40 | 1,001 |
| **Total in scope** | **1,306 (12)** | | interop and integration | oidcop 18, oidcstack 43, conformance 2, sqlstores 18, integrations 13 | |

For an order of magnitude: `oauth2` has about 11,800 lines of production code for about 23,100 lines of tests.

---

### 5. What is missing for a production authorization server

Priorities for the consuming platform (confidential BFF, code + PKCE, refresh tokens bound to the session, several clients):

| Capability | State | Priority for the platform |
| --- | --- | --- |
| Code + PKCE S256, confidential client `client_secret_basic` | Present | — |
| Refresh token rotation, reuse detection, absolute family lifetime | Present (`RefreshFamilyTTL` opt-in) | — (to configure) |
| Token ↔ session binding, revocation by session or by user, capping to the session | **Absent** (SRV-02) | **Essential** (the platform's session-capping requirement): application layer |
| Hashed client secrets | `SecretMatcher` contract; `DefaultClient` in clear | **Essential**: already done in the platform's client store |
| Rate limiting of `/token`, `/revoke` and `/introspect` | **Absent** (SRV-08) | **Essential**: in front or in middleware |
| Audit log of issuances and revocations | **Absent** (SRV-08) | **Essential** (the platform's audit-trail requirement): wrapper |
| Signing key rotation | Manual (`KeySource`, `Published`), documented | Important |
| Keys in a KMS or HSM for ID Tokens | **Not supported** (SRV-03) | Important |
| Introspection policy | To configure (SRV-04) | Important if `/introspect` is exposed |
| `private_key_jwt` (RFC 7523), `client_secret_jwt` | Absent (`LIMITATIONS.md:12`) | Optional (third-party clients, FAPI) |
| PAR (RFC 9126), JAR | Absent (`request` and `request_uri` refused) | Optional |
| DPoP (RFC 9449), mTLS (RFC 8705) | Absent (`LIMITATIONS.md:801`) | Optional: the BFF keeps the tokens server-side |
| RP-Initiated, Front-Channel and Back-Channel Logout, `sid` | Absent (`LIMITATIONS.md:164`) | Optional for a first-party BFF; important if third-party applications use the SSO |
| RFC 8707 (resource indicators), RFC 8693 (token exchange), RFC 8628 (device flow), CIBA | Absent, not mentioned in `LIMITATIONS.md` | Optional |
| FAPI 2.0 | No (PAR, DPoP or mTLS, `private_key_jwt` missing) | Optional |
| Dynamic registration (RFC 7591) | Absent, deliberately | Not wanted |

**Accuracy of `LIMITATIONS.md` (server part).**
- **Verified accurate**:
  - no `private_key_jwt`; no throttling; `DefaultClient` in clear;
  - 200 for another client's token; introspection inactive on outage;
  - no JWKS in `oauth2` alone; offline JWTs not revocable;
  - Redis Cluster refused; SQL purge to schedule; code can be "burned";
  - `TrustedRedirect`; clients visible to all issuers; no `iss` at introspection;
  - scope of the `Extension`; `request` and `request_uri` refused; no logout;
  - unknown scopes refused; freshness to the second; "No certification".
- **Omitted or inaccurate**:
  - the conformance results cited predate the waves (SRV-01);
  - KMS and HSM impossible for the OP, although the documentation suggests them (SRV-03);
  - no revocation by subject or by session, and a single `Extension` (SRV-02);
  - permissive default of `/introspect` (SRV-04);
  - empty `AuthMethods()` allows everything (SRV-05);
  - no success hook (SRV-08);
  - PAR, mTLS, RFC 8707 and RFC 8693 on the server side not listed;
  - the godoc of `ErrSubjectIsClient` contradicts `LIMITATIONS.md:38-47` (SRV-06).

---

### 6. Maturity: the "security audit" waves of 2026-10-13 and 2026-10-21

- **Wave of 10-13**: 9 commits between 02:26 and 09:16, including `9fd4552`, `cd82703`, `3b1e78d`, `b906075`, `6772159`, `67c44f0` and `3ad927d`, plus `1551aa6` for CI.
- **Wave of 10-21**: 10 commits between 12:01 and 23:30, including `4da307f`, `51fa66c`, `d5d3e58`, `55d868e`, `8a967ea`, `b4ebd30` and `db3f468`.
- All are by a single author and squash-merged through GitHub (committer "GitHub"), so they went through PR CI. No review by a second person is visible, and the audit reports are not in the repository.

Sample verified, from fix to test:

| Fix | Code | Test | Verdict |
| --- | --- | --- | --- |
| F-01 `4da307f`: key-bearing JOSE headers (GHSA-mgcc-cww5-fp2q), go-jose v4.1.6 | `jwt/compact.go:35,124-137` | `jwt/key_headers_test.go:76` (17 variants, including escaped names and a refusal before the allowlist), `:210`; `oidc/provider/hint_key_headers_test.go:56` | Complete |
| F-03 `b4ebd30`: http forbidden outside loopback (BCP and 2.1) | `oauth2/redirect_uri.go:83-89` | `oauth2/redirect_uri_profile_test.go:33` (`localhost`, `127.0.0.2`, `127.1`, `[::ffff:127.0.0.1]`…), `:152` | Complete |
| I-03 and I-04 `b4ebd30`: code lifetime ≤ 10 min, `#_` | `oauth2/authorize_endpoint.go:384-389,1303-1317` | `oauth2/code_ttl_test.go:23`, `oauth2/fragment_reset_test.go:26` | Complete |
| OAUTH-01..09 `9fd4552`: fail-closed client policy | `oauth2/client.go:179-181`, `oauth2/authorize_endpoint.go:1079-1086`, `oauth2/grant/client_credentials.go` | `oauth2/client_policy_test.go:186,314,694,746` | Complete, except `AuthMethods` (SRV-05) |
| OAUTH-04/05/I* `6772159`: `TrustedRedirect`, indistinguishable client failures, introspection bound to the issuer | `oauth2/authorize_endpoint.go:922-932`, `oauth2/client_issuer.go:84-90`, `oauth2/introspect_endpoint.go:211-214` | `oauth2/trusted_redirect_test.go:121-257`, `oauth2/client_auth_failure_test.go:153`, `oauth2/issuer_isolation_test.go:65` | Complete |
| D-10 `55d868e`: access token audience equal to an RP's ID | `oidc/provider/idtoken.go:147-186` | `oidc/provider/audience_test.go:106,222` | Complete |
| F-18 and I-24 `db3f468`: InnoDB, strict `sql_mode`, VARBINARY keys; Redis Cluster refused | `oauth2/store/sql/deployment.go`, `oauth2/store/redis/deployment.go` | `internal/interop/sqlstores/deployment_test.go:67-287` (real MySQL in CI), `oauth2/store/redis/deployment_test.go:25,170` | Complete |
| `d8ccbb5` (before the waves): code replay revokes | `oauth2/grant/authorization_code.go:100-106,189-199` | `oauth2/grant/authorization_code_replay_test.go:200,311,510`; `storetest` case `AuthorizationCodeReplayRevokesIssuedTokens` | Complete |
| F-08 `b4ebd30`: `sub` equal to `client_id` | `oauth2/authorize_endpoint.go:1169` | `oauth2/implicit_subject_test.go:25` | **Partial**: implicit flow only (SRV-06) |

Conclusion: the fixes are real, tested, and often accompanied by property tests (races, lying stores, encoded variants). What is missing is proof of execution on HEAD of everything beyond the unit tests and the backends (SRV-01).

---

### 7. What is done well (verified)

- **Safe profile by default**: the zero value of `Profile` is BCP, and an unknown profile is treated as strict.
- **Closed failures**: invalid issuer → raw 500; store outage → `server_error` or 503, never `invalid_client`.
- **Issuer isolation**: clients bound to an issuer, codes and tokens bound to their issuer.
- **Parameters**: repeated parameters refused, empty occurrence treated as absent (no parsing differential); immutable consent request (`ErrAuthorizeRequestModified`).
- **Token families**: invariants I1 to I8 made explicit, with 33 contract cases shared by memory, SQLite, PostgreSQL, MySQL, MariaDB, miniredis and real Redis.
- **JWT**: strict JSON, validated keys (RSA ≥ 2048, curves, Ed25519 small orbits), PSS salt enforced, remote JWKS protected against SSRF and bounded.
- **Transports**: credentials read from headers only, generic errors, gRPC panics recovered.
- **Supply chain**: actions pinned by SHA, read-only CI token, govulncheck and OSV on every PR, Dependabot.

---

### 8. Checks to run (on the maintainer's machine, Go 1.27.3, repository at `db3f468`)

```sh
# 1. Full tests, race, coverage
make tools generate check-modules build test lint
make coverage | grep -E 'oauth2|oidc/provider|jwt|total'

# 2. Stores on real engines (compose provided)
docker compose -f internal/interop/sqlstores/compose.yaml up -d   # see the header of scripts/test-backends.sh for the variables
make test-backends

# 3. OIDF suite and e2e on HEAD (SRV-01)
git clone https://gitlab.com/openid/conformance-suite.git && git -C conformance-suite checkout 11999aad
docker compose -f conformance-suite/docker-compose-prebuilt.yml pull
OIDF_SUITE_DIR=$PWD/conformance-suite OIDC_CONFORMANCE_PLANS=op make conformance
make e2e-oidc

# 4. Vulnerabilities
make vuln && make osv

# 5. Fuzzing beyond the seeds (SRV-11)
(cd jwt && go test -run='^$' -fuzz=FuzzVerifyToken -fuzztime=15m .)
(cd jwt && go test -run='^$' -fuzz=FuzzParseJWKS -fuzztime=15m .)
(cd oauth2 && go test -run='^$' -fuzz=FuzzAuthorizeRedirectTarget -fuzztime=15m .)
(cd oauth2 && go test -run='^$' -fuzz=FuzzLoopbackRedirect -fuzztime=15m .)

# 6. Stability of the concurrency tests
(cd oauth2 && go test -race -count=50 -run 'Concurrent|Race|Replay' ./...)

# 7. Mutations (for the "26 mutants" claim)
go install github.com/go-gremlins/gremlins/cmd/gremlins@latest
(cd oauth2 && gremlins unleash ./grant/ ./)
```

Targeted tests to write to confirm the findings:
- **SRV-03**: `oidcprovider.StaticKeys(KeyRing{Signing: []jwtsec.PrivateKey{{KeyID: "k", Algorithm: jwtsec.RS256, Key: cryptosigner.Opaque(rsaKey)}}})` must return `ErrInvalidKeyRing`.
- **SRV-05**: `DefaultClient{TypeValue: ClientConfidential, Secret: "s", AuthMethodValues: nil, GrantTypeValues: []string{"client_credentials"}}` must get 200 with `client_secret_post` on `/token`.
- **SRV-06**: a `ConsentFunc` that approves a `Subject` equal to the client ID, in the code flow, must result in an access token issued with `sub == client_id` (no refusal).
- **SRV-07**: a `Storage` whose `LookupRefreshToken` returns `(nil, nil)` must make the `/token` handler panic (`httptest`, `grant_type=refresh_token`).
- **SRV-09**: two concurrent `POST /token` with the same refresh token on PostgreSQL: one success, one `invalid_grant`, then the winner's tokens inactive at introspection.


---

# Part C — Inbound federation: OIDC client, SAML SP, outbound client

Detailed report of the sub-agent, reviewed and consolidated.

## Audit 03 — Inbound federation: OIDC client, SAML SP, outbound client

Repository: `security-latest` (`master`, HEAD `db3f468`, 2026-10-21). Scope: `oidc/client` (+ `storage/memory`, `store/sql`, `store/redis`), `saml/sp` (+ its stores), `outbound`, and what they use from the root module (`security.ErrInvalidCredentials`); `oidc/client` does not import `jwt`. **Static** audit (Go 1.27.3 unavailable, empty module cache: the code of `gosaml2` and `goxmldsig` could not be read). Paths without a prefix are relative to `security-latest`.

### 1. Summary and verdict

- Inbound federation is of a quality well above average: every item of the OpenID Connect Core §3.1.3.7 list is checked, the transaction is single-use, bound to the browser, protected by a MAC, and PKCE and the nonce are derived from a binding secret; on the SAML side, a strict lexical gate and structural profile precede `gosaml2`/`goxmldsig` and close, by construction, *signature wrapping*, multiple assertions, XML entities and weak algorithms. The `outbound` outbound client checks the address actually dialled (DNS rebinding included).
- I found **no critical or high flaw in the library** by reading the code. The library's findings are medium or low: tenant-membership checks outside the validation pipeline, start from the portal impossible without exposure to *login CSRF*, login CSRF through a leaked authorization URL undocumented on the OIDC side, copy of the strict JSON parser not hardened, fixed cache policies.
- One finding (FED-01) concerns the consuming platform's integration; it is redacted from this copy.
- Assurance is the weak point: no proof of interoperability with Entra ID, Google Workspace, Okta or AD FS (OIDC as well as SAML). The OpenID Foundation conformance suite was played on 10-12, **before** the two waves of fixes, outside CI. A single fuzz target, limited to the SAML pre-check. Developed in 12 days by a single author, merged through squashed GitHub PRs (#78 to #94) with no trace of review by another person; no version published.
- **Verdict**: a solid and reusable base for the platform's inbound-federation requirement, **not ready for production as it stands**. Prerequisites: an interoperability campaign with the four target providers (corpus replayed in CI), a new run of the OIDF suite at HEAD, a targeted external review of `saml/sp` and `oidc/client`, publication of a version, and, on the consuming application's side, FED-02 and FED-03 handled before any opening.

### 2. Findings

Severities: Critical 0, High 1 (integration), Medium 3, Low 6, Info 3.

#### FED-01 — Platform integration finding (redacted)

- **Severity**: High (as soon as the platform's customer-configured connections are wired) · **Status**: Confirmed (reading of the platform's and the library's code)

_Redacted from this public copy: an integration finding about the consuming platform's external-identity schema, not a defect of the library. The library requirement it concerns is documented: external-identity keys MUST include `ConnectionID` (`saml/sp/identity.go`, [saml-sp.md §4](../saml-sp.md#4-identity-mapping))._

#### FED-02 — Tenant-membership checks (`tid`, `hd`, `email_verified`) outside the fail-closed pipeline

- **Severity**: Medium · **Status**: Confirmed
- **Location**: `oidc/client/idtoken.go:71-114` (the `Identity` is returned as soon as the §3.1.3.7 checks pass); `oidc/client/identity.go:53-61`, `:84-90` (raw claims, `DecodeClaims`); `oidc/client/config.go:99-255` (no validation hook); `saml/sp/postcheck.go:39-62` (same for SAML).
- **Description**: the library exposes no extension point to add connection-specific checks before declaring the identity verified. For Google, the issuer `https://accounts.google.com` is common to all Google accounts: only the `hd` claim (and `email_verified`) ties the user to the customer's domain; the `hd` parameter sent (`ExtraParams`, `oidc/client/begin.go:61-71`) is only a UI hint. For Entra, `tid` is implicitly checked through `iss` (tenant-specific issuer), but `oid`, `xms_edov` and guest status are read nowhere.
- **Scenario**: Google Workspace connection of `client.fr`; the application forgets the `hd` check → any Gmail account passes `Complete`; with just-in-time provisioning into the connection's organisation, a stranger joins the tenant.
- **Recommendation**: library — add `Config.ValidateIdentity func(context.Context, *Identity) error` (OIDC) and an equivalent per SAML connection, called before returning the identity, with a dedicated sentinel. Application — mandatory checks per provider type: Google `hd` ∈ verified domains of the connection and `email_verified == true`; Entra `tid` == configured tenant, key `(tid, oid)`, refusal or explicit handling of guests, `xms_edov` for any domain logic; negative tests for each.

#### FED-03 — Start from the portal (`initiate_login_uri`, IdP tiles) not supported and in tension with the protection against *login CSRF*

- **Severity**: Medium · **Status**: Confirmed
- **Location**: `saml/sp/login.go:90-96` ("They MUST also gate login initiation… forced login initiation"); `LIMITATIONS.md:553`; `docs/oidc-client.md:115` ("Start logins on a user action from the application's own origin"); `oidc/client`: no support for OIDC Core §4 (no occurrence of `initiate_login`/`target_link_uri`); SAML IdP-initiated refused (`saml/sp/acs.go:187-189`, `LIMITATIONS.md:483`).
- **Description**: the platform's requirements call for a click from the provider's portal to restart a login initiated by the platform. Yet this click is a cross-site GET navigation, exactly what the library asks to refuse: in a SaaS where each customer configures its IdP, a malicious administrator controls an IdP that answers any request automatically.
- **Scenario**: the application exposes a GET endpoint that starts a login for a connection, for the tiles. Tenant X (IdP controlled by the attacker) sends a victim a link to that endpoint for X; the victim's browser starts the transaction (binding cookie set), X's IdP immediately returns an assertion or a code for the attacker's account; the victim is logged into the X space under the attacker's identity and may upload documents there.
- **Recommendation**: implement `initiate_login_uri` in the application: `iss` must match exactly one configured connection (never discovery from this parameter), `target_link_uri` is validated against an allowlist of local paths, then a same-origin **intermediate page** ("Continue to <organisation> via <provider>") triggers a CSRF-protected POST; show the account and the organisation after login. For SAML, configure the tiles as SP-initiated (Entra "Sign-on URL", Okta "Initiate login from: App"); the Google Workspace launchers and the AD FS IdP-initiated page will not work (refusal of unsolicited responses, conformant with errata E90).

#### FED-04 — No proof of interoperability with Entra ID, Google Workspace, Okta or AD FS; OIDF conformance predating the fixes

- **Severity**: Medium (assurance) · **Status**: Confirmed
- **Location**: `LIMITATIONS.md:601-606` ("no other IdP (AD FS, Entra ID, Okta, Shibboleth) … is tested"); `internal/interop/oidcrp/metadata_corpus_test.go:55-74` (six discovery documents: Google, Microsoft *consumers*, Apple, GitLab, Salesforce, Auth0 — no login); `internal/interop/saml/testdata/` (Keycloak 26.0.7 and 26.7.4 only); `internal/interop/saml/harness_test.go:6-12` (crewjam/saml signs with `goxmldsig`, the same stack as the verifier); `docs/oidc-conformance.md:221` ("Run of 2026-10-12"), whereas `0a75fb5` (10-13) and `65f32e2` (10-21) change the client and the harness (`internal/interop/oidcstack/conformance/rp_test.go`).
- **Description**: the SAML policy is deliberately strict (exactly two transforms, 450 elements, 16 attributes per element, certificate validity enforced, a single `AuthnContext`, `InResponseTo` mandatory) and so is the OIDC client (strict JSON, `iat` ≥ transaction start − 1 min, `auth_time` required with `max_age`, issuer byte for byte). Nothing attests that real responses from the four target providers pass, nor that failures are clean.
- **Scenario**: at opening, some of the AD FS connections (clock drift > 1 min on `iat`, certificate chain in the metadata), Entra (`max_age` without the optional `auth_time` claim, to verify) or Google SAML (IdP-initiated launcher) fail in production, with no regression safety net.
- **Recommendation**: lab tenants for Entra, Google Workspace, Okta and an AD FS 2019/2022; capture SAML responses (signed assertion, signed response, rotation) and OIDC exchanges, add them to the corpus replayed in CI like `keycloak-26.7.4`; add the discovery document of an Entra tenant to the corpus; replay the RP plans of the OIDF suite at HEAD and pin their results.

#### FED-05 — OIDC: *login CSRF* through leakage of the in-flight authorization URL, undocumented (unlike SAML)

- **Severity**: Low · **Status**: Confirmed by reading; demonstration by test proposed (§5)
- **Location**: `oidc/client/begin.go:208-247` (the URL carries `state`, `nonce` and `code_challenge`); `oidc/client/begin.go:144-151` (the JSON encoding of the `AuthRequest` passes it to the front end); `oidc/client/secrets.go:69-80` (nonce and verifier derived from the binding secret); `oidc/client/callback.go:129-173`; inaccurate claim: `LIMITATIONS.md:324-331` ("It cannot complete a login for the attacker") and `docs/security-considerations.md:1413-1422`. SAML variant documented and mitigated: `docs/security-considerations.md:1071`, `saml/sp/origin.go:110-140`.
- **Description**: a `state` alone is not enough, but the complete URL is. PKCE and the nonce are bound to the binding secret held by the victim's browser: it is that browser that "proves" them at the callback.
- **Scenario**: an attacker with an account at the same IdP (same Entra tenant, or any Google account if FED-02 is not handled) obtains a victim's authorization URL (corporate proxy log, front-end telemetry, screenshot), opens it and authenticates; they obtain `code` and `state` without following the redirect (without the cookie, `Complete` fails before touching the store), then make the victim's browser navigate to `callback?code=…&state=…` within 10 minutes. The `SameSite=Lax` cookie is presented, the verifier and the nonce match: the victim is logged in under the attacker's account.
- **Recommendation**: document this case as for SAML; short `TransactionTTL` (5 min); never log or send in telemetry the authorization URL (for the platform's BFF: redirect server-side rather than passing the URL to the front end); with `form_post`, offer an `Origin` check analogous to `ResponseOrigins`; show the identity after login.

#### FED-06 — Unhardened copy of the strict JSON parser in `oidc/client`

- **Severity**: Low · **Status**: Confirmed (absence of `UseNumber` and of truncation); exact error text To verify
- **Location**: `oidc/client/strictjson.go:32-42` (error not truncated), `:54-80` and `walkValue` (no `dec.UseNumber()`); hardened reference: `jwt/strictjson.go:79-82` ("converting them to float64 would refuse those out of its range … with an error quoting the whole literal") and `:177` (`clipError`), introduced by `3b1e78d`; callers: `discovery.go:113`, `idtoken.go:78`, `jwk.go:67-72`, `token.go:140`, `userinfo.go:108`.
- **Description**: fix `0a75fb5` bounds provider-controlled text in errors (~256 bytes), but the copy of the JSON parser in `oidc/client` did not receive the hardening of the `jwt` module. A number outside the `float64` range (or a very long number in a typed field) produces an `encoding/json` error that quotes the whole literal, propagated without truncation; `TestProviderTextInErrorsIsBounded` (`oidc/client/errortext_test.go:43`) does not cover this case.
- **Scenario**: a provider configured by a tenant serves a 1 MiB discovery document containing `"x": 1000…0` → `New` fails with an error of about 1 MiB written to the logs; same with an ID Token signed by this provider (up to 64 KiB). Log flooding, without injection of control characters (digits only).
- **Recommendation**: a single internal strict JSON package shared by `jwt` and `oidc/client` (`UseNumber` + `clipError`); add the case to the bounded-errors test.

#### FED-07 — Fixed or long key trust windows; discovery never refreshed

- **Severity**: Low · **Status**: Confirmed
- **Location**: `oidc/client/keyset.go:22`, `:26`, `:31` (TTL 5 min, refresh 10 s, staleness 24 h: constants); `oidc/client/keyset.go:67-75` (the refresh on expiry blocks the login until the outbound timeout); `oidc/client/client.go:109-157` (single discovery in `New`); `saml/sp/metadata_fetch.go:37` (`DefaultMetadataMaxStale` = 7 days).
- **Description**: a key withdrawn by the provider remains accepted for 5 minutes, and up to 24 h (OIDC) or 7 days (SAML, default) if an attacker makes the fetches fail; only rebuilding the `Client` purges the cache. The OIDC metadata (endpoints, `jwks_uri`, RFC 9207 support) is frozen at construction. Everything is documented (`LIMITATIONS.md:315-323`).
- **Recommendation**: expose `WithKeySetMaxStale`/`Client.RefreshKeys`; application: one cached `Client` per connection, rebuilt on every configuration change and periodically (24 h), never built per request; `MetadataSourceConfig.MaxStale = MaxRefresh` (24 h) in production; emergency revocation procedure (rebuilding the clients concerned).

#### FED-08 — `outbound`: ports not restricted, per-connection exemptions, no proxy

- **Severity**: Low · **Status**: Confirmed
- **Location**: `LIMITATIONS.md:466-468`; `outbound/policy.go:92`, `:102-109` (`AllowedPrefixes`, `CheckAddr`); `outbound/policy.go:178` (`Proxy: nil`).
- **Description**: an issuer or a metadata URL supplied by a tenant can target any public port (only over TLS if `AllowHTTP` is false: port probing by timing). `AllowedPrefixes`, `RootCAs` and `AllowHTTP` are per connection: if they were fed by a tenant's input, the SSRF protection would fall. No egress proxy is possible.
- **Recommendation**: for customer-configured connections, `CheckAddr` allows only 443; outbound policy built only from the platform's configuration; check that the platform's infrastructure requires no mandatory egress proxy.

#### FED-09 — SAML: `ResponseOrigins` disabled by default

- **Severity**: Low · **Status**: Confirmed (documented)
- **Location**: `saml/sp/origin.go:110-113`; `saml/sp/connection.go:333-346`; `LIMITATIONS.md:563`.
- **Description**: without an origin list, a redirect URL to the IdP leaked during the transaction allows logging the victim in under the attacker's account, or burning their login.
- **Recommendation**: set `ResponseOrigins` for each IdP whose POST page sends `Origin` (to verify per provider: Entra, Okta, Google), keep `TransactionTTL` short, never log the full redirect URL.

#### FED-10 — SAML: unbounded memory store

- **Severity**: Low · **Status**: Confirmed
- **Location**: `saml/sp/storage/memory/memory.go:91-106` (no capacity, unlike `oidc/client/storage/memory`); `LIMITATIONS.md:586`.
- **Description**: `BeginLogin` is not authenticated; memory grows at the rate of starts × TTL (payload up to 16 KiB). The package is declared "development and tests".
- **Recommendation**: forbid this store outside tests; in production `saml/sp/store/sql` (with a scheduled `PurgeExpired`) or Redis `noeviction`; rate-limit `BeginLogin`.

#### FED-11 — Reduced fuzzing, not run in CI

- **Severity**: Info · **Status**: Confirmed
- **Location**: `saml/sp/keyinfo_internal_test.go:226-265` (`FuzzPrecheck`, the only fuzz target in scope); no `Fuzz*` in `oidc/client` or `outbound`; `.github/workflows/go.yml` (no `-fuzz` campaign, only the seeds run with `go test`).
- **Description**: the SAML fuzz target covers only the pre-check (`KeyInfo` slicing invariants), not the verification nor the gap between the pre-check's `etree` reading and `gosaml2`'s `encoding/xml` decoding of the values; nothing for the OIDC callback, `decodeStrict`, the JOSE header or outbound URLs.
- **Recommendation**: end-to-end fuzzing of `CompleteLogin` with a signature oracle (post-signature mutations, comparison of the values read by the two parsers), fuzzing of `parseCallback`, `decodeStrict`, `checkRawHeader`, `canonicalHost`; weekly scheduled job.

#### FED-12 — Process maturity and dependencies

- **Severity**: Info · **Status**: Confirmed (repository); state of the dependencies To verify
- **Location**: `git log` over the audited range: 34 commits by the same author, from 2026-10-10 to 2026-10-21, squash-merged through GitHub PRs (#78 to #94, committer "GitHub"), with no trace of review by another person (consolidation note: correction of the initial finding "no review through PRs"); `SECURITY.md` ("No module has been released yet"); no activity other than Dependabot since 10-21; branch `origin/dependabot/go_modules/github.com/go-jose/go-jose/v4-4.1.9` open since 11-13 and not merged; `saml/sp/go.mod`: `gosaml2 v0.12.0`, `goxmldsig v1.6.1`, `etree v1.8.1`.
- **Description**: the platform's requirements call for a "maintained library". SAML security also relies on behaviours of `gosaml2`/`goxmldsig` that could not be read here: replacement of the assertion by its verified copy, setting of `SignatureValidated`, choice of the `KeyInfo` certificate by equality, certificate validity check, traversal budget of 1,000 nodes on which `MaxResponseElements = 450` is calibrated (`saml/sp/xmlgate.go:32-40`).
- **Recommendation**: targeted external review of `saml/sp` and `oidc/client`; tagged version; merge go-jose 4.1.9 after `make vuln`; read the code of `gosaml2` v0.12.0 (§5); a test that fails if the versions of `gosaml2`/`goxmldsig` change without regenerating the corpus (`generatedWith` is recorded but not checked by `TestCorpus`).

#### FED-13 — "Connection test" mode impossible with the current API

- **Severity**: Info (functional, platform requirement) · **Status**: Confirmed
- **Location**: `oidc/client/callback.go:126-128` ("Any failure returns a nil Identity"); `oidc/client/idtoken.go:71-114`; `saml/sp/acs.go:97-154`; `saml/sp/errors.go:304-322` (a single reason per refusal).
- **Description**: both flows stop at the first failing check, return neither the values received nor the state of the other checks, and consume the transaction. The platform's requirements call for a check-by-check report, without a session.
- **Recommendation**: a diagnostic API in the library (structured report, sanitised and truncated values, never a usable `Identity`); failing that, the application reports the sentinel (`errors.Is`) and, on success, the claims or attributes, without a session.

### 3. What is done well (verified)

**OIDC client**
- Single and exact issuer: configuration only, compared byte for byte with discovery (`discovery.go:121`) and with `iss` (`idtoken.go:283`); "templated" issuers (Entra `common`) refused.
- Complete §3.1.3.7 list: asymmetric algorithms allowlisted, RS256 by default, intersection with discovery (`discovery.go:242-274`); one key = one algorithm (`jwk.go:199-228`); PSS with salt = hash size (`pss.go:40-50`); `jwk`/`x5c`/`jku`/`x5u` headers refused before go-jose (`idtoken.go:187-211`); `typ` JWT, no `crit`/`cty` (`idtoken.go:155-170`); `aud` + trusted audiences, `azp` if present (`idtoken.go:282-313`); `exp`, `iat` (≥ transaction creation − tolerance), `nbf`, `auth_time` required with `max_age`, `nonce` in constant time, `acr` if requested, `at_hash` if present (`idtoken.go:96-98`, `:337-409`).
- Transaction: 256-bit `state` and binding secret, nonce and PKCE S256 verifier derived by HMAC (`secrets.go:69-80`); atomic consumption bound to the browser, wrong binding without effect (`transaction.go:181-201`); MAC over all fields, server key + binding secret (`secrets.go:103-129`); `__Host-` cookie, `HttpOnly`, `Secure` enforced outside loopback (`http.go:184-199`, `config.go:274-276`); TTL 10 min, 1 h at most.
- Mix-up: callback URI checked on receipt (`callback.go:225-241`), transaction bound to connection/issuer/client/URI/mode (`:298-309`), RFC 9207 `iss` (`:319-335`); code exchanged with `redirect_uri` and verifier, never redirected (`token.go:51-103`, `client.go:36-39`); UserInfo: identical `sub` (`userinfo.go:112`).
- Parameters: `login_hint`, `prompt` (`none` exclusive), `max_age`, `acr_values`, `ExtraParams` (`hd`, `domain_hint`) without duplicates or overriding of reserved parameters, all spellings included (`begin.go:257-336`, `discovery.go:35-77`).
- JWKS: refresh on unknown `kid` limited to once per 10 s, no refresh on a bad signature, private or symmetric keys refused, RSA 2048–4096 (`idtoken.go:228-260`, `jwk.go:67-163`).

**SAML SP** (libraries: `gosaml2` v0.12.0 + `goxmldsig` v1.6.1 + `etree` v1.8.1, wrapped by in-house code)
- Lexical gate before any tree: strict decoder without an entity table, DTD/directives/PI refused (twice: `xmlgate.go:248-253`, `precheck.go:152-176`), UTF-8 encoding only, 1 MiB, 450 elements, 4,096 tokens, depth 64, 16 attributes, declared prefixes, same-name attributes refused whatever the prefix (`xmlgate.go:377-413`), prefixed attributes with the same name as SAML/DSig attributes refused (`precheck.go:269-282`): the `etree`/`encoding/xml` gaps are closed.
- Anti-XSW: exactly one SAML `Assertion`, direct child of the `Response` (`precheck.go:108-120`); unique identifiers (`:329-347`); signatures only on the `Response` or the `Assertion`, one `Reference` to the parent's ID, transforms exactly [enveloped, exc-c14n], no `ds:Object` (`precheck_signature.go:59-280`); values read from the copy verified by `gosaml2`; a single verified and covered assertion required (`postcheck.go:40-48`). The corpus of 390 pinned responses (most of them signed) covers XSW1–8, namespace variants, comments in `NameID` (full value kept), entities, encrypted assertions.
- Algorithms: RSA/ECDSA SHA-256/384/512; SHA-1 only by per-connection option; HMAC, DSA, PSS, inclusive C14N refused (`precheck_signature.go:22-41`); RSA ≥ 2048, IdP certificates 1 to 8, validity enforced.
- Processing rules: `Destination` (mandatory if the `Response` is signed), actual receiving location (path, host, no query: `acs.go:275-288`), `Recipient`, every `AudienceRestriction`, `Issuer` × 2, `IssueInstant` bounded by the request, `NotBefore`/`NotOnOrAfter` with a tolerance of 3 to 5 min, `InResponseTo` on the `Response` and the `SubjectConfirmationData`, unsolicited responses refused, `ForceAuthn`, `NameID` format, empty or invisible `NameID` refused (`postcheck.go:66-281`).
- Single use and replay: transaction consumed atomically before any signature verification (`acs.go:147`), server MAC (`integrity.go:30-53`), replay cache per connection and issuer (`acs.go:465-473`); `RelayState` = random handle, never a URL; `AppState` server-side.
- Metadata: one certificate per `KeyDescriptor`, CA never imported, entity ID pinned, aggregates only with pinning; URL fetched through `outbound`, same origin enforced on redirect (`metadata_fetch.go:156-173`, `:256-270`); no response triggers a fetch.

**outbound**: check at connection time of every dialled address (`addr.go:170-176`, resistant to DNS rebinding); IPv4 denylisted per RFC 6890, IPv6 allowlisted `2000::/3` minus Teredo/6to4/documentation, NAT64 decoded, ISATAP refused, mapped and zoned addresses handled (`addr.go:31-165`); canonical host name, refusal of `127.1`/`0x7f.1` (`transport.go:126-177`); no redirect by default, https→http refused (`transport.go:67-77`); body bounded after decompression (`transport.go:53-59`, `:242-263`); bounded timeouts, TLS ≥ 1.2, no proxy or cookies; refused addresses never named in errors.

**Fixes of 10-13 and 10-21**: every item announced in `0a75fb5`, `073809c`, `cccaf5d` and `65f32e2` is present in the code and covered by at least one named test (verified for `TestDefaultIDTokenAlgorithmIsRS256`, `TestIDTokenPSSSaltLength`, `TestIDTokenEd25519KeyValidation`, `TestCompleteIssParameter`, `TestRequireIssParameterOnTheReceivingConnectionClosesTheResidual`, `TestSecretsNeverPrint`, `TestStoreWriterCannotForgeIntegrity`, `TestCompleteLogin_ReplayRetentionLeavesNoGap`, `TestCompleteLogin_MetadataChainNeverTrustsTheCA`, the blank `NameID` and fractional TTL cases, the memory store sweep). The original audit reports are not in the repository: completeness is checked against the commit messages, not the initial findings. One hardening was not propagated to the OIDC copy (FED-06).

### 4. Fit with the consuming platform's requirements

_Omitted from this public copy: a mapping of the library to the platform's internal requirements._

### 5. Checks to run (machine with Go 1.27.3)

```sh
# 1. Full suites, then stores on real servers
make test lint check-modules && make test-backends
cd saml/sp && go test -race -count=1 -run '^TestCorpus$' -v . && cd -
cd oidc/client && go test -race -count=1 ./... && cd -

# 2. Vulnerabilities and state of the dependencies (FED-12)
make vuln && make osv
cd saml/sp && go mod verify && go list -m -u github.com/russellhaering/gosaml2 github.com/russellhaering/goxmldsig github.com/beevik/etree && cd -
cd oidc/client && go list -m -u github.com/go-jose/go-jose/v4 && cd -

# 3. gosaml2/goxmldsig behaviours the anti-XSW depends on (FED-12)
cd saml/sp && M=$(go env GOMODCACHE)
grep -n "SignatureValidated\|RemoveChild\|AddChild" $M/github.com/russellhaering/gosaml2@v0.12.0/*.go
grep -n 'xml:"' $M/github.com/russellhaering/gosaml2@v0.12.0/types/response.go
grep -n "func (ctx \*ValidationContext) verifyCertificate" -A 40 $M/github.com/russellhaering/goxmldsig@v1.6.1/validate.go
cd -

# 4. Fuzzing (FED-11)
cd saml/sp && go test -run '^$' -fuzz '^FuzzPrecheck$' -fuzztime 30m . && cd -

# 5. OIDF conformance at HEAD (FED-04)
git clone https://gitlab.com/openid/conformance-suite.git && git -C conformance-suite checkout 11999aad
OIDF_SUITE_DIR=$PWD/conformance-suite OIDC_CONFORMANCE_PLANS=rp make conformance

# 6. Real interoperability (FED-04), per target provider
LIVE_OIDC_ISSUER=https://login.microsoftonline.com/<tid>/v2.0 LIVE_OIDC_CLIENT_ID=… LIVE_OIDC_CLIENT_SECRET=… make e2e-oidc-live
```

Tests to add:

- **FED-06**: in `TestProviderTextInErrorsIsBounded` (`oidc/client/errortext_test.go`), a case where the discovery document contains `"x": 1` followed by 400,000 zeros, then `cd oidc/client && go test -run TestProviderTextInErrorsIsBounded -v .`. Expected today: unbounded error (to confirm: format of the `encoding/json` message in Go 1.27).
- **FED-05**: in `internal/interop/oidcstack`, `TestLeakedAuthorizationURLLoginCSRF`: `Begin` for the victim, authentication of the attacker at the provider with `AuthRequest.URL`, retrieval of `code` and `state`, then `Complete` with the victim's binding. Expected today: `Identity.Subject` = attacker. Run: `cd internal/interop/oidcstack && go test -run TestLeakedAuthorizationURLLoginCSRF -v .`.
- **Entra**: connection with `MaxAge` without the optional `auth_time` claim configured → check `ErrIDTokenMissingClaim` and document the required configuration.
