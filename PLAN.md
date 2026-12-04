# Plan

A small OAuth 2.0 / OIDC authorization server in Go, built in phases from the RFCs. This file is the single source of truth for scope, progress, and learning notes. Tick items as they land; add notes at the bottom.

**Why a provider, not a client.** A relying party teaches Go's HTTP stack but little protocol depth. Building the authorization server forces every spec decision to be made explicitly: what goes in each token, who validates what, how keys rotate, what happens on logout.

## Ground rules

- Standard library only for the core: `net/http`, `crypto/ecdsa`, `crypto/rand`, `encoding/json`, `encoding/base64`, `html/template`, `log/slog`, `database/sql` (PostgreSQL from phase 1). No web framework, no ORM. Hand-roll JWS signing and verification; that is where the learning is. Third-party code only for the PostgreSQL driver (`pgx`, through its `database/sql` adapter), the migration tool (`goose`), and, in phase 4, the test clients.
- Table-driven tests with `net/http/httptest` from phase 1.
- Not for production use. The README says so.
- Commit small and often. Cite the RFC or OIDC section in code comments and commit messages when a decision comes from the spec.

## Phases

### Phase 1 — Token issuer

Ships a server that can mint verifiable access tokens for machine clients.

- [x] `go mod init github.com/bgfernandes/small-idp-go`, layout (`cmd/server`, `internal/...`), run instructions in README.
- [x] EC P-256 signing key generated at startup, with a `kid`. ES256 first because signing is the issuer's hot path, keys and signatures are a quarter the size of RSA-2048, key generation is instant (matters for rotation and for tests), and the JWS encoding has a real gotcha to learn: Go's `ecdsa.SignASN1` yields DER, but RFC 7518 §3.4 requires raw `R || S`, each left-padded to 32 bytes. RS256 is added in phase 3; see the note there.
- [x] Configuration loaded at startup from environment variables: the issuer and the listen address as two separate settings (`SMALLIDP_ISSUER`, `SMALLIDP_ADDR`), since behind a reverse proxy they are unrelated. Defaults keep `go run ./cmd/server` working with no setup. README documents the variables.
  - The loader lives in `internal/config` and takes the lookup function as a parameter (`os.Getenv` in `main`, a map-backed function in tests) rather than calling `os` itself. Issuer validation lives in `internal/issuer`: `issuer.Parse` returns a validated `Issuer` value whose zero value is invalid, `config.Load` calls it so a bad value fails startup through `run()`, and `httpapi`/`web` only check `IsZero()` (moved out of `httpapi.NewServer` on 2026-11-18 when the login page needed the same rules). The client registry lives in PostgreSQL; see the client store item.
- [x] Access token lifetime: `SMALLIDP_ACCESS_TOKEN_LIFETIME` (default `5m`), parsed with `time.ParseDuration` and carried as a `time.Duration` from `config.Config` to `httpapi.Config`, so nothing converts units and the parser rejects overflow. An integer-seconds `uint64` was tried first and dropped: `time.Duration(x) * time.Second` overflows silently for large values. `Load` returns an error for a bad value instead of panicking; an operator typo is not a programmer error.
- [x] `GET /.well-known/oauth-authorization-server` (RFC 8414 §2, §3): the only metadata document in this phase, so a resource server verifying RFC 9068 tokens can find `jwks_uri` and the expected `iss` (RFC 9068 §4). Details in 1.1.
  - `GET /.well-known/openid-configuration` is deliberately not served in this phase; it moves to phase 2. OIDC Discovery §3 requires `authorization_endpoint`, `response_types_supported`, `subject_types_supported`, and `id_token_signing_alg_values_supported`, none of which is true of a `client_credentials`-only server, and RFC 9068 §4 offers the OIDC document only to servers "implementing OpenID Connect". Publishing it now would advertise an OpenID Provider that does not exist.
  - [x] Issuer with a path: the mux stays static at the root and never looks at the issuer's path; every emitted URL derives from the configured issuer, never from the request. Details in 1.2.
- [x] `GET /jwks` returning the public key as a JWK Set (RFC 7517).
- [x] Client store in PostgreSQL: `database/sql` with the `pgx` adapter, hand-written SQL, `goose` migrations embedded and applied at startup, types in `internal/client`, the implementation in `internal/postgres`, clients created with `cmd/clients`. Details in 1.3.
- [x] `POST /token` with `grant_type=client_credentials` (RFC 6749 §4.4): form body only, parameters from `r.PostForm`, repeated parameters rejected, `client_secret_basic` and `client_secret_post` with §2.3.1 decoding, then `grant_type`, `scope` and `resource` validated against the authenticated client. Details in 1.4.
- [x] JWT access token (RFC 7519, RFC 9068 profile): `typ: at+jwt`; claims `iss`, `sub` (the client), `aud` (the granted resources, always an array), `exp`, `iat`, `jti`, `client_id`, `scope`; ES256 through the hand-rolled JWS in `internal/jwt`; RFC 6749 §5.1 response with `Cache-Control: no-store`. Details in 1.5.
- [x] Error responses per RFC 6749 §5.2: JSON body, 400 by default, `invalid_client` as 401 with a Basic challenge when the client used the `Authorization` header, constant `error_description` strings. Details in 1.6.
- [x] Tests: every error case, a success table, exact JSON keys, §2.3.1 decoding, and signature verification against `GET /jwks` without a `jwt.Verify`. Details in 1.7.

#### 1.1 OAuth authorization server metadata

Fields: `issuer` (the configured string verbatim; RFC 8414 §3.3 makes clients discard the document if it differs), `token_endpoint`, `jwks_uri`, `grant_types_supported` (derived from `client.SupportedGrantTypes`), and `token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"]`. The last two must be explicit because their defaults when omitted (`["authorization_code", "implicit"]` and `client_secret_basic` alone) would be false.

In phase 1 `authorization_endpoint` was omitted, which §2 allows when no supported grant uses it, and so was `response_types_supported`: it is REQUIRED by §2, but the server supported no response types and §3.2 says claims with zero elements MUST be omitted, so the spec contradicted itself. Phase 2 added `authorization_endpoint` (from `Issuer.URL`, so it follows a path issuer) and `response_types_supported: ["code"]` together with `GET /authorize`, which resolves the contradiction.

Neither spec fixes the JWKS path; only the metadata documents are well-known, and the JWKS lives wherever `jwks_uri` says.

#### 1.2 Issuer with a path

The deployment model is a reverse proxy that strips the path prefix before forwarding, so the path affects only what the server emits, never what it routes. Every emitted URL or path derives from the configured issuer, never from the request's `Host` or forwarded headers: advertised endpoints via `Issuer.URL`, and from phase 2 redirect `Location` headers and form actions via `Issuer.Path`, which is origin-relative but keeps the issuer's path prefix, and the session cookie `Path`. The `issuer` field and the `iss` claim use the configured string verbatim.

Metadata locations: the OAuth document, and from phase 2 the OIDC document, are served at the root routes, so the appended forms work through the stripping proxy with no application code: `{path}/.well-known/openid-configuration` (OIDC Discovery §4.1) and `{path}/.well-known/oauth-authorization-server`, which is vendor behaviour that RFC 8414 does not define, since §5 allows appending only as a transition measure for the `openid-configuration` suffix.

Observed 2026-10-04: Okta serves the appended forms and also the inserted one; two Keycloak-based deployments, Red Hat SSO and CERN, serve only the appended one.

The spec-correct RFC 8414 §3.1 inserted form (`/.well-known/oauth-authorization-server{path}`) sits at the host root, outside the stripped prefix, so serving it at both locations means one extra proxy rewrite rule, documented in the README. Tests emulate the proxy with `http.StripPrefix(path, srv.Routes())`, using an issuer like `http://localhost:8080/tenant`.

#### 1.3 Client store

`compose.yaml` runs the local instance and `SMALLIDP_DATABASE_URL` configures the connection; `run()` opens one `*sql.DB` (a pool), pings it, and passes it down. `database/sql` with the `pgx` stdlib adapter, hand-written SQL, `QueryRowContext`/`Scan`, `sql.ErrNoRows` translated to a package error at the store boundary. The implementation, `postgres.ClientStore`, lives in `internal/postgres`, the only package that imports the driver.

Schema as `goose` SQL migrations embedded with `embed` and applied at startup through the Provider API with `goose.WithSessionLocker(lock.NewPostgresSessionLocker())`, a session-level advisory lock, so two instances starting together serialise instead of both applying the same migration. goose over migrate: each migration runs in a transaction and a failure leaves no dirty state to clear by hand; locking is off unless that option is set.

`Client`, `CreateParams`, the sentinel errors (`ErrNotFound`, `ErrUnknownClientOrWrongSecret`) and the `InvalidClientError` type live in `internal/client`, a dependency-free package that both the store and its consumers import. A reference `client.Store` interface with a `var _` assertion existed briefly and was removed as redundant.

Each consumer defines the interface it needs (`cmd/clients` a one-method `Store`, `httpapi` a one-method `ClientAuthenticator`), and the wiring call in `cmd/server` is the compile-time check that `postgres.ClientStore` satisfies them.

Record: `client_id`; SHA-256 hash of a `crypto/rand` secret, compared with `crypto/subtle.ConstantTimeCompare` (a fast hash is enough for high-entropy secrets; bcrypt is for the phase 2 user passwords, which are low entropy); allowed grant types; allowed scopes (RFC 6749 §3.3); allowed audiences, because RFC 9068 §3 makes `aud` name the resource server, not the client: taken from the RFC 8707 `resource` parameter when sent, otherwise the client's registered audiences; registered redirection URIs (phase 2).

Public clients (RFC 6749 §2.1) were added in phase 2 for the authorization code grant: the secret hash column is nullable, a public client is one whose hash is NULL, and `Client.Public` is derived from that in `scanClient` rather than stored twice. The hash goes through `sql.Null[string]`: an invalid value encodes as NULL and a NULL scans without the error a plain `string` would raise. `Authenticate` rejects a public client with the same error as a wrong secret, since it has no secret to present.

`client_id` is `text` (RFC 6749 §2.2 defines it as a unique string with no format; a `uuid` column would turn an unknown ID into a query error instead of `sql.ErrNoRows`). The store generates the ID and the secret with `crypto/rand.Text` (26 base32 characters, 130 bits) and stores the hex SHA-256 of the secret, unsalted: a salt defends low-entropy input against precomputed tables, which does not apply here.

Validation runs on the write path in the store's `Create`, not at startup, so rows can be added while the server runs: name required; at least one supported grant type, no duplicates; scope tokens per RFC 6749 §3.3 (printable ASCII except space, double quote and backslash), no duplicates, an empty list allowed because scope is optional; at least one audience, each an absolute URI without fragment or query (RFC 8707 §2), no duplicates.

Phase 2 added to that list: `client_credentials` refused for a public client (RFC 6749 §4.4); at least one redirection URI when `authorization_code` is allowed (§3.1.2.2 requires registration for public clients and recommends it for all), each `http` or `https` with a non-empty `Hostname()` and no fragment (§3.1.2), a query allowed since §3.1.2 permits one and matching is exact, no duplicates. A nil slice is normalised to empty before the insert: pgx encodes nil as NULL, which the `NOT NULL` column rejects.

Names are unique case-insensitively through a unique index on `lower(name)` (a `UNIQUE` constraint cannot take an expression); the SQLSTATE 23505 violation on that index is translated into `InvalidClientError` with no pre-insert check, so the index is the only source of truth and concurrent creates cannot both succeed.

`Authenticate` hashes the presented secret, compares with `subtle.ConstantTimeCompare`, and returns one error for an unknown ID and a wrong secret alike (RFC 6749 §5.2 `invalid_client` without an enumeration oracle); the not-found path runs a dummy compare, which equalises the hash comparison but not the index miss, a mitigation that matters more with bcrypt.

Clients are created with `cmd/clients create`, a `flag`-based tool with repeated `-grant-type`, `-audience`, `-scope` and `-redirection-uri` flags and a `-public` boolean that calls `ClientStore.Create` and prints the secret once, for confidential clients only. Usage errors exit 2, rejected clients and database failures exit 1, classified in `main` with `errors.Is` on a local sentinel and `errors.AsType` on `InvalidClientError`.

The tool is deliberately untested: a local development utility, documented in the README, to be rewritten in phase 3 as a client of the admin API, so it no longer needs database access. Configuration loading moved to `internal/config` so both binaries share it.

Store tests run against the compose database by default (`SMALLIDP_TEST_DATABASE_URL` overrides the URL, never skips), one freshly created database per test dropped in `t.Cleanup`, with shared helpers in `internal/postgres/pgtest` so every package with integration tests uses the same setup.

#### 1.4 Token endpoint request handling

The body must be `application/x-www-form-urlencoded` (§4.4.2). Anything else is `invalid_request`, not 415, so an OAuth client gets a body it can parse. The body is capped at 10 KiB with `http.MaxBytesReader`, and `*http.MaxBytesError` is told apart with `errors.AsType`. Parameters are read from `r.PostForm` only: `r.Form` merges the query string, and §2.3.1 forbids credentials in the URI.

Every parameter goes through `singleFormValue`, which rejects repeats (§3.2) at the point of use rather than against a list of known names that would drift, and treats an empty value as omitted (§3.2).

Client authentication is `client_secret_basic` (RFC 7617, both values form-decoded with `url.QueryUnescape` per §2.3.1) or `client_secret_post`. Both at once is `invalid_request` (§2.3), and a `client_id` present in both places must match. `Authenticate` runs before any other check, so `invalid_client` precedes every other error and an anonymous caller learns nothing about the request.

`grant_type` must be present (`invalid_request`), offered by the server (`unsupported_grant_type`) and allowed for the client (`unauthorized_client`).

`scope` is a strict single-space list (§3.3 ABNF, `strings.Split` not `strings.Fields`) that must be a subset of the client's registered scopes, so a malformed token fails the same membership check and needs no re-validation. It is de-duplicated preserving request order and defaults to the client's scopes when omitted. Since phase 2 the parsing lives in `internal/scope`, shared with `/authorize` so the two endpoints cannot drift (2.3).

`resource` (RFC 8707) may repeat. Each value must be among the client's audiences, otherwise `invalid_target` (defined in RFC 8707 §2); empty values are dropped (§3.2). The client's audiences are the default resource indicator, which RFC 9068 §3 makes a MUST; RFC 8707 mentions a default only in §2.1, for the authorization request, and says nothing in §2.2.

Structure: `parseCredentials`, `parseGrantType`, `parseScope` and `parseResource` each take the request and the client and return the value or an `*oauthError` carrying status, code, description and an optional `WWW-Authenticate`. `writeTokenError` maps that type and turns any other error into a logged 500 `server_error`, a code §5.2 does not define for the token endpoint but vendors (Hydra among them) use there.

Discovery derives `grant_types_supported` from `client.SupportedGrantTypes`, the list the store and the endpoint validate against, after a test briefly added a grant type to that list and the three disagreed.

#### 1.5 Access token and response

Header `typ: at+jwt` (RFC 9068 §2.1) through the named type `jwt.HeaderType` with one constant. A runtime allowlist of header types was tried and removed: the only caller is in-repo, and the place that must check `typ` is a future `Verify` (RFC 9068 §4).

Claims per §2.2: `iss` is the configured issuer verbatim; `sub` equals the client ID (§2.2 for grants with no resource owner); `aud` is the granted resources, always an array (RFC 7519 §4.1.3 allows the array form for one audience); `exp` and `iat` come from a single read of the injected clock plus the configured lifetime; `jti` is `rand.Text()`; `client_id`; `scope` is omitted when empty.

Response per RFC 6749 §5.1: `access_token`, `token_type: Bearer`, `expires_in`, and `scope`, always present when non-empty (allowed by §5.1 and simpler than tracking whether it changed), with `Cache-Control: no-store` and `Pragma: no-cache`, which §5.1 makes a MUST on this response.

#### 1.6 Error responses

JSON `{"error", "error_description"}`, 400 by default. `invalid_client` is 401 with `WWW-Authenticate: Basic realm="..."` when the client used the `Authorization` header (a MUST in §5.2; RFC 9110 §15.5.2 requires the header on every 401 and RFC 7617 §2 makes `realm` REQUIRED in a Basic challenge) and 400 when it used the body (a MAY in §5.2). The same rule covers a malformed or non-Basic header, missing credentials and a failed `Authenticate`.

`invalid_request` covers the malformed content type, an unparseable or oversized body, repeated parameters, two authentication methods and a `client_id` mismatch. `error_description` values are constant strings: §5.2 restricts them to `%x20-21 / %x23-5B / %x5D-7E`, so echoing a rejected scope or parameter name would violate the grammar for exactly the inputs being rejected.

The cache headers are set on error responses too; §5.2 only shows them in its example, so that is a choice, not a requirement. `invalid_grant` has no meaning for client credentials and arrives with the authorization code in phase 2.

#### 1.7 Tests

One function per behaviour, `httptest` end to end through `Routes()`, a `fakeClientAuthenticator` with a function field, and `newTestServer(t, testServerOptions{...})` filling defaults.

Error cases: wrong method (with `Allow`), each content type, oversized body, bad form encoding, repeated parameter, two auth methods, missing `client_id` or secret, malformed and non-Basic headers, `client_id` mismatch, wrong credentials through both methods, authenticator failure, each grant type error, one unknown scope (the parser's own cases live in `internal/scope`), unknown resource.

Success table: body and header credentials, `client_id` in both places, default scope and resources, reordered scope, duplicate resource, empty `resource` values. Separate tests: `scope` absent from body and claims for a client with no scopes; §2.3.1 decoding checked with a recording fake; an exact-keys test that decodes response, header and claims into `map[string]json.RawMessage`, because decoding into the producer's own structs lets a JSON tag typo round-trip unnoticed.

The token is verified against `GET /jwks` from the same server, not against the private key the test holds: the P-256 point is rebuilt with `ecdsa.ParseUncompressedPublicKey`, the 64-byte signature split into `R || S` (RFC 7518 §3.4) and checked with `ecdsa.Verify` over SHA-256 of the two encoded parts. `Config.Now` is a fixed clock so `exp` and `iat` are exact.

No `jwt.Verify` yet, deliberately: a verifier written by the same hand shares the producer's misunderstandings, so the independent check in the test is worth more until phase 4 puts `go-oidc` on the other side. `Verify` arrives with its first production caller, the phase 2 userinfo endpoint.

Go topics:

- Modules and layout, `net/http` handlers and middleware, graceful shutdown with `signal.NotifyContext`, goroutines and channels for the server lifecycle, configuration from the environment (`os.Getenv` / `os.LookupEnv`) with the lookup function injected for tests, structs and JSON tags, error-handling conventions, `crypto` packages.
- Third-party modules (`go get`, `go.sum`, `go mod tidy`, the `tool` directive), `database/sql` with the `pgx` adapter, `embed`.
- Table-driven tests, `httptest`, integration tests behind a build tag (`//go:build integration`) that fail rather than skip without infrastructure, `TestMain`, `t.Cleanup` ordering, `t.Context()` cancellation, external test packages (`package x_test`) to break import cycles.
- A first generic function (`hasDuplicates[T cmp.Ordered]`); consumer-defined interfaces, where the wiring call site is the compile-time satisfaction check and an explicit `var _ I = (*T)(nil)` is for implementations with no in-repo caller; `errors.Is` for sentinel values versus `errors.As`/`errors.AsType` for error types and `%w` wrapping.
- The `flag` package with `FlagSet` subcommands and a `flag.Value` implementation for repeated flags, CLI exit-code and stdout/stderr conventions.

Go topics from the token endpoint work:

- A `Config` struct instead of positional constructor parameters. Typed nil interfaces: an interface holding a nil pointer is not `== nil`, reflection is the only general detector, and idiomatic Go relies on constructors never returning one. Consumer-defined interfaces where the wiring call site is the compile-time check.
- `:=` in a nested block shadowing a named result; the compiler objects only when the inner variable is unused or a bare `return` follows. Untyped constants convert to any named type, so `jwt.New(key, "anything", claims)` compiles; a named string type guards against typed variables, not literals, and an unexported struct type is the way to a closed set.
- An error type that carries its own HTTP mapping (`oauthError`), so a handler becomes a sequence of `if err != nil { write; return }`. `http.MaxBytesReader` and `*http.MaxBytesError`, `r.PostForm` versus `r.Form`, `mime.ParseMediaType`, `url.QueryUnescape` for form-encoded Basic credentials.
- `slices.Clone` before an in-place `slices.DeleteFunc` or `slices.Sort` (never mutate data you were handed). `maps.Keys` iteration order is random; order-preserving de-duplication is a seen-set map plus an append slice. `make([]T, 0, n)` versus the `make([]T, n)` plus `append` trap.
- `time.Duration` end to end for configuration. Recording fakes. `t.Fatalf` wherever a later line would panic on a failed assertion. Exact-keys JSON tests through `map[string]json.RawMessage`. `ecdsa.ParseUncompressedPublicKey` and `big.Int.SetBytes` for verifying a raw `R || S` signature.

### Phase 2 — Authorization code with PKCE and OIDC

Ships browser login.

- [x] User store in PostgreSQL: types in `internal/user`, `postgres.UserStore` beside the client store, a `goose` migration for `users`, users created with `cmd/users`. Details in 2.1.
- [x] Minimal HTML login page via `html/template`.
- [x] Client registry: public clients (no secret, `client_credentials` refused) and registered redirection URIs, required for `authorization_code`. The token endpoint answers `unsupported_grant_type` for that grant until its `authorization_code` branch lands. Details in 1.3.
- [ ] `GET /authorize` (RFC 6749 §4.1): validate `client_id`, `redirect_uri` exact match, `response_type=code`, `scope`, `state`; require PKCE `code_challenge` with `S256` (RFC 7636). Reject `plain`. Parameter validation, error redirection, the PKCE checks, the OIDC parameters `nonce`, `prompt` and `max_age`, the session check and the redirect to `/login` are in place; consent and the code itself are not, so a logged-in request is answered with `temporarily_unavailable`. Details in 2.3.
- [ ] Login and consent pages; consent skippable per client for first-party apps.
- [ ] Authorization code: single-use, short TTL, bound to `client_id`, `redirect_uri`, `code_challenge`, `nonce`.
- [ ] `POST /token` with `grant_type=authorization_code` and `code_verifier` check.
- [ ] ID token (OIDC Core §2, §3.1.3.6): `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash`, `sid`; `acr` fixed for now.
- [ ] Client registry entries carry `id_token_signed_response_alg` explicitly, with no zero-value default. Startup validation rejects any value outside the supported set, `{ES256}` until phase 3, with an error naming the client and the supported algorithms. This is a configuration error, so it fails at startup, not on the first login.
  - Reason: OIDC Dynamic Client Registration §2 defaults an omitted field to RS256, and silently defaulting to ES256 instead would deviate from the spec; there is no registration endpoint, so the registry simply never allows the omission.
- [ ] `GET /userinfo` (OIDC Core §5.3) with bearer token; claims filtered by scope (`openid`, `profile`, `email`).
- [ ] `GET /.well-known/openid-configuration` (OIDC Discovery §3, §4), added now that its required fields are true. Same handler and same body as `/.well-known/oauth-authorization-server`: RFC 9068 §4 says the values MUST be consistent across the two publication methods.
  - New fields in both documents: `authorization_endpoint`, `userinfo_endpoint`, `response_types_supported: ["code"]`, `subject_types_supported: ["public"]` (public only for now; pairwise is an optional add-on, see phase 3), `id_token_signing_alg_values_supported`, `scopes_supported` including `openid`, `code_challenge_methods_supported: ["S256"]` (RFC 8414 §2: if omitted, the server does not support PKCE), and `authorization_code` added to `grant_types_supported`.
  - Known gap until phase 3: Discovery §3 says `id_token_signing_alg_values_supported` MUST include RS256, and this phase can only list ES256.
- [ ] Server-side IdP session: type, store, migration, the `__Host-` cookie and the `POST /login` wiring are in (2.4); the `/authorize` check, `prompt=none`, `prompt=login` and `max_age` re-authentication are in too (2.3); `/login` reading `authorize_params` and redirecting back is not.
- [ ] Tests: full code flow driven with `httptest` and a cookie jar, PKCE failure cases, `nonce` round-trip, single-use code, `redirect_uri` mismatch.

Go topics: `html/template`, cookies and sessions, `context`, `time` handling, `errors.Is` / `errors.As`, `golang.org/x/crypto/bcrypt` and why a password hash is not a secret hash, reading a secret from stdin in a CLI.

#### 2.1 User store

Decided 2026-11-16: users live in PostgreSQL, not in a hard-coded in-memory store, so the server stays stateless and the login handler calls a real `Authenticate`. The shape mirrors the client store: `User`, `CreateParams`, the sentinel errors and an `InvalidUserError` type in a dependency-free `internal/user`; the implementation in `internal/postgres`; consumers define the interfaces they need.

Record: `id` is `text`, generated with `crypto/rand.Text` like the client ID, and becomes the OIDC `sub` (OIDC Core §2: locally unique, never reassigned, at most 255 ASCII characters), so it is never the email, which can change. Then `password_hash` and timestamps. Profile columns wait for `GET /userinfo`.

`email` has a unique index on `lower(email)`, so login looks the email up case-insensitively and the SQLSTATE 23505 violation becomes `InvalidUserError` as with client names.

Email validation is deliberately minimal: non-empty, exactly one `@`, no whitespace. Anything stricter waits for a registration flow, where the real check is a confirmation mail, not a longer regex. The password policy is non-empty and at most 72 bytes, bcrypt's limit, for the same reason.

Passwords are hashed with `golang.org/x/crypto/bcrypt`, allowed as the one exception beyond the driver and the migration tool: it is maintained by the Go team and bcrypt is the baseline interviewers expect; `crypto/pbkdf2` is in the standard library since Go 1.24 but needs a hand-rolled storage format and is weaker per CPU unit against GPU attackers.

The cost is injected through the store constructor so integration tests run at `bcrypt.MinCost`. The password byte length is checked against bcrypt's 72-byte limit in `Create`, returning `InvalidUserError` rather than the library's `ErrPasswordTooLong`.

`Authenticate` returns one error for unknown email and wrong password alike, and the not-found path compares against a dummy hash at the same cost: with bcrypt the compare takes hundreds of milliseconds and an index miss microseconds, so without it the email oracle is trivial. The hash never leaves the store.

`cmd/users create` is a local development utility like `cmd/clients`: it takes the password from a flag, which lands in shell history and `ps` output, and the README says so. If it is ever used against a deployed instance, the password must come from stdin or be generated and printed once, and the tool should talk to the phase 3 admin API rather than the database.

#### 2.2 Login page

Decided 2026-11-16, before the session cookie and `/authorize` exist. The page is a thin caller of `UserStore.Authenticate` and lives in a new package, `internal/web`, which holds the browser-facing HTML (login now, consent and an error page later), parses its embedded templates once at package init with `embed`, `template.ParseFS` and `template.Must` (a bad template is a programmer error, and since `html/template` runs its escaper on first execution, the `GET /login` test is what turns an escaping error into a test failure), and exposes its routes for `cmd/server` to compose with `httpapi` on one mux.

Behaviour: `GET /login` renders the form; `POST /login` reads `r.PostForm` through the same `MaxBytesReader` pattern as the token endpoint, calls `Authenticate` with the submitted email verbatim (no format validation at login), and on success starts the session described in 2.4, sets its cookie and returns a 200 page with the email, a placeholder until the redirect back to `/authorize`.

A failed login is 200 with the form and one generic message for unknown email and wrong password alike, so the page does not reopen the enumeration oracle the store closes. A 401 would need `WWW-Authenticate` (RFC 9110 §15.5.2), which makes no sense for a form.

CSRF: CORS does not protect a form endpoint. A form `POST` is a top-level navigation, outside CORS entirely: the browser sends it without preflight, renders the response as a page on this origin and stores any `Set-Cookie` it carries, which is how SAML POST bindings and OAuth callbacks log users in.

CORS applies only to `fetch` and `XMLHttpRequest`, and even there it blocks reading the response, not sending the request; whether cookies are sent or stored is decided by the credentials mode and `SameSite`, never by CORS.

Login CSRF logs the victim in as the attacker, harmless today and serious once the session cookie exists, so the defence goes in first: `http.CrossOriginProtection` (Go 1.25) wrapping the mux rejects unsafe cross-origin requests by `Sec-Fetch-Site`, falling back to `Origin` against `Host`; non-browser clients send neither header and pass, so the token endpoint is unaffected. `SameSite=Lax` on the session cookie adds a second layer later.

Hygiene: the password is never logged or re-rendered; the email is re-rendered escaped by the template; templates execute into a buffer before the response is written, so a template failure is a clean 500; `Cache-Control: no-store` and `X-Frame-Options: DENY` on both methods; the form action derives from the configured issuer (1.2), tested through `http.StripPrefix`.

#### 2.3 Authorization endpoint

Decided 2026-11-25: `GET /authorize` lives in `internal/web`, not `internal/httpapi`, because it is a browser endpoint that will render login and consent pages and read the session cookie. It needs only `Get` on the client store, so it defines its own `ClientGetter`; the token endpoint keeps `ClientAuthenticator`. Splitting by consumer is the `io.Reader` / `io.Writer` idiom: the store satisfies both, and each package names only what it calls.

Parameters come from `url.ParseQuery(r.URL.RawQuery)` rather than `r.URL.Query()`, which swallows parse errors; a malformed query is a 400. Every parameter is read as a slice and a repeat is rejected (RFC 6749 §3.1), an empty value is treated as omitted.

Error handling follows RFC 6749 §4.1.2.1 in two stages. A missing, unknown or repeated `client_id`, or a `redirect_uri` that is missing, repeated or not an exact match of a registered URI, is shown to the resource owner as a plain 400 and never redirected. A failing client lookup is a logged 500. Everything after that redirects to the validated `redirect_uri` with `error`, `error_description` and the request's `state` when present.

`redirect_uri` is always required, the OIDC Core §3.1.2.1 reading rather than the RFC 6749 §3.1.2.3 one that allows omitting it for a single registered URI; it must match a registered URI byte for byte. The first version resolved a single registered URI by default and dereferenced an empty list without a check, an open redirect and a panic found by probing before the tests existed.

Error parameters are appended to the registered URI's `RawQuery` with `&`, not through `u.Query()` and `Encode()`: form decoding is many-to-one (`%20` and `+`, `%41` and `A`, `flag` and `flag=`), `Encode` sorts keys, and `Query()` silently drops pairs `ParseQuery` rejects, so a round trip can change the registered bytes that §3.1.2.2 says MUST be retained. The test asserts both the prefix, which pins those bytes, and the parsed URL without its query.

Order of checks after the redirect target is known: `state` (a repeat is `invalid_request`, reported without `state`), the client's grant types (`unauthorized_client`), `response_type` (missing or empty is `invalid_request`, anything but `code` is `unsupported_response_type`), then `scope`.

`scope` goes through `internal/scope`, extracted from the token endpoint so both use one parser: single-space list, subset of the client's registered scopes, de-duplicated preserving order; unknown or malformed values are `invalid_scope`, a repeated parameter `invalid_request`. The parser's table test owns the accepted-string cases (spaces, tabs, duplicates, order, the empty default); each endpoint tests only its mapping, so a parser change fails tests in one place.

Omitted or empty `scope` defaults to the client's registered scopes, which RFC 6749 §3.3 permits for a documented default. If the client registered `openid`, a scope-less request becomes an OIDC request.

That default is a choice, not vendor convention. OIDC Core §3.1.2.1 makes `scope` REQUIRED and says it MUST contain `openid`, leaving requests without it unspecified. Hydra applies no default: fosite splits the parameter and drops empty tokens, so an omitted `scope` requests nothing and yields no ID token. Keycloak defaults to the client's default scopes, the model followed here. Rejecting an omitted `scope` with `invalid_scope` stays open if the default proves confusing.

PKCE is required: `code_challenge` and `code_challenge_method=S256`, everything else `invalid_request`, the code RFC 7636 §4.4.1 gives for both a missing challenge and an unsupported transform. `plain` is refused because §4.2 says it SHOULD NOT be used when S256 is possible, RFC 9700 requires PKCE for public clients, and the OAuth 2.1 draft drops `plain`. An omitted method defaults to `plain` (§4.3) and gets the same answer.

The challenge is decoded with `base64.RawURLEncoding` and must be 32 bytes: §4.2 and Appendix A define it as unpadded base64url of a SHA-256 digest, always 43 characters, and the first version used the padded `URLEncoding`, which rejected every valid challenge, caught by the Appendix B vector. The validated string is what gets stored, so `/token` can compare strings as §4.6 writes it.

Decided 2026-11-27, to merge the branch before the flow is complete: a request that passes every check is answered with a redirect carrying `temporarily_unavailable` (RFC 6749 §4.1.2.1, a server that cannot currently handle the request) and the `state`, so a real client gets a well-formed error instead of an empty 200. It is a placeholder until consent and the code land.

The handler's logged-in path has no test until then, deliberately: it fans out (consent pending, consent given or refused) and each outcome gets its own row. The `max_age` equality boundary, elapsed time equal to the value, lands with it, since that row's response is whatever the logged-in path returns. The PKCE parser's success path is tested directly with the RFC 7636 Appendix B vector, with the padded form rejected.

`nonce`, `prompt` and `max_age` are OIDC Core §3.1.2.1 parameters and are read only when the resulting scope contains `openid`. In a plain OAuth request they are unrecognized parameters, which RFC 6749 §3.1 says the server MUST ignore, repeats included. Because an omitted `scope` defaults to the client's registered list, a client registered with `openid` makes an OIDC request even without sending `scope`.

`nonce` is parsed like `state`: optional, a repeat is `invalid_request`, and the value will travel on the code into the ID token. `prompt` is a space-separated list: a repeated parameter, or `none` combined with another value, is `invalid_request` (§3.1.2.1 requires an error there but names no code); repeated values are de-duplicated like `scope`; unknown values are ignored, as the same section recommends so new values can be phased in.

`select_account` is a defined value, so the ignore clause does not cover it. §3.1.2.1 says an OP that cannot obtain an account selection MUST return an error, typically `account_selection_required` (§3.1.2.6), and that is the answer: the server keeps one session per browser and has no account choice to offer. Treating it as `login` was the alternative, rejected because the client asked for a choice, not a re-authentication.

`max_age` is a non-negative integer in seconds, anything else `invalid_request`. Presence and value are returned separately because `max_age=0` is valid and, per §3.1.2.1, equivalent to `prompt=login`, and any `max_age` makes `auth_time` REQUIRED in the ID token, which is why the code will carry `auth_time`. The value is returned as a `time.Duration`, which is an `int64` of nanoseconds, so a value above about 292 years is refused as `invalid_request` rather than overflowing silently. Honouring `prompt` and `max_age` is described below.

Decided 2026-12-03, the session check. After parameter validation the handler reads the cookie through the shared helper and calls `Authenticate` only when it is non-empty; a store error is `server_error`, `ErrInvalidSession` means not logged in.

The user needs to log in when there is no session, when `prompt` contains `login`, or when `max_age` is present and the elapsed time since `AuthTime` is greater than it, the wording of §3.1.2.1. The three conditions are computed once, because each later decision depends on the same answer.

`prompt=none` with any of the three true is `login_required` back to the client (§3.1.2.6), since `none` forbids showing a login page. The first draft checked only the missing-session case and would have shown the login page to a `none` request whose `max_age` had lapsed. `none` together with `login` was already rejected at parse time, so that pair never reaches here.

Otherwise the browser is sent to `/login` with a 302 whose single query parameter, `authorize_params`, holds the authorize query string, so `/login` has one value to parse and nothing to validate as a redirect target.

A dead cookie is cleared on the way, with the same `Secure` and `Path=/` attributes as the real one: rfc6265bis §5.7 step 21 makes the user agent ignore a `__Host-` cookie without them, and a deletion is just a `Set-Cookie` in the past. A valid session that merely failed `max_age` keeps its cookie, because `/login` will update that row.

The loop. Carrying the query back verbatim would send `prompt=login` and `max_age=0` to `/authorize` again after the password, with a fresh session that still has those parameters, and the user would never leave the login page. The carried query is therefore filtered: `login` is removed from `prompt`, the parameter deleted when nothing is left, and `max_age` deleted when it is `0`. A positive `max_age` stays, since a fresh `AuthTime` satisfies it.

Filtering `r.URL.Query()` was chosen over rebuilding from parsed values after a rebuild silently dropped `code_challenge_method`, which would have failed every request on the way back.

Stripping `max_age=0` loses the §3.1.2.1 rule that `max_age` makes `auth_time` REQUIRED in the ID token. The answer is §2 of the same spec, where `auth_time` is OPTIONAL otherwise: every ID token will carry `auth_time`, so the requirement holds whether or not the parameter survived.

Stripping grants nothing, since a client that did not want re-authentication would simply not send `prompt=login`, and `auth_time` is read from the session so a user who skips the login page still gets an honest old value. Known limit: a tiny positive `max_age`, such as `1`, still loops when the round trip takes longer than the value.

Tests: the error table gained the store error and three `login_required` rows, including a valid session older than `max_age` against a fixed clock. `TestAuthorizeRedirectToLogin` decodes `authorize_params` from the `Location` header and compares the parsed `url.Values` with `reflect.DeepEqual`, so the assertion is "the login side gets these parameters back" rather than a copy of the handler's escaping.

Rows share a base query through a helper that clones it and applies a modification, so each row states only its difference; the clearing cookie is asserted on the invalid-token row and its absence on the others.

Still to do: `/login` reading `authorize_params`, carrying it through the form and redirecting back after the password; then consent and the authorization code store and the code itself. A plain OAuth request carrying `prompt=login` with no session has no row yet; it should pass the parameters through untouched, since the OIDC parsing is gated on `openid`.

### 2.4 Login session store and cookie

`internal/session` holds the `Session` type and `ErrInvalidSession`; `postgres.SessionStore` sits beside the user and client stores; migration `00008_create_sessions.sql` creates `sessions` with `id`, `token_hash` (unique), `user_id` (foreign key, `ON DELETE CASCADE` so deleting a user ends their sessions), `auth_time`, `expires_at`, `created_at`, `updated_at` and a nullable `deleted_at`. The consumer-side interface, `web.SessionStore`, names the four methods the handlers call.

A session has two identifiers on purpose. `id` is public: it becomes the `sid` claim and appears in logs. The token is the secret the cookie carries, generated with `crypto/rand` and stored only as its SHA-256 hex through the `hashSecret` the client secrets use, now in `postgres.go`. A dumped table hijacks nothing and an ID token leaks no cookie.

The lookup is an equality on the hash through the unique index, so unlike `ClientStore.Authenticate` no constant-time comparison is needed: the token is high-entropy random and nothing is compared in Go.

The store takes `now func() time.Time` like `httpapi` does. `auth_time` is stamped from it and the expiry comparison in `Authenticate` uses it, so a test with a fixed clock controls both; `created_at` and `updated_at` stay database `now()` as bookkeeping nothing computes with. Not found, expired and deleted all return `ErrInvalidSession`, since the handler treats them alike as "not logged in". `Create` panics on an empty user id or a zero expiry, a programmer error documented on the method.

Decided 2026-11-30, re-authentication keeps the session. `sid` exists for logout correlation (Back-Channel Logout §2.4, Front-Channel Logout §3): an RP holding an ID token must still match the live session after `prompt=login` or an expired `max_age`, so a same-user re-authentication updates `auth_time` on the existing row and keeps `id`.

A row never changes its user: a different user, or no valid session, means a fresh row and a fresh cookie. That is what closes session fixation here, since there are no anonymous sessions to upgrade.

Revised 2026-12-01 after a detour through one fat store method that did everything: the policy lives in the `/login` handler and the store offers single guarded statements. `UpdateAuthTimes` sets `auth_time` and `expires_at` by `id`, guarded only by `deleted_at IS NULL`, and maps zero rows to `ErrInvalidSession` so the handler falls back to `Create`. `Delete` is an idempotent soft delete with the same guard, so a repeat never overwrites the first `deleted_at`.

Why those guards and not others. A `user_id` predicate was first argued as an atomicity need, wrongly: a row never changes its user and the handler compares the user it read, so nothing can differ between its read and its write.

The `deleted_at` guard matters because the bcrypt check sits between the cookie read and the write, and a logout in another tab during that window would otherwise hand the user a cookie for a dead session. An `expires_at` guard would only catch a session expiring inside that same window, and such a session is simply extended after a verified password.

The token rotates in `UpdateAuthTimes`, reversing the deferral above: a copy leaked earlier stops working at the next re-authentication and cannot ride a fresh `auth_time` past a `max_age` check. The handler sets the new cookie on a same-user login too. `deleted_at` is a soft delete kept for phase 3 logout and back-channel notification.

Decided 2026-12-02, the cookie. `POST /login` sets `__Host-small_idp_session` with `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain` and a `Max-Age` equal to `SMALLIDP_SESSION_LIFETIME`, so the cookie and the row expire together. The `__Host-` prefix makes the browser enforce the last three (draft-ietf-httpbis-rfc6265bis §4.1.3.2), which is why the name carries it. Whether a `Secure` cookie is stored on plain-http `localhost` is browser-specific and still to be checked in devtools.

The policy is a tagless `switch` in one `Server` method, run after the password check so the window between the cookie read and the write is the bcrypt call and nothing more. Four outcomes: no usable session falls through to `Create`; a database error is a 500; another user's session is deleted first, ignoring the error, since a failing `Delete` means the `Create` fails next anyway; the same user gets `UpdateAuthTimes`, falling through to `Create` only on `ErrInvalidSession`.

Every path ends in the one `Create` call at the bottom of the method. The first draft had five copies of the create-and-500 block because each branch of an `if` chain created its own row; moving the decision into the `switch` and the creation after it removed them.

Handler tests build a server per subtest, because captured variables in a fake shared by parallel subtests are a data race, and record the arguments each fake receives, with the zero value doubling as "not called". Each row pins the cookie value and its five attributes, the status, and that the database error text never reaches the page. One row per store error, and one pinning that a `Delete` error is ignored.

Tests are integration tests with a fixed clock: the create and authenticate round trip compared with `reflect.DeepEqual`, `auth_time` equal to the injected clock, and unknown, expired and deleted tokens all `ErrInvalidSession`. The stored `token_hash` is checked against a SHA-256 hex computed in the test itself, not through the store's function, so the column format is pinned: changing it would silently invalidate every stored client secret and session.

`UpdateAuthTimes` is tested for the two properties it exists for, the same `id` comes back and the old token stops authenticating while the new one works, plus the expired row documenting the in-window extension. `Delete` is tested by read-back: a second delete on a later clock leaves the first `deleted_at` in place, the one assertion that fails if the guard is removed.

Lessons: `database/sql` refuses to scan a NULL into `time.Time`, so a nullable column needs `sql.Null[time.Time]` or a pointer, found by probe before any test ran. `time.Now()` has microsecond resolution on macOS and nanosecond on Linux, while `timestamptz` keeps microseconds, so a round-trip equality on a wall-clock time passes locally and fails in CI; a fixed clock with whole seconds avoids it. A variable named after an imported package hides the package for the rest of the function.

Deciding whether an `UPDATE` matched anything is `ExecContext` plus `RowsAffected`, not `RETURNING` into a discarded scan, and it is only needed when a caller cares.

A `:=` in an `if` init declares a variable scoped over the whole `if` / `else if` / `else` chain, so a late `else` assigns to it, and a forgotten error check there compiles because the condition already read the variable. A tagless `switch` with cases in dependency order replaces an `if` chain on two variables. A bool is tested with `!x`, never `x != true`.

A method call counts as a use, so a `url.Values` that is built with `Add` and never read compiles and lints clean: the first login redirect carried the unfiltered query while thirty lines of filtering ran for nothing. `maps.Clone` is shallow, so a cloned `url.Values` shares its slices with the original; `Set` and `Del` are safe on it, `Add` is not.

### Phase 3 — Lifecycle

Ships the parts that make a provider operable.

- [ ] Refresh tokens (RFC 6749 §6) with rotation and reuse detection (revoke the family on reuse, per RFC 9700 / OAuth 2.0 Security BCP).
- [ ] `POST /revoke` (RFC 7009) and `POST /introspect` (RFC 7662), with client authentication.
- [ ] Signing-key rotation: two keys live in the JWKS with distinct `kid`s, new tokens use the new key, old key retired after the longest token TTL.
- [ ] RS256 support alongside ES256. OIDC Core §15.1 says an OP MUST support RS256 for ID tokens, OIDC Discovery §3 says `id_token_signing_alg_values_supported` MUST include it (the gap left open in phase 2), and most clients in the wild default to it (Auth0, Okta, Entra, Hydra all issue RS256 by default; vendor behaviour, not spec).
  - Serving two algorithms is the same exercise as serving two keys: each JWKS entry carries its own `kid` and `alg`, discovery lists both under `id_token_signing_alg_values_supported`, and the client's registered `id_token_signed_response_alg` (OIDC Dynamic Client Registration §2) selects one.
  - Registration §2 makes RS256 the default when that field is omitted, so from this phase on a client with no explicit algorithm gets RS256, not ES256; the static registry keeps the field required (see phase 2), and if a registration endpoint is ever added an omitted field defaults to RS256 and an unsupported value returns `invalid_client_metadata` (Registration §3.3).
  - RSA-2048 minimum; use PKCS#1 v1.5 as RFC 7518 §3.3 specifies for RS256. **The verifier chooses the algorithm from the key it looks up by `kid`, never from the token's `alg` header**, or algorithm confusion is back.
- [ ] Optional: pairwise subject identifiers (OIDC Core §8, §8.1). Each client, or each group of clients sharing a sector identifier, sees a different `sub` for the same user, so clients cannot correlate users by comparing `sub` values.
  - Needs a per-client `subject_type` (Registration §2), a sector identifier (the host of the registered `redirect_uri`, or of `sector_identifier_uri` when redirect URIs span several hosts, Registration §5), and a derivation that is stable and not reversible, e.g. the §8.1 example `SHA-256(sector_identifier || local_account_id || salt)` with a server-side secret salt.
  - The same `sub` must then appear in the ID token, `/userinfo`, and the logout token. Discovery lists `pairwise` in `subject_types_supported` only once this lands.
- [ ] Back-channel logout (OIDC Back-Channel Logout 1.0): logout token with `sid`, POSTed to registered client `backchannel_logout_uri`s.
- [ ] Admin API for client management: protected routes for client CRUD (create, get, list, update, delete) served by the server itself, and `cmd/clients` rewritten as an HTTP client of that API instead of a database client, so the same tool manages a deployed instance.
  - This is an operator API, not RFC 7591 dynamic registration, which lets clients register themselves; the two solve different problems and the latter is out of scope.
  - Open design points: how the routes are protected (a static admin bearer token from configuration, or the server's own client credentials grant with an `admin` scope, the Keycloak model, versus Hydra, whose admin API is unauthenticated and relies on network isolation); the JSON representation of a client and of `InvalidClientError`; and whether the store gains `List`, `Update` and `Delete` here or earlier.
- [ ] Persist users, codes, and tokens in PostgreSQL, next to the phase 1 clients, so restarts do not wipe state.
- [ ] Structured logging with `log/slog`; request IDs.
- [ ] Tests for rotation, reuse detection, introspection of revoked tokens, key rollover, and a token minted under each algorithm verifying only against its own key. `rsa.GenerateKey` at 2048 bits takes on the order of 100 ms versus microseconds for P-256, so generate the RSA test key once per package (`TestMain` or a checked-in PEM fixture), never per table case.

Go topics: `database/sql` transactions (`BeginTx`, `defer tx.Rollback()`), `log/slog`, goroutines for the logout fan-out with `sync.WaitGroup` and per-request timeouts.

### Phase 4 — Verify against real clients

Proves the server speaks the protocol, not just its own tests.

- [ ] A Go relying party in a separate `cmd/` using `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`: discovery, login, ID-token verification, userinfo. Run it once against an ES256 client and once against an RS256 client. For the ES256 run, set `SupportedSigningAlgs` on the `go-oidc` verifier config explicitly; its default expects RS256 for the same Registration §2 reason and will reject an ES256 token otherwise.
- [ ] oauth2-proxy in front of a static site, configured with this server as its OIDC provider.
- [ ] Optional: run a subset of the OpenID Foundation conformance suite locally and record what passes.
- [ ] README section: what was verified, what is deliberately unsupported (`implicit`, `password`, `plain` PKCE, `HS*` signing, wildcard redirect URIs) and the BCP reasoning.

### Phase 5 — SCIM 2.0 server (optional)

- [ ] `/Users` and `/Groups` per RFC 7643 schemas; `/ServiceProviderConfig`, `/Schemas`, `/ResourceTypes`.
- [ ] RFC 7644 operations: `GET` with `filter` (at least `eq`, `and`, `userName`, `emails.value`), `POST`, `PUT`, `PATCH` with `add`/`replace`/`remove`, `DELETE`; pagination with `startIndex` and `count`.
- [ ] Bearer-token auth using the phase-1 client-credentials tokens.
- [ ] Test against a real provisioning client (an Okta developer tenant or Microsoft Entra), pushing users and groups.

## Things worth being able to explain

Add to this list whenever a phase produces a decision worth explaining.

- Why the authorization code is bound to `redirect_uri` and `code_challenge`, and what attack each binding stops.
- What `at_hash` and `nonce` protect against, and why `nonce` matters with the code flow in OIDC.
- Metadata location for an issuer with a path: OIDC Discovery §4.1 appends the well-known suffix, RFC 8414 §3.1 inserts it between host and path, and vendors differ: Okta serves both documents appended and also the inserted RFC 8414 form, Keycloak-based deployments append both and 404 on the inserted form, and Entra serves only the OIDC document.
- Why an appended `oauth-authorization-server` is outside the spec (RFC 8414 §5 allows appending only as a transition measure for the `openid-configuration` suffix), why clients probe several locations, and why the issuer is compared as an exact string (Auth0's trailing slash).
- RFC 8414 metadata vs OIDC Discovery: which fields each requires (`authorization_endpoint` conditional vs REQUIRED, `jwks_uri` OPTIONAL vs REQUIRED, the OIDC-only `subject_types_supported` and `id_token_signing_alg_values_supported`), why a `client_credentials`-only server can publish the first but not the second, why `grant_types_supported` must be explicit, and the RFC 8414 contradiction between a REQUIRED `response_types_supported` and the §3.2 rule that empty claims MUST be omitted.
- Token endpoint error semantics: `invalid_request` versus `invalid_client` by the text of RFC 6749 §5.2 ("no client authentication included" and "unsupported authentication method" are `invalid_client`; "multiple credentials" is `invalid_request`); when 401 is a MUST (the client used the `Authorization` header) and when a MAY; why RFC 9110 then requires `WWW-Authenticate` and RFC 7617 requires `realm`.
- Token endpoint error details: why `error_description` must not echo request input (§5.2 character set), why a wrong content type is a 400 OAuth error rather than a 415, and where vendors diverge (Hydra answers 400 `invalid_request` for missing credentials, Keycloak answers 415 for a wrong content type).
- `aud` and the `resource` parameter: RFC 9068 §3 makes `aud` name the resource server and makes a default a MUST when `resource` is absent, while RFC 8707 mentions a default only in §2.1 for the authorization request and is silent for the token request; why this server uses the client's registered audiences as that default and as the allowlist for `invalid_target`; `aud` as an array versus a string (RFC 7519 §4.1.3) and which verifier libraries care.
- Basic client authentication: why credentials are form-encoded before base64 (RFC 6749 §2.3.1), what breaks when a client skips that step, and why a `rand.Text()` secret hides the bug.
- Client secrets vs user passwords: why a SHA-256 hash and a constant-time compare are right for a high-entropy generated secret, why bcrypt is right for a password, and what each choice costs on the token endpoint's hot path.
- Key rotation: why two keys must overlap in the JWKS and how long the old one must stay.
- ES256 vs RS256: what each spec says (RFC 7518 §3.1 treats them as Recommended+/Recommended; OIDC Core §15.1 mandates RS256 for OPs), the size and cost trade-offs (ECDSA signs fast and small, RSA verifies fast), the `R || S` vs DER encoding trap, why Go's hedged ECDSA nonces (1.20+) matter historically, and why a verifier must never take `alg` from the token.
- Refresh-token reuse detection: what "revoke the family" means and its false-positive risk on flaky networks.
- Back-channel logout: why it needs server-side state on the client, and why `sid` rather than `sub` is the right scope.
- What the server deliberately does not implement, and the RFC or BCP that recommends against each.

## Learning notes

Dated, free-form. Things that surprised you about Go, mistakes, idioms picked up, spec details that differed from expectation.

- 2026-09-18 — Repo created. Plan written. No code yet.
- 2026-09-28 — Asked why the plan says ES256 rather than RS256. Answer: ES256 was a pragmatic default (fast signing, small keys, instant keygen, and a JWS encoding lesson), not a spec requirement; OIDC Core §15.1 actually mandates RS256 support for OPs. Plan updated: ES256 stays for phase 1, RS256 added to phase 3 next to key rotation, phase 4 exercises both.
- 2026-10-04 — Compared the required metadata in RFC 8414 §2 and OIDC Discovery §3 before writing the handler. A `client_credentials`-only server satisfies the first but not the second, so phase 1 serves only `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration` moves to phase 2. Also added `golangci-lint` (all staticcheck checks, matching gopls) to the pre-commit checks.
- 2026-10-12 — Chose PostgreSQL over SQLite for persistence and pulled it forward from phase 3 into phase 1, starting with the client store, to learn `database/sql` the way it is used in practice: hand-written SQL, no ORM.
  - Driver `pgx` through its `database/sql` adapter; migrations with `goose` rather than `golang-migrate` because goose wraps each migration in a transaction and has no dirty state. `compose.yaml` added for the local instance. CLAUDE.md and the plan's ground rules updated to allow these dependencies.
- 2026-10-26 — Integration tests for `internal/postgres` and the shared `internal/postgres/pgtest` helpers.
  - `t.Context()` is cancelled just before `t.Cleanup` functions run, so a cleanup that talks to the database needs its own `context.Background()` with a timeout. Cleanups run last-registered first, so a pool's `Close` must be registered after the `DROP DATABASE` for the drop to see no live connections.
  - Since Go 1.15 `TestMain` may simply return after `m.Run()` and the wrapper calls `os.Exit`, which lets defers run. `LIKE` treats `_` as a wildcard, `starts_with(datname, $1)` is literal and parameterised. A helper package that imports the package under test forces the tests into `package postgres_test`.
- 2026-10-31 — Client store (`Create`, `Get`, `Authenticate`), the `internal/client` package, `cmd/clients`, and the move of configuration to `internal/config`.
  - `sha256.New().Sum(b)` appends the hash of nothing written to `b`; the one-shot form is `sha256.Sum256`. `errors.Is` compares sentinel values by identity, so two equal-looking `&T{}` pointers never match, and `errors.As`/`AsType` is the tool for error types. Data is a struct with exported fields, not an interface of getters.
  - A function with named results lets a `defer` change what the caller receives, which is how `Close` errors are folded into the result. A `UNIQUE` constraint cannot take an expression, a unique index on `lower(name)` can, and PostgreSQL reports the index name in the error's `constraint_name`.
  - pgx sends a nil slice as `NULL` and scans `{}` as a non-nil empty slice, which `reflect.DeepEqual` distinguishes from nil. A salt adds nothing for a 130-bit random secret. `TestMain` is one per package and shared by every test file in it.
- 2026-11-09 — `POST /token` with `grant_type=client_credentials`, the JWT access token, the §5.2 error responses and the tests; phase 1 is complete.
  - A `Config` struct for the constructor made the tests split into one function per behaviour with three-field rows. Adding a required field to that struct silently made the nil-dependency rows vacuous, because the new check failed first; every table now has a row that asserts success.
  - An interface holding a nil pointer is not nil, and reflection is the only general detector, which idiomatic Go does not use. `:=` inside an `if` creates a new `err` that hides the named result and compiles cleanly when the inner value is used. An untyped constant converts to any named string type, so a named type guards against typed variables, not literals.
  - `ParseForm` reads the query string too, and `r.Form` would have accepted a secret from the URL. `ParseForm` succeeds on `invalid` (a key with no value) and fails on `%zz`, `a=1;b=2` and a body over `MaxBytesReader`.
  - Reading `maps.Keys` back into a list gave five different scope orders in a thousand runs of one request. `slices.DeleteFunc` rewrites the caller's backing array unless cloned first.
  - A test that decodes the producer's structs cannot catch a JSON tag typo, and a test that verifies a token with a `Verify` written by the same hand cannot catch a format bug.
  - Spec: the omitted-`resource` default is a MUST in RFC 9068 §3 and only an authorization-request MAY in RFC 8707 §2.1; `invalid_target` is defined in RFC 8707 §2, not §2.2; `error_description` has a restricted character set; `realm` is REQUIRED in a Basic challenge; `server_error` is an authorization-endpoint code that vendors reuse at the token endpoint.
  - Tutor mistakes that shaped the day: suggesting a debug log for a client error (dropped), describing a seen-set loosely enough to invite `maps.Keys` (fixed), and misplacing the RFC 8707 default in §2.2 (checked against the text).
