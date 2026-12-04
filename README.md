# small-idp-go

A small OAuth 2.0 / OIDC authorization server in Go, built from the RFCs as a learning project. Not for production use.

## Plan and progress

[`PLAN.md`](PLAN.md) contains the phased checklist, the specs each phase exercises, the Go topics each phase teaches, and the running learning notes. Read it first.

## Local development setup

**Go 1.27** is required. The project is built against the current stable release and uses modern standard-library APIs, so older toolchains are not supported.

The suggested way to manage the Go version is [mise](https://mise.jdx.dev). The repo ships a `mise.toml` that pins Go 1.27 and the [golangci-lint](https://golangci-lint.run) version, so after cloning:

```sh
mise trust     # allow mise to read this repo's mise.toml
mise install   # installs the pinned Go toolchain and golangci-lint
go version     # should report go1.27.x
```

### Editor setup

Integration tests sit behind the `integration` build tag (see [Tests](#tests)). Without that tag the Go tooling treats those files as excluded from the package, so the editor shows no diagnostics or completion in them. `.vscode/settings.json` sets `go.buildTags` to `integration` for Cursor and VS Code with the Go extension; `.golangci.yml` does the same for the linter. For other editors, pass `-tags=integration` to gopls through its `build.buildFlags` setting.

Compile and run the HTTP server locally with:

```sh
go run ./cmd/server # The server listens on :8080 by default
```

Before committing, make sure Go's static checks, linting, formatting and tests pass with:

```sh
go vet ./...                                     # static checks
go vet -tags=integration ./...                   # including the integration test files
golangci-lint run                                # linters, configured in .golangci.yml
go test ./...                                    # unit tests
go test -race ./...                              # with the race detector
go test -race -count=1 -tags=integration ./...   # unit and integration tests, needs the database (see Tests)
gofmt -l .                                       # list unformatted files, empty output means clean
```

## Local infrastructure

The client registry and the user store live in PostgreSQL. `compose.yaml` runs one for local development; it needs [Docker](https://docs.docker.com/get-docker/) with the Compose plugin.

```sh
docker compose up -d --wait # start PostgreSQL in the background and wait until it is healthy
docker compose ps           # check it is running
docker compose down         # stop it, keeping the data
docker compose down -v      # stop it and delete the data volume
```

The database is reachable at:

```
postgres://smallidp:smallidp@localhost:5432/smallidp?sslmode=disable
```

To open a SQL shell inside the container:

```sh
docker compose exec postgres psql -U smallidp -d smallidp
```

The credentials are development defaults and are safe to commit because they only ever apply to this local container.

## Tests

There are two kinds of tests:

- **Unit tests** need nothing but Go. `go test ./...` runs them.
- **Integration tests** need the PostgreSQL instance from [Local infrastructure](#local-infrastructure). Their files start with `//go:build integration`, so `go test ./...` does not compile them; they run only with `-tags=integration`.

Run the integration tests with the database up:

```sh
go test -race -count=1 -tags=integration ./...
```

Details worth knowing:

- The tests connect to the `compose.yaml` database by default, so no configuration is needed locally. `SMALLIDP_TEST_DATABASE_URL` overrides that URL, for example in CI where the database runs on another host. The tests never skip: without a reachable database they fail.
- Each test creates its own database named `smallidp_test_<package>_<random>` and drops it when done, so the development data in `smallidp` is never touched. Databases left behind by a crashed run are dropped the next time the package's tests start.
- `-count=1` disables Go's test result cache. The cache keys on inputs Go can see, which does not include database state, so a cached pass could hide a failure.

## Configuration

The server and the `clients` tool read their configuration from environment variables at startup. Every variable has a default that matches `compose.yaml`, so once the database is running `go run ./cmd/server` works with no further setup. An unset or empty variable falls back to its default. The `clients` tool uses only `SMALLIDP_DATABASE_URL`.

| Variable                         | Default                                                  | Description                                                                                                                                                             |
| -------------------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SMALLIDP_ISSUER`                | `http://localhost:8080`                                  | The issuer identifier: the public URL clients use to reach the server.                                                                                                  |
| `SMALLIDP_ADDR`                  | `:8080`                                                  | The address the HTTP server listens on, in `host:port` form (e.g. `:9000`).                                                                                             |
| `SMALLIDP_DATABASE_URL`          | `postgresql://smallidp:smallidp@localhost:5432/smallidp` | The PostgreSQL connection URL. Pending migrations are applied at startup.                                                                                               |
| `SMALLIDP_ACCESS_TOKEN_LIFETIME` | `5m`                                                     | How long an issued access token is valid, as a Go duration such as `90s`, `5m` or `1h`; must be positive. Sets the `exp` claim and the `expires_in` response parameter. |
| `SMALLIDP_SESSION_LIFETIME`      | `1h`                                                     | How long a login session is valid, as a Go duration such as `30m`, `1h` or `12h`; must be positive. The session cookie expires at the same time.                        |

The issuer and the address are independent. The issuer is what the server says about itself in tokens and metadata; the address is where it binds. Behind a reverse proxy they differ:

```sh
SMALLIDP_ISSUER=https://idp.example.com SMALLIDP_ADDR=127.0.0.1:9000 go run ./cmd/server
```

The issuer is validated at startup and the server exits with an error if it is invalid. It must:

- use the `http` or `https` scheme. RFC 8414 §2 requires `https`; plain `http` is accepted here for local development only.
- include a host.
- have no query string or fragment (RFC 8414 §2).
- have no trailing slash. A path is allowed, e.g. `https://example.com/idp`.

### Issuer with a path

When the issuer has a path, e.g. `https://example.com/idp`, the server expects to run behind a reverse proxy that strips that path prefix before forwarding. The server's own routes always sit at the root (`/jwks`, `/.well-known/oauth-authorization-server`, ...); the path only changes the URLs it advertises. Those are built from the configured issuer, never from the request's `Host` or `X-Forwarded-*` headers.

Two proxy rules cover it:

| Public URL                                                       | Forwarded to the server as                | Why                                                                                               |
| ---------------------------------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `https://example.com/idp/*`                                      | `/*`                                      | The prefix rule. Covers every endpoint and the metadata URL formed by appending to the issuer.    |
| `https://example.com/.well-known/oauth-authorization-server/idp` | `/.well-known/oauth-authorization-server` | The metadata URL as RFC 8414 §3.1 defines it: the well-known segment is inserted before the path. |

The second rule is needed because the RFC 8414 §3.1 location sits at the host root, outside the `/idp` prefix, so the first rule never matches it. Without it, clients that follow the RFC strictly get a 404; clients that append `/.well-known/oauth-authorization-server` to the issuer work with the first rule alone. Appending is vendor behaviour, not what RFC 8414 defines: §5 allows it only as a transition measure for the `openid-configuration` suffix. Observed on 2026-10-04, Okta serves both the appended and the inserted location, and two Keycloak-based deployments (Red Hat SSO, CERN) serve only the appended one.

The proxy must also forward the original `Host` header rather than rewriting it to the upstream address. The browser-facing routes under `/login` reject cross-origin `POST`s with `http.CrossOriginProtection`, which falls back to comparing the `Origin` header with `Host` when a browser sends no `Sec-Fetch-Site` header; a rewritten `Host` would make that fallback refuse legitimate same-origin form posts from such browsers.

## Creating a client

The token endpoint only serves registered clients. `cmd/clients` creates one directly in the database:

```sh
go run ./cmd/clients create \
  -name billing \
  -grant-type client_credentials \
  -audience https://api.example.com \
  -scope read -scope write
```

A client for the authorization code flow registers its redirection URIs, and a public client (a browser or native app that cannot keep a secret, RFC 6749 §2.1) adds `-public`:

```sh
go run ./cmd/clients create \
  -name spa \
  -public \
  -grant-type authorization_code \
  -redirection-uri http://localhost:3000/callback \
  -audience https://api.example.com \
  -scope read
```

`-grant-type`, `-audience`, `-scope` and `-redirection-uri` can be repeated. The tool prints the client ID and, for a confidential client, the secret once; only the SHA-256 hash of the secret is stored, so a lost secret means a new client. A public client has no secret and cannot use `client_credentials` (RFC 6749 §4.4). A client with `authorization_code` needs at least one redirection URI: absolute, `http` or `https`, with a host and no fragment (RFC 6749 §3.1.2); a query component is allowed. Names are unique, compared case-insensitively. The tool connects with `SMALLIDP_DATABASE_URL` and expects the schema to be in place, which the server does at startup.

Exit codes follow the usual convention: 0 on success, 1 when the client was rejected or the database failed, 2 on a usage error. The result goes to stdout, diagnostics go to stderr. `go run ./cmd/clients -h` and `go run ./cmd/clients create -h` print the usage.

This is a local development utility and is deliberately untested. A later phase adds an admin API for managing clients, and the tool will call that API instead of the database, so it can also manage a deployed instance; see [`PLAN.md`](PLAN.md).

## Creating a user

Users are the resource owners who will log in through the browser flow in phase 2. `cmd/users` creates one directly in the database:

```sh
go run ./cmd/users create \
  -email alice@example.com \
  -password 'correct horse battery staple'
```

The tool prints the user ID, which becomes the `sub` claim of ID tokens, and stores only the bcrypt hash of the password. Emails are unique, compared case-insensitively. The email check is deliberately minimal (one `@`, no whitespace) and the password only has to be non-empty and at most 72 bytes, bcrypt's limit.

The tool connects with `SMALLIDP_DATABASE_URL` and expects the schema to be in place, which the server does at startup, so restart the server after pulling a new migration.

The password is taken from a command-line flag, which leaves it in the shell history and visible in `ps` output while the command runs. That is acceptable for a local development utility only. If this tool is ever pointed at a deployed instance, the password must come from stdin or be generated and printed once, like the client secret.

Exit codes and output follow `cmd/clients`: 0 on success, 1 when the user was rejected or the database failed, 2 on a usage error; the result goes to stdout and diagnostics to stderr. `go run ./cmd/users -h` and `go run ./cmd/users create -h` print the usage. Like `cmd/clients`, it is deliberately untested and will become a client of the phase 3 admin API.

## Getting a token

With the server running and a client created, `POST /token` issues an access token for the `client_credentials` grant (RFC 6749 §4.4). The body is `application/x-www-form-urlencoded`. The client authenticates with HTTP Basic (`client_secret_basic`), where the ID and the secret are form-encoded before being joined with `:` and base64-encoded, which `curl -u` does not do, so this form is only exact for IDs and secrets without reserved characters:

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d grant_type=client_credentials \
  -d scope=read \
  http://localhost:8080/token
```

Or with the credentials in the body (`client_secret_post`):

```sh
curl \
  -d grant_type=client_credentials \
  -d client_id="$CLIENT_ID" \
  -d client_secret="$CLIENT_SECRET" \
  http://localhost:8080/token
```

Using both at once is rejected (RFC 6749 §2.3). The response is the RFC 6749 §5.1 shape, with `Cache-Control: no-store`:

```json
{
  "access_token": "eyJhbGciOiJFUzI1NiIsImtpZCI6IkZleHFhS2hzeGY5SnVLRTl4eWlKbUJJbXUxOUF6cExtWWNWVnVSaFVwbWMiLCJ0eXAiOiJhdCtqd3QifQ.eyJpc3MiOiJodHRwOi8vbG9jYWxob3N0OjgwODAiLCJzdWIiOiJDM0g0WFRVRk9HSFFXRkdESFBSVFlFUEszMiIsImF1ZCI6WyJodHRwczovL2FwaS5leGFtcGxlLmNvbSJdLCJleHAiOjE3OTQyNDg1NjUsImlhdCI6MTc5NDI0ODI2NSwianRpIjoiQ1E0RVFDTk1RNDI2NkQ2Q1E3TVpXSEUzWUgiLCJjbGllbnRfaWQiOiJDM0g0WFRVRk9HSFFXRkdESFBSVFlFUEszMiIsInNjb3BlIjoicmVhZCJ9.D1FK2Ns3Uo58tT6zDeX6eZ1dSNQ-6pyTHJIn9IXIUsI9PCL8NHaJ6CCgYApUPIraSPSxZu-hau6wbxWecZJXfg",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "read"
}
```

Optional request parameters:

- `scope`: a space-separated subset of the client's registered scopes (RFC 6749 §3.3). Omitted, the client's registered scopes are granted. Anything outside them is `invalid_scope`. The granted scope is always echoed in the response.
- `resource`: one or more absolute URIs naming the resource servers the token is for (RFC 8707). Each must be among the client's registered audiences, otherwise `invalid_target`. Omitted, every registered audience is used. The values become the token's `aud` claim.

The access token is a JWT per the RFC 9068 profile: header `typ: at+jwt`, `alg: ES256` and the `kid` of the key published at `/jwks`; claims `iss` (the configured issuer), `sub` and `client_id` (both the client ID, since no user is involved), `aud` (always an array), `exp`, `iat`, `jti`, and `scope` when non-empty. `expires_in` and `exp - iat` both equal `SMALLIDP_ACCESS_TOKEN_LIFETIME`. The token above decodes to:

```json
{"alg": "ES256", "kid": "FexqaKhsxf9JuKE9xyiJmBImu19AzpLmYcVVuRhUpmc", "typ": "at+jwt"}
{
  "iss": "http://localhost:8080",
  "sub": "C3H4XTUFOGHQWFGDHPRTYEPK32",
  "aud": ["https://api.example.com"],
  "exp": 1794248565,
  "iat": 1794248265,
  "jti": "CQ4EQCNMQ4266D6CQ7MZWHE3YH",
  "client_id": "C3H4XTUFOGHQWFGDHPRTYEPK32",
  "scope": "read"
}
```

The signing key is generated at startup, so tokens do not survive a restart; key persistence and rotation come in a later phase. The server does not yet verify tokens itself; a resource server validates them against `/jwks` and the metadata at `/.well-known/oauth-authorization-server`.

Errors follow RFC 6749 §5.2: a JSON body with `error` and `error_description`, status 400, except that a failed client authentication answers 401 with a `WWW-Authenticate: Basic` challenge when the credentials came in the `Authorization` header:

```json
{
  "error": "invalid_client",
  "error_description": "invalid client credentials"
}
```

Error codes used: `invalid_request` (wrong content type, body too large, bad form encoding, a repeated parameter, two authentication methods, a `client_id` mismatch between header and body), `invalid_client`, `unsupported_grant_type`, `unauthorized_client` (the client is not allowed this grant), `invalid_scope`, `invalid_target`. Descriptions are fixed strings and never echo request values.

## Authorization code grant (in progress)

The authorization code flow with PKCE (RFC 6749 §4.1, RFC 7636) is being built in phase 2 and does not issue codes yet. Clients can already be registered for `authorization_code`, and the metadata document advertises `authorization_endpoint` and `response_types_supported: ["code"]`, but `POST /token` answers `unsupported_grant_type` for this grant until its branch lands.

`GET /authorize` validates the request today. `client_id` and `redirect_uri` are required, the latter matching a registered URI exactly; errors in either are shown as a plain 400 and never redirected (RFC 6749 §4.1.2.1). Every other error is sent back to the client's redirection URI with `error`, `error_description` and the request's `state`. `response_type` must be `code`, `scope` must be a subset of the client's registered scopes and defaults to all of them when omitted.

PKCE is mandatory: `code_challenge` and `code_challenge_method=S256` are required, and `plain` is rejected with `invalid_request` (RFC 7636 §4.4.1; §4.2 and the OAuth 2.0 Security BCP, RFC 9700, recommend against `plain`).

A request that passes every check is redirected to `/login` when the browser has no valid login session, when `prompt=login` is present, or when `max_age` has lapsed; with `prompt=none` those cases return `error=login_required` instead (OIDC Core §3.1.2.6). A logged-in request is currently answered with `error=temporarily_unavailable` (RFC 6749 §4.1.2.1), a placeholder until consent, the code store and the token branch exist.

When the scope contains `openid`, the OIDC Core §3.1.2.1 parameters `nonce`, `prompt` and `max_age` are validated too; in a plain OAuth request they are unrecognized parameters and ignored (RFC 6749 §3.1). `prompt` is a space-separated list: `none` combined with another value is `invalid_request`, unknown values are ignored, and `max_age` must be a non-negative integer of seconds that fits a Go `time.Duration`, about 292 years. Neither is acted on until the login session exists.

`prompt=select_account` is deliberately unsupported: the server keeps a single session per browser and has no account choice to offer, so it answers `account_selection_required` (OIDC Core §3.1.2.6), the error the spec names for an OP that cannot obtain a selection.
