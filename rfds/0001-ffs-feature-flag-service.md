---
authors: debdut <debdut@at16th.com>
state: committed
discussion:
---

# RFD 1: ffs MVP, a stateless feature-flag service

## Summary

Build the smallest useful `ffs`: one Go binary that reads one YAML file and
serves feature flags at `GET /v0/features`. A flag is an on/off switch with
start/expiry dates, optional attribute targeting, an optional percentage or
time-ramped rollout, and optional weighted A/B variants. Responses are signed
with RFC 9421 (ed25519), and this RFD documents how clients verify them.

## Background

We want a flag source with no database, no UI and no write API, where the
YAML file (changed through code review) is the only source of truth and
every replica gives the same answer.
Clients (mostly browsers and apps) call it directly, so responses are signed
to detect tampering in transit.

## Scope

**In:**

- Flag metadata: `enabled`, `rolledout`, `expires`, `description`, `owner`.
- Attribute targeting: `rules` with `eq`, `in`, `not_in`, `semver_gte`,
  `semver_lt`.
- Progressive rollout: static `percentage` or linear `ramp` over time.
- A/B variants with weights.
- Signed responses and a JWKS endpoint.
- The client verification contract, documented here and in the README, with
  signed fixtures for client tests.
- Reload by signal, triggered with `ffs reload`, which waits for the result.
- Minimal metrics: per-flag status and reload results.

**Out (later RFDs if needed):**

| Deferred | Why it can wait |
|---|---|
| File watching | Replaced by `ffs reload` (signal). |
| `ETag` / `If-None-Match` / `304` | `Cache-Control` alone covers caching for now. |
| `/readyz` | ffs exits on a bad config at startup, so live means ready. |
| Per-evaluation counters, latency histogram | Flag status gauges answer "what is on right now". |
| Hot key reload, env-var key | Keys come from files at startup; rotate by restart. |
| `keygen` subcommand | `openssl genpkey -algorithm ed25519` does it. |

## Proposal

### Layout

Go module `github.com/At16th/ffs`, Go 1.27.

```
cmd/ffs/            main: serve and reload subcommands
internal/flags/     config parsing, validation, evaluation, bucketing, rules
internal/server/    HTTP handlers, signing, metrics
testdata/signed/    signed response fixtures for client tests
examples/ffs.yaml
Dockerfile, README.md
```

Dependencies, pinned in `go.mod`/`go.sum` and updated by Dependabot PRs:

| Dependency | Why |
|---|---|
| `gopkg.in/yaml.v3` | `KnownFields(true)` rejects unknown fields; `yaml.Node` keeps variant order |
| `github.com/yaronf/httpsign` v0.6.5 | RFC 9421 signing and verifying, Content-Digest |
| `github.com/prometheus/client_golang` | metrics |
| `golang.org/x/mod/semver` | `semver_gte` / `semver_lt` |

### CLI

```
ffs serve --config ffs.yaml --listen :8080 \
          --signing-key /run/secrets/ffs.pem \
          [--public-key /etc/ffs/old.pub ...] \
          [--pid-file /tmp/ffs.pid]
ffs reload [--pid-file /tmp/ffs.pid] [--timeout 5s]
```

`ffs --config … --listen …` with no subcommand means `serve`, so the command
in the brief still works.

- **Startup:** if the config or key is invalid, print the errors and exit 1.
  Otherwise write the PID to `--pid-file` (default `/tmp/ffs.pid`) and serve.
  If the PID file exists and that process is alive, refuse to start. Remove
  the PID and status files on clean shutdown (SIGINT/SIGTERM).
- **SIGUSR1:** re-read and validate the config. Valid: swap it in with
  `atomic.Pointer`. Invalid: keep the old config. Either way, log it, update
  `ffs_config_reloads_total{result}`, and write the result to the status
  file `<pid-file>.status` (write to a temp file, then rename):

  ```json
  {"seq": 3, "result": "failure", "version": "9f2c…", "error": "features.x.rollout.percentage: 140 is outside 0-100"}
  ```

  `seq` counts reload attempts since startup; `version` is the config in
  use afterwards.
- **`ffs reload`:** read the PID file and the current `seq`, send SIGUSR1,
  then poll the status file every 50 ms until `seq` changes or `--timeout`
  passes. Prints the result. Exit 0 on success, 1 on failure, missing PID
  file, dead process or timeout. It must run in the same PID namespace and
  filesystem as the server (e.g. `kubectl exec` into the sidecar container).

### Config

```yaml
ffs:
  version: 0
  salt: "app-specific-random-string"
  cache_max_age: 30s
  cors_origins: ["https://app.example.com"]

features:
  use_v2_layout:
    enabled: true
    rolledout: 2026-11-01T00:00:00Z
    description: "New grid layout"
    owner: "web-team"
    expires: 2027-03-01

  use_palm_reader:
    enabled: true
    rolledout: 2026-12-01T00:00:00Z
    rules:
      - attr: country
        in: [IN, US]
      - attr: app_version
        semver_gte: 4.2.0
    rollout:
      ramp: { from: 0, to: 100, start: 2026-12-01, end: 2026-12-15 }
    variants:
      control: 50
      treatment: 50
```

Validation fails the load on:

- unknown fields;
- missing `enabled`, `rolledout`, `ffs.version` or `ffs.salt`;
- `ffs.version` other than 0;
- a `rollout` with both or neither of `percentage`/`ramp`;
- any percentage outside 0–100 or with more than two decimals;
- `ramp.end <= ramp.start`;
- variant weights that are negative or don't sum to 100;
- `expires <= rolledout`;
- a rule without `attr`, with zero or several operators, with an unknown
  operator, or with an invalid semver operand.

Errors include the YAML path. Bare dates mean 00:00:00 UTC. Config version =
first 16 hex chars of sha256 of the file bytes.

### Evaluation

Given (config, flag id, subject, attrs, now):

1. `enabled: false` → off, `off`
2. `now < rolledout` → off, `not_started`
3. `now >= expires` → off, `expired`
4. any rule fails → off, `rule_mismatch`
5. rollout below 100% and (no subject, or `bucket >= round(pct*100)`) → off,
   `rollout_excluded`
6. on. `variant` is picked if variants exist. Reason is `rollout` if a
   rollout block exists, else `on`.

Rules are ANDed. A missing attribute fails every operator, `not_in`
included. Comparisons are exact and case-sensitive. Semver: the client value
gets a `v` prefix if it lacks one; an invalid value fails the rule.

Buckets (the README documents this as a stable contract):

```
rollout_bucket = uint64_be(sha256(salt 0x00 flag_id 0x00 subject)[0:8]) % 10000
variant_bucket = uint64_be(sha256(salt 0x00 flag_id 0x00 "variant" 0x00 subject)[0:8]) % 10000
```

A raised percentage only adds buckets, so no one already in drops out.
Variants: walk cumulative `weight*100` in file order. No subject → first
variant.

Ramp: `pct = from + (to - from) * (now - start) / (end - start)`, clamped to
[start, end], floored to 0.01.

### HTTP

`GET /v0/features?id=a,b&subject=…&attr.country=IN`. Unknown ids are
omitted. Limits: query ≤ 4 KiB, `subject` ≤ 256 bytes, ≤ 32 attributes
(else 400). Body as in the brief, features in sorted order.

Response headers: `Content-Type: application/json`,
`Cache-Control: private, max-age=<cache_max_age>`, `Content-Digest`,
`Signature-Input`, `Signature`. For an allowed `Origin`: the CORS allow
header, `Vary: Origin`, and
`Access-Control-Expose-Headers: Signature, Signature-Input, Content-Digest`
(browser JS can't read the signature without it). `OPTIONS` preflight
allows `GET` only.

Other endpoints: `/healthz`, `/metrics`, `/.well-known/ffs-keys`.

### Signing

Using httpsign's `SignResponse` with an ed25519 signer:

```
Signature-Input: ffs=("@status" "content-type" "content-digest" "@method";req "@path";req "@query";req);created=…;expires=…;alg="ed25519";keyid="<kid>"
```

- `expires = created + cache_max_age`, so clients need no own age limit.
- `keyid` = RFC 7638 JWK thumbprint of the public key.
- The JWKS lists the signing key plus every `--public-key`, so rotation is:
  publish the new key's public half, restart, switch `--signing-key`,
  restart, drop the old key later.
- The proxy must forward `/v0/features` and its query unchanged. A
  rewritten path or re-encoded query fails verification. The README says
  so.
- Checked against httpsign v0.6.5 (2026-12-03): signing with
  `"@query";req` works with and without a query string, and per RFC 9421 an
  empty query is the value `?`, so `/v0/features` and `/v0/features?` verify
  against each other. A tampered query fails verification.

### Client verification contract

What a client must do to trust a `/v0/features`
response. The README carries the same steps.

1. Fetch `/.well-known/ffs-keys` (JWKS, `kty: OKP`, `crv: Ed25519`) and
   cache it. On an unknown `keyid`, refetch once.
2. Parse `Signature-Input` and `Signature`; use the `ffs` label.
3. Require exactly the covered components above, `alg="ed25519"`, and a
   `keyid` present in the JWKS.
4. Require `created - skew <= now < expires + skew` (suggested skew 60 s).
5. Check `Content-Digest` (`sha-256`) against the raw body bytes.
6. Rebuild the RFC 9421 signature base. Take `@method`, `@path` and
   `@query` from the request the client sent, not from anything the
   response or a proxy reports. `@status`, `content-type` and
   `content-digest` come from the response.
7. Verify the ed25519 signature over the base with the public key.
8. Only then parse the body. On any failure, treat the response as
   untrusted; the app picks the fallback (usually all flags off).

Browsers can read the needed headers only because of
`Access-Control-Expose-Headers` above.

Fixtures: a Go test signs fixed responses with a fixed test key and a fixed
time and writes them to `testdata/signed/` (request URL, status, headers,
body, JWKS, and tampered copies expected to fail). Clients test
against them. The test key is generated for the fixtures only and is never
a production key.

### Metrics

| Metric | Type | Labels |
|---|---|---|
| `ffs_feature_enabled` | gauge | `feature` |
| `ffs_feature_active` | gauge | `feature` (enabled, started, not expired) |
| `ffs_feature_rollout_percentage` | gauge | `feature` |
| `ffs_feature_expired` | gauge | `feature` |
| `ffs_http_requests_total` | counter | `path` (route or `other`), `code` |
| `ffs_config_reloads_total` | counter | `result` |
| `ffs_config_info` | gauge | `version` |

Feature gauges are computed at scrape time, so ramps and expiry are current
and removed flags disappear. No subject or attribute values in labels or
logs.

## Alternatives considered

- **Full brief in one go** (ETag/304, histograms, file watching). Lost: more
  to review and test before anything runs.
- **fsnotify file watching.** Lost: explicit reloads were chosen; a signal is
  simpler and has no symlink edge cases.
- **`ffs reload` reporting over HTTP (admin endpoint).** Lost: it would add
  an endpoint that must not be public. A status file next to the PID file
  stays local.
- **In-house RFC 9421 in Go.** Lost to httpsign: less code of ours to get
  wrong.
- **An existing flag system** (Unleash, Flagsmith, flagd). Lost: they bring
  storage or UIs and don't sign responses.
- **Do nothing.** Lost: no flag source exists.

## Implementation

Small steps, one commit each (`RFD 1: …`), each reviewable on its own.

1. Module, `internal/flags` config parsing and validation, example YAML.
   Tests: each validation failure, bare dates, variant order.
2. Evaluation, rules and bucketing. Tests: evaluation order, every rule
   operator (including missing attributes and bad semver), golden bucket
   values, 100k-subject distribution within ±1% (rollout and variants),
   rollout growth never drops anyone, ramp math.
3. `internal/server` handler with signing, JWKS and CORS, plus the
   `testdata/signed/` fixtures. Tests: verify with httpsign
   `VerifyResponse`; tampered body, status or query rejected; empty query.
4. `cmd/ffs`: `serve`, PID and status files, SIGUSR1 reload, `reload`
   waiting for the result, metrics. Integration test: start the server on
   `127.0.0.1:0`, call `/v0/features`, verify the signature, reload with a
   valid and then an invalid file and check `ffs reload`'s exit codes, check
   `/metrics`.
5. Dockerfile (`golang:1.27` builder, `gcr.io/distroless/static-debian12:nonroot`,
   pinned by digest) and README (config, API, hash contract, client
   verification contract).
6. **You:** review and merge.

## Security and compliance

- **Tampering in transit:** caught only by clients that follow the
  verification contract. ffs can't enforce that.
- **Replay:** a signed response can be replayed for the same path and query
  until `expires` (default 30 s). Fine for public flags.
- **Signing key:** read from a file at startup, never logged, not in the
  image or the YAML. Startup warns if the file is group/world readable. The
  fixture key in `testdata/` is test-only.
- **PID and status files in `/tmp`:** another local user could plant a PID
  file to get `ffs reload` to signal their process, block startup, or fake
  a status. In the distroless `nonroot` container `/tmp` is private to ffs,
  so the risk is low; on shared hosts, set `--pid-file` to a private
  directory. SIGUSR1 can only trigger a reload.
- **Untrusted input:** `subject` and `attr.*` only steer targeting and
  bucketing, and are size-capped. A client can claim any attribute or
  choose its own bucket; targeting is not access control.
- **Personal data:** `subject` may be a user id and attributes may include
  country. Neither is stored, logged (access logs omit the query) or used in
  metrics. Retention is zero.
- No request auth, by design. Don't put secrets in flags.

## Open questions

None at the moment. Earlier ones are resolved in the text: reload by signal
with a waiting `ffs reload`, exit on a bad startup config, attribute
targeting in scope, fractional percentages, proxy must keep the path,
`expires` on signatures, httpsign for signing (empty query checked).

## References

- RFC 9421, HTTP Message Signatures
- RFC 9530, Digest Fields
- RFC 8037 / RFC 7638, Ed25519 JWKs and thumbprints
- github.com/yaronf/httpsign
- Oxide RFD 1, Requests for Discussion

## Outcome

Implemented on 2026-12-03 as planned, in commits `RFD 1: …`. Differences
from the text above:

- **`cache_max_age` defaults to 30s and must be at least 1s.** Signature
  `expires` is `created + cache_max_age`, and httpsign only adds `expires`
  for a positive whole number of seconds.
- **Malformed queries get an unsigned `400`.** httpsign cannot build
  `@query` from a query it cannot parse (e.g. `?subject=%zz`). All other
  `/v0/features` responses, including other `400`s and `405`, are signed.
  Clients never build such queries, and verification fails closed.
- **Fixtures are one file**, `testdata/signed/fixtures.json`, with the JWKS
  and each case's request, response, `now` and expected result. Their
  `created`/`expires` change when regenerated, because httpsign always signs
  with the real clock.
- **Steps 3 and 4 were split differently.** Metrics landed with the HTTP
  handler in step 3; step 4 is the `ffs` command.
- **Extras not named above:** `.github/dependabot.yml` (Go modules and Docker
  base images, weekly); the JWKS endpoint sends `Cache-Control: public,
  max-age=300`; the CORS preflight answer is cached for 600s.
- **Verified:** `go test -race ./...`; a WebCrypto (Node 24) check that
  rebuilds the signature base by hand and reaches the expected result for
  every fixture; a manual run of the binary with `openssl` keys, `ffs reload`
  (accepted and rejected configs) and `/metrics`.
- **Not verified:** the Docker image was not built (no Docker daemon access
  in the implementation environment). The static build command it uses was
  checked outside Docker.

## Amendments

- **2026-12-03: HTTP routing uses gin.** Following review, `internal/server`
  uses `github.com/gin-gonic/gin` v1.12.0 (release mode, `gin.Recovery`)
  instead of `net/http`'s `ServeMux`. Behaviour is unchanged: same routes,
  signed `405` on `/v0/features`, CORS preflight, and `path` labels from
  gin's matched route (`other` when none matched). Updated by Dependabot
  with the other Go modules.
- **2026-12-03: command line uses cobra.** Following review, `cmd/ffs`
  parses commands and flags with `github.com/spf13/cobra` v1.10.2 instead of
  the standard `flag` package. Commands and flags are unchanged; the root
  command still serves, so `ffs --config … --listen …` works. Exit codes:
  0 success, 1 failure (including an unknown command, rejected by
  `cobra.NoArgs`), 2 bad flags.
  `ffs help [command]` and `--help` come from cobra. Updated by Dependabot
  with the other Go modules.
