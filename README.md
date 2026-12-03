# ffs

A small, stateless feature-flag service. One Go binary reads one YAML file
and serves an app's flags at `GET /v0/features`. Every response is signed
with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) HTTP Message
Signatures (ed25519), so clients can check the flags came from ffs unchanged.

- On/off flags with start and expiry dates
- Attribute targeting (`eq`, `in`, `not_in`, `semver_gte`, `semver_lt`)
- Progressive rollouts: a static percentage or a linear ramp over time
- A/B tests with weighted variants
- Prometheus metrics, including the current state of each flag

No database, no UI, no write API. The YAML file is the only source of truth.
Every replica gives the same answer for the same (config, request, time).
Design: [RFD 1](rfds/0001-ffs-feature-flag-service.md).

## Quick start

```sh
go build -o ffs ./cmd/ffs
openssl genpkey -algorithm ed25519 -out ffs.pem && chmod 600 ffs.pem
./ffs --config examples/ffs.yaml --signing-key ffs.pem --listen :8080

curl -i 'localhost:8080/v0/features?subject=42&attr.country=IN&attr.app_version=4.2.0'
```

## Commands

```
ffs [serve] --config ffs.yaml --signing-key key.pem [--listen :8080]
            [--public-key old.pub ...] [--pid-file /tmp/ffs.pid]
ffs reload [--pid-file /tmp/ffs.pid] [--timeout 5s]
```

**`serve`** (the default) loads the config and the signing key. If either
is invalid it prints the errors and exits 1. Otherwise it writes its PID to
`--pid-file` and serves. It refuses to start while another live process owns
the PID file. On SIGINT/SIGTERM it shuts down and removes the PID file.

| Flag | Meaning |
|---|---|
| `--config` | YAML config, required |
| `--signing-key` | PEM PKCS#8 ed25519 private key, required. A warning is logged if the file is group/world readable. |
| `--public-key` | extra PEM public key to publish in the JWKS, repeatable (key rotation) |
| `--listen` | listen address, default `:8080` |
| `--pid-file` | default `/tmp/ffs.pid` |

**`reload`** sends SIGUSR1 to the PID in `--pid-file` and waits for the
result. ffs re-reads and validates the config. A valid config is swapped in
atomically; an invalid one is rejected and the last good config stays.
Either way, ffs writes the outcome to `<pid-file>.status`:

```json
{"seq":3,"result":"failure","version":"9f2c4e1a0b7d3c55","error":"features.x.rollout.percentage: 140 is outside 0-100"}
```

`ffs reload` prints the result and exits 0 on success, 1 on a rejected
config, a missing or dead PID, or no answer within `--timeout`. It must run
where it can see the PID file and signal the process, e.g.
`kubectl exec <pod> -c ffs -- /ffs reload`.

ffs does not watch the config file. Changing it has no effect until
`ffs reload` (or a restart).

## Config

```yaml
ffs:
  version: 0                            # required, must be 0
  salt: "app-specific-random-string"    # required, mixed into bucketing hashes
  cache_max_age: 30s                    # default 30s, at least 1s
  cors_origins: ["https://app.example.com"]   # or ["*"]

features:
  use_v2_layout:
    enabled: true                       # required. Kill switch; false always wins.
    rolledout: 2026-11-01T00:00:00Z     # required. Off before this instant.
    description: "New grid layout"
    owner: "web-team"
    expires: 2027-03-01                 # optional. Off from this instant.

  use_palm_reader:
    enabled: true
    rolledout: 2026-12-01T00:00:00Z
    rules:                              # optional. All must match.
      - attr: country
        in: [IN, US]
      - attr: app_version
        semver_gte: 4.2.0
    rollout:                            # optional. Exactly one of:
      percentage: 25                    #   static, 0-100, up to two decimals
      # ramp: { from: 0, to: 100, start: 2026-12-01, end: 2026-12-15 }
    variants:                           # optional. Integer weights summing to 100.
      control: 50
      treatment: 50
```

Timestamps are RFC 3339 or a bare date, which means 00:00:00 UTC.

Loading fails, listing every problem with its YAML path, on: unknown
fields; missing `ffs.version`, `ffs.salt`, `enabled` or `rolledout`; a
`version` other than 0; `cache_max_age` under 1s; `expires` not after
`rolledout`; a rollout with both or neither of `percentage`/`ramp`;
percentages outside 0–100 or with more than two decimals; `ramp.end` not
after `ramp.start`; variant weights that are not integers, are negative, or
don't sum to 100; duplicate variants; rules without `attr`, with zero or
several operators, an unknown operator, or an invalid semver operand.

The config **version** is the first 16 hex characters of the sha256 of the
file bytes.

## Evaluation

For each flag, in order:

1. `enabled: false` → off, reason `off`
2. now < `rolledout` → off, `not_started`
3. `expires` set and now ≥ `expires` → off, `expired`
4. any rule fails → off, `rule_mismatch`
5. rollout below 100% and (no `subject`, or rollout bucket ≥ percentage × 100)
   → off, `rollout_excluded`
6. on, reason `rollout` if the flag has a rollout block, else `on`. With
   variants, a variant is picked.

**Rules.** All rules must match. A missing attribute fails every operator,
`not_in` included. Comparisons are exact and case-sensitive. For semver
operators the attribute gets a `v` prefix if it has none (`4.2.0` →
`v4.2.0`); an invalid version fails the rule. Pre-releases sort before
their release (`4.2.0-beta.1` < `4.2.0`).

**Ramps.** `pct = from + (to - from) × (now - start) / (end - start)`,
clamped to `from` before `start` and `to` after `end`, then floored to
0.01%. Ramps may go down (`to < from`).

**Buckets.** A stable contract; changing it reshuffles every rollout and
A/B test:

```
rollout_bucket = uint64_be(sha256(salt 0x00 flag_id 0x00 subject)[0:8]) % 10000
variant_bucket = uint64_be(sha256(salt 0x00 flag_id 0x00 "variant" 0x00 subject)[0:8]) % 10000
```

A subject is in the rollout when `rollout_bucket < percentage × 100`, so
raising the percentage only adds subjects. Variants take consecutive
ranges of `weight × 100` buckets in the order they are listed. Without a
`subject`, a partial rollout is off and a flag with variants gets the first
listed variant. The two hashes are independent, so the variant split holds
inside any rollout.

## HTTP API

### `GET /v0/features`

| Param | Meaning |
|---|---|
| `id` | Only these flags. Repeatable or comma-separated. Unknown ids are omitted. |
| `subject` | Stable id of the user/device/session for bucketing. Max 256 bytes. |
| `attr.<name>` | Targeting attributes, e.g. `attr.country=IN`. Max 32. |

The query may be at most 4 KiB. Over a limit → `400` with
`{"error": "..."}`.

```json
{
  "version": "eef37b218d17c024",
  "evaluated_at": "2026-12-03T10:00:00Z",
  "features": {
    "new_checkout":    { "enabled": false, "variant": null,        "reason": "not_started" },
    "use_palm_reader": { "enabled": true,  "variant": "treatment", "reason": "rollout" },
    "use_v2_layout":   { "enabled": true,  "variant": null,        "reason": "on" }
  }
}
```

`reason` is for debugging; rely only on `enabled` and `variant`. Features
are in sorted order.

Headers: `Content-Type: application/json`,
`Cache-Control: private, max-age=<cache_max_age>` (errors: `no-store`),
`Content-Digest`, `Signature-Input`, `Signature`. For an origin in
`cors_origins`: `Access-Control-Allow-Origin`, `Vary: Origin` and
`Access-Control-Expose-Headers: Signature, Signature-Input, Content-Digest`.
`OPTIONS` answers CORS preflight for `GET`.

`subject` and attributes come from the client and are untrusted. They steer
targeting and bucketing only; a client can claim any attribute or choose
its own bucket. Never put secrets in flags.

### Other endpoints

| Path | |
|---|---|
| `/.well-known/ffs-keys` | JWKS with the public signing key(s), CORS-enabled |
| `/metrics` | Prometheus metrics |
| `/healthz` | `200 ok` while the process runs. There is no `/readyz`: ffs exits on a bad config at startup, so running means ready. |

## Signatures

```
Content-Digest: sha-256=:<base64 sha256(body)>:
Signature-Input: ffs=("@status" "content-type" "content-digest" "@method";req "@path";req "@query";req);created=1796292000;expires=1796292030;alg="ed25519";keyid="<kid>"
Signature: ffs=:<base64 signature>:
```

- `expires` = `created` + `cache_max_age`.
- `keyid` is the RFC 7638 JWK thumbprint of the public key.
- `@path` and `@query` are the request's path and query as ffs received
  them. **A proxy in front of ffs must forward `/v0/features` and its query
  unchanged**; a rewritten path or re-encoded query fails verification. An
  empty query signs as `?`.
- A request whose query cannot be parsed (e.g. `?subject=%zz`) gets an
  unsigned `400`. Clients never build such queries; verification fails
  closed.

### Verifying a response (clients)

1. Fetch `/.well-known/ffs-keys` and cache it. On an unknown `keyid`,
   refetch once.
2. Parse `Signature-Input` and `Signature` and use the `ffs` label.
3. Require exactly the covered components above, `alg="ed25519"`, and a
   `keyid` present in the JWKS.
4. Require `created - skew <= now < expires + skew` (suggested skew: 60s).
5. Check `Content-Digest` (`sha-256`) against the raw body bytes.
6. Rebuild the RFC 9421 signature base. Take `@method`, `@path` and
   `@query` from **the request the client sent**, not from anything in the
   response. Take `@status`, `content-type` and `content-digest` from the
   response. For the response above, the base is:

   ```
   "@status": 200
   "content-type": application/json
   "content-digest": sha-256=:...:
   "@method";req: GET
   "@path";req: /v0/features
   "@query";req: ?subject=42&attr.country=IN
   "@signature-params": ("@status" "content-type" "content-digest" "@method";req "@path";req "@query";req);created=...;expires=...;alg="ed25519";keyid="..."
   ```

7. Verify the ed25519 signature over the base (in browsers and Node:
   `crypto.subtle.verify("Ed25519", key, sig, base)`).
8. Only then parse the body. On any failure, treat the response as
   untrusted and fall back (usually: all flags off).

[`testdata/signed/fixtures.json`](testdata/signed/fixtures.json) has signed
responses for client tests: valid ones and tampered, expired, not-yet-valid
and wrong-key copies, each with the `now` to verify at and the expected
result. The signing key there is derived from a public seed and is for
tests only.

### Key rotation

1. Generate a new key; publish its public half with `--public-key new.pub`
   and restart. Clients now know both keys.
2. Switch `--signing-key` to the new key, pass the old public key with
   `--public-key old.pub`, restart.
3. After clients' JWKS caches expire (the JWKS is served with
   `max-age=300`), drop the old key.

```sh
openssl genpkey -algorithm ed25519 -out new.pem
openssl pkey -in new.pem -pubout -out new.pub
```

## Metrics

| Metric | Type | Labels |
|---|---|---|
| `ffs_feature_enabled` | gauge | `feature`: the kill switch |
| `ffs_feature_active` | gauge | `feature`: enabled, started and not expired |
| `ffs_feature_rollout_percentage` | gauge | `feature`: current %, ramps included; 100 without a rollout |
| `ffs_feature_expired` | gauge | `feature` |
| `ffs_http_requests_total` | counter | `path` (route, or `other`), `code` |
| `ffs_config_reloads_total` | counter | `result`: `success` / `failure` |
| `ffs_config_info` | gauge | `version` |

Feature gauges are computed at scrape time, so ramps and expiry are always
current and removed flags disappear after a reload. Subjects and attribute
values never appear in labels or logs (access logs omit the query string).

## Docker

```sh
docker build -t ffs .
docker run -p 8080:8080 \
  -v $PWD/examples/ffs.yaml:/etc/ffs/ffs.yaml:ro \
  -v $PWD/ffs.pem:/run/secrets/ffs.pem:ro \
  ffs
docker exec <container> /ffs reload
```

The image is `gcr.io/distroless/static-debian12:nonroot` with the binary at
`/ffs`. The key file must be readable by uid 65532. Base images are pinned
by digest and updated by Dependabot.

In Kubernetes, run ffs as a sidecar and route the app host's
`/v0/features` and `/.well-known/ffs-keys` to it without rewriting the
path. Mount the config from a ConfigMap and the key from a Secret. After
changing the ConfigMap, wait for it to sync, then
`kubectl exec <pod> -c ffs -- /ffs reload`.

## Development

```sh
go test ./...
go test ./internal/server -run TestFixtures -update   # regenerate signed fixtures
```
