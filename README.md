# ffs

ffs (Feature Flag Standard) is a small, stateless feature-flag service. It
runs next to an app, as a sidecar or behind the same host, reads that app's
flags from one YAML file, and serves them over one HTTP endpoint. Browsers,
mobile apps and other services call it directly to decide which features to
turn on.

## Why

- **One source of truth you can review.** Flags live in a YAML file that
  changes through normal code review. There is no database, admin UI or
  write API.
- **Same answer everywhere.** A result depends only on the config, the
  flag, the caller's subject and attributes, and the time. Any number of
  replicas agree, and a user keeps their bucket.
- **Responses clients can trust.** Every response is signed with
  [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) HTTP Message
  Signatures (ed25519). Clients can detect a proxy or CDN that changed the
  flags in transit.
- **Visible state.** Prometheus metrics show which flags are on, how far each
  rollout has gone, and which flags have expired.

## What it does

- On/off flags with a start date and an optional expiry
- Targeting on caller attributes such as country or app version
- Progressive rollouts: a fixed percentage or a ramp over time
- A/B tests with weighted variants
- Signed responses, with public keys published as a JWKS

What it deliberately does not do: store which user got which variant,
analyse experiments, authenticate callers, or offer a UI. Flags are public
data.

## How it fits

```
client ──GET /v0/features?subject=…&attr.country=IN──▶ app host ──proxy──▶ ffs ◀── ffs.yaml
       ◀───────── JSON + Signature headers ──────────                     │
client ──GET /.well-known/ffs-keys (public keys) ───▶                      └──▶ /metrics
```

The proxy must forward the path and query unchanged, because they are part
of what is signed.

| Endpoint | |
|---|---|
| `GET /v0/features` | flags evaluated for the caller (`id`, `subject`, `attr.<name>`) |
| `GET /.well-known/ffs-keys` | public keys for verifying signatures |
| `GET /metrics` | Prometheus metrics |
| `GET /healthz` | liveness |

```sh
ffs serve --config ffs.yaml --signing-key key.pem --listen :8080
ffs reload    # make the running ffs re-read its config and report the result
```

ffs exits on a bad config at startup. A bad config on reload is rejected and
the last good one keeps serving.

## Learn more

- [RFD 1: ffs MVP](rfds/0001-ffs-feature-flag-service.md): the design and
  the full reference: config format and validation, evaluation order,
  the bucketing hash, the API, signing and the client verification steps,
  and metrics.
- [All RFDs](rfds/README.md)
- [DEVELOPMENT.md](DEVELOPMENT.md): running it locally (Go or Docker
  Compose), tests, and fixtures.
- [`examples/ffs.yaml`](examples/ffs.yaml): an example config.
- [`testdata/signed/fixtures.json`](testdata/signed/fixtures.json): signed
  responses for testing a client.
