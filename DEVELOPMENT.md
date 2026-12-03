# Developing ffs

## Prerequisites

- Go 1.27
- `make`, `curl`, `openssl` (for the local signing key)
- Docker with Compose v2, for `make up`

Run `make` to list every target.

## Layout

```
cmd/ffs/            command line (cobra): serve, reload
internal/flags/     config parsing, validation and flag evaluation; no I/O besides reading the file
internal/server/    HTTP layer (gin): handlers, signing, JWKS, CORS, metrics
testdata/signed/    signed responses for client tests
examples/ffs.yaml   example config used by the tests
dev/config/ffs.yaml dummy config for local runs
rfds/               design documents
```

`internal/flags` is pure: evaluation depends only on (config, flag id,
subject, attributes, time), which is what makes replicas agree. Keep I/O and
HTTP concerns out of it.

## Running locally

There are two ways. Both use `dev/config/ffs.yaml` and a signing key in
`dev/keys/ffs.pem`, which is generated on first use and ignored by git.

**As a Go process:**

```sh
make run            # serves on 127.0.0.1:8080; PORT=9000 make run to change
make try            # in another terminal: sample queries, signature headers, metrics
make run-reload     # after editing dev/config/ffs.yaml
```

**In Docker, the way it ships:**

```sh
make up             # builds the image and starts it with compose
make try
make reload         # after editing dev/config/ffs.yaml
make logs
make down
```

The compose targets run `docker compose` through `sudo`; use
`make up SUDO=` if your user can reach the Docker daemon directly.

Compose mounts `dev/config/` and `dev/keys/` read-only. It runs the
container as your user (`FFS_UID`/`FFS_GID`) so the `0600` key stays
readable. The Makefile passes these through `sudo env …`, because `sudo`
drops the caller's environment. Without `make`, set them yourself, e.g.
`sudo env FFS_UID=$(id -u) FFS_GID=$(id -g) docker compose up`, or the
container runs as distroless `nonroot` (65532) and cannot read the key.

ffs does not watch its config. Edits take effect only after a reload
(`make reload` / `make run-reload`) or a restart. A config that fails
validation is rejected, the reload command exits 1 with the errors, and the
last good config keeps serving.

### The dummy config

Each flag in `dev/config/ffs.yaml` shows one behaviour: a plain on flag, a
kill switch, an expired flag, one not started yet, attribute targeting, a
static rollout, a time ramp, and an A/B test inside a fractional rollout.
Its dates are absolute, so they drift over time; move them when a flag no
longer shows what its description says.

Things to try:

```sh
# rollouts and variants need a subject
curl 'localhost:8080/v0/features?id=half_rollout,checkout_ab&subject=user-1'

# targeting
curl 'localhost:8080/v0/features?id=country_gate&attr.country=IN&attr.app_version=4.2.0'
curl 'localhost:8080/v0/features?id=country_gate&attr.country=DE&attr.app_version=4.2.0'

# CORS: allowed origins are localhost:3000 and localhost:5173
curl -i -H 'Origin: http://localhost:3000' 'localhost:8080/v0/features'
```

## Tests

```sh
make test           # all tests
make test-race      # with the race detector
make check          # gofmt, go vet, tests; run before committing
```

- `internal/flags`: validation, evaluation order, rule operators, golden
  bucket values, distribution over 100k subjects, ramp math.
- `internal/server`: response shape, signing and tamper detection, CORS,
  limits, JWKS, metrics, reload, fixtures.
- `cmd/ffs`: integration test that runs `serve` in-process, verifies a
  signed response, reloads good and bad configs through `reload`, and
  checks `/metrics`; plus exit codes.

The tests run the server in the test process and send it SIGUSR1, so don't
mark `cmd/ffs` tests parallel.

### Signed fixtures

`testdata/signed/fixtures.json` holds signed responses (valid, tampered,
expired, unknown key) for client libraries to test against. Regenerate after
changing anything that affects signatures:

```sh
make fixtures
```

`created`, `expires` and the signatures change on every regeneration,
because httpsign signs with the real clock. The fixture key comes from a
public seed and is for tests only.

## Dependencies

Go modules and the Docker base images (pinned by digest) are updated by
Dependabot (`.github/dependabot.yml`). The bucketing hash and the signature
format are contracts with clients; changing either needs an RFD.

## Process

Plan changes as RFDs in `rfds/` before implementing them; see
`.agents/core.md`. Commits that implement an RFD reference it, e.g.
`RFD 1: …`.
