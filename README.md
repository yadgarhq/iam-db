# iam-db

The `iam` module's **`-db` twin**: the only writer of its store, serving
`IamDbService` over gRPC. It holds no business rules — the boundary is the job.

Decisions in [`yadgarhq/docs`](https://github.com/yadgarhq/docs): D4 (the twin as
connection concentrator), D5 (one call, one transaction), D7 (capabilities, not
SQL dialects), D69 (the probe), D70 (how the protos get here), D72 (personal
data encrypted at rest, blind-indexed for lookup).

## The protos are vendored, not fetched

`proto/` is a **subset** of [`yadgarhq/proto`](https://github.com/yadgarhq/proto),
exported at the tag in `PROTO_VERSION` for the packages in `PROTO_PATHS`. Buf
closes the import graph itself, so listing `yadgar/iamdb/v1` also brings
`yadgar/common/v1`.

```bash
make proto      # refresh from the pin — the only sanctioned way to change proto/
```

CI re-runs that export and **fails on any difference**. Vendoring is normally skew
waiting to happen and is defensible here only because that check exists.

## Boot order is a decision, not wiring

Probe → migrate → serve, and the process does not listen until all three succeed.

A capability gap is a boot failure (D7), and the probe runs before the pool is
declared ready (D69) so a failure is a crash-loop rather than a pod that accepts
traffic and fails queries. Under D68 the second shape is worse than useless: a pod
that starts and then errors is one the autoscaler adds replicas around.

This module requires `transactions` and `row-locking` — **not** vector or
full-text. It is an addressed module (D10); requiring either would make it refuse
to boot on an engine that serves it perfectly well.

## Personal data never crosses this boundary in the clear (D72)

`iam` encrypts and hashes before a request reaches here. This module stores
ciphertext, blind indexes, and argon2id hashes — never a plaintext username,
display name, password, or token. It is the only crate in the fleet with an
`argon2`, `hmac`, or `sha2` dependency, and that is deliberate: password
comparison and blind-index computation happen nowhere else.

## Installing

Install iam-db from the published OCI chart: `helm install iam-db oci://ghcr.io/yadgarhq/charts/iam-db --version <version>`. The release pins that chart to the image digest.

A checkout of `chart/` renders `image.tag: latest`, a moving tag. Use a checkout for development only.

## Rolling back across a migration

An older binary does not boot on a database that a newer binary migrated.
`yadgar-store` reads the highest applied migration at boot. When that number is
above the highest migration the binary carries, the boot stops with
`DatabaseAhead` ("database is at migration N but this binary knows only up to
M"). The pod then restarts and never serves.

So "revert the release" is not a rollback after a release that adds a
migration. For example, `RotateKeyIdentity` adds migration 23, the
`iam_key_rotation` table. A binary from before it knows only up to 22 and does
not boot on a migrated database. To go back, restore the database from the
backup taken before the upgrade, then deploy the older release. Otherwise, fix
forward with a newer release.

## Local development

```bash
podman run -d --name id -e MARIADB_ROOT_PASSWORD=probe -e MARIADB_DATABASE=probe \
  -p 3306:3306 mariadb:11.8
export YADGAR_TEST_DSN='mysql://root:probe@127.0.0.1:3306/probe'
cargo test
```

`protoc` must be on `PATH` — types are generated from the contract, never
hand-written (D16). The `rust-build` base image carries it; on NixOS,
`nix-shell -p protobuf`.

The tests **panic** rather than skip without `YADGAR_TEST_DSN`. A contract suite
that quietly passes with no engine behind it proves nothing, which is the state
this repository's dependency was in before D69.

## Configuration

**EVERY VARIABLE MARKED `required` BELOW HAS NO COMPILED-IN DEFAULT** (ADR-0569).
The binary reads it from the environment alone and refuses to start when it is
absent — naming the knob — rather than inventing a value. It refuses a
set-but-empty value too, with a message of its own, because Helm renders a nulled
chart value as `""` and that is the case an operator actually meets.

The middle column below is therefore **what `chart/templates/deployment.yaml`
renders**, and not a fallback the binary holds. It is written here so a reader
knows what a stock deployment runs with; the chart is the one source, and this
table is a description of it. Change a value in the chart, not here.

| variable                                                        | required? — and what the chart renders                                                        |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER`                   | required — from `database.host` / `.port` / `.name` / `.user`                                 |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `DB_PASSWORD_FILE`                                              | required — `/var/run/secrets/iam-db/password`                                                 | a mounted Secret the operator issued (D58) — never an env var. The value is the `db-password` mount path plus `/password`, and the chart writes both lines next to each other for that reason                                                                                                                                                                                                                                                                                                                                                                                                   |
| `DB_MAX_CONNECTIONS` / `REPLICAS` / `DB_ENGINE_MAX_CONNECTIONS` | required — from `database.maxConnections`, the replica count, `database.engineMaxConnections` | the product is checked at boot and refused if it would exhaust the engine (D4)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `DB_MIGRATION_LOCK_TIMEOUT_SECONDS`                             | required — from `database.migrationLockTimeoutSeconds`                                        | seconds a replica waits for another replica's migration lock; range 1..590 (`chart/values.schema.json`). Absent, empty, not a whole number or below 1 refuses the boot, naming the variable and the chart key (ADR-0569, ADR-0837)                                                                                                                                                                                                                                                                                                                                                              |
| `DB_ACQUIRE_TIMEOUT_SECONDS`                                    | required — from `database.acquireTimeoutSeconds`                                              | seconds the pool waits for a free connection; range 1..13, kept below the caller's 14s request timeout (ADR-1006). Absent, empty or not a whole number refuses the boot, naming the variable and the chart key (ADR-0569, ADR-0837)                                                                                                                                                                                                                                                                                                                                                             |
| `DB_IDLE_TIMEOUT_SECONDS`                                       | required — from `database.idleTimeoutSeconds`                                                 | seconds an idle connection is kept before the pool closes it; minimum 1 (`chart/values.schema.json`). Absent, empty or not a whole number refuses the boot, naming the variable and the chart key (ADR-0569, ADR-0837)                                                                                                                                                                                                                                                                                                                                                                          |
| `DB_MAX_LIFETIME_SECONDS`                                       | required — from `database.maxLifetimeSeconds`                                                 | seconds before the pool retires a connection however busy it is; minimum 1 (`chart/values.schema.json`). Absent, empty or not a whole number refuses the boot, naming the variable and the chart key (ADR-0569, ADR-0837)                                                                                                                                                                                                                                                                                                                                                                       |
| `DB_ENGINE_OPERATOR_RESERVE`                                    | required — from `database.engineOperatorReserve`                                              | connections kept back for an operator in the headroom check of D4; minimum 1, and `store` refuses zero at boot (ADR-0849). Absent, empty or not a whole number refuses the boot, naming the variable and the chart key (ADR-0569, ADR-0837)                                                                                                                                                                                                                                                                                                                                                     |
| `DB_SSL_MODE`                                                   | required — from `database.sslMode`                                                            | how TLS is negotiated to the engine, for BOTH D7's boot probe and the serving pool: `disabled`, `preferred`, `required`, `verify_identity`. An unrecognised value refuses the boot, and so does a `DB_REQUIRE_TLS` left over from before this key replaced it. `verify_ca` still PARSES — the refusal above lists it — but no connection can be built with it: it named a check sqlx does not perform, so `store` refuses it at boot and the process exits naming `verify_identity`                                                                                                             |
| `DB_SSL_CA_FILE`                                                | optional — rendered only when `database.sslCaSecret` names a Secret                           | the certificate authority `verify_identity` checks the engine's certificate against. Unset means sqlx's own trust store — the PUBLIC web roots, which sign no operator-issued, RDS or Aurora certificate — so `verify_identity` against a privately-signed engine is refused without this. Setting it WIDENS the trust set rather than replacing it: sqlx seeds the public roots first and appends this file, which is why a CA alone never made `verify_ca` safe. Inert under the three non-verifying modes                                                                                    |
| `LISTEN`                                                        | required — `0.0.0.0:50051`, matching the chart's `containerPort`                              |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `LISTEN_TLS_ENABLED`                                            | required — from `tls.enabled`, rendered unconditionally with no chart default (ADR-0845)      | serve gRPC over TLS: exactly `1` (TLS) or `0` (cleartext). Absent, empty or anything else refuses the boot, naming the variable and `tls.enabled`                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `LISTEN_TLS_CERT_FILE` / `LISTEN_TLS_KEY_FILE`                  | optional — rendered only when `tls.enabled`                                                   | the PEM certificate this service presents, and its private key. Both are required when `LISTEN_TLS_ENABLED` is `1`; a missing or unreadable file, or a key that does not match the certificate, refuses the boot naming the file                                                                                                                                                                                                                                                                                                                                                                |
| `LISTEN_TLS_CLIENT_AUTH`                                        | required — from `tls.clientAuth`, rendered unconditionally with no chart default (ADR-0854)   | whether this listener verifies its CALLER's certificate: exactly `off`, `optional` (verify a presented certificate, admit a caller presenting none) or `required`. Read whether or not TLS is on; absent or anything else refuses the boot, naming the variable and `tls.clientAuth`. `optional` or `required` with `LISTEN_TLS_ENABLED=0` refuses too. Every RPC admits only the client leaf named `iam-caller` (ADR-0972), so `off`, or `optional` with no certificate presented, boots but refuses every RPC with `PERMISSION_DENIED` and counts `yadgar_iamdb_caller_refused_total{caller}` |
| `LISTEN_MAX_CONCURRENT_STREAMS`                                 | required — from `server.limits.maxConcurrentStreams`, default 256 (ADR-1006)                  | the most concurrent HTTP/2 streams one connection may open. Whole number in 1..=10000; absent, empty or outside the range refuses the boot, naming the variable and `server.limits.maxConcurrentStreams`. No default in the binary (ADR-0569)                                                                                                                                                                                                                                                                                                                                                   |
| `LISTEN_KEEPALIVE_INTERVAL_SECS`                                | required — from `server.limits.keepaliveIntervalSeconds`, default 30 (ADR-1006)               | how often an idle connection is PINGed. Whole number in 1..=3600; absent, empty or outside the range refuses the boot, naming the variable and `server.limits.keepaliveIntervalSeconds`. No default in the binary (ADR-0569)                                                                                                                                                                                                                                                                                                                                                                    |
| `LISTEN_KEEPALIVE_TIMEOUT_SECS`                                 | required — from `server.limits.keepaliveTimeoutSeconds`, default 10 (ADR-1006)                | how long a PING may go unanswered before the connection is closed. Whole number in 1..=600, and below the interval; absent, empty or outside the range refuses the boot, naming the variable and `server.limits.keepaliveTimeoutSeconds`. No default in the binary (ADR-0569)                                                                                                                                                                                                                                                                                                                   |
| `LISTEN_MAX_HEADER_LIST_BYTES`                                  | required — from `server.limits.maxHeaderListBytes`, default 16384 (ADR-1006)                  | the largest HTTP/2 header list, in bytes, a request may carry. Whole number in 1024..=1048576; absent, empty or outside the range refuses the boot, naming the variable and `server.limits.maxHeaderListBytes`. No default in the binary (ADR-0569)                                                                                                                                                                                                                                                                                                                                             |
| `LISTEN_MAX_CONNECTION_AGE_SECS`                                | required — from `server.limits.maxConnectionAgeSeconds`, default 1800 (ADR-1006)              | how long a connection lives before the server sends GOAWAY, in seconds. Whole number in 1..=86400; absent, empty or outside the range refuses the boot from yadgar-lifecycle v0.4.0 on (older releases ignore the variable), naming the variable and `server.limits.maxConnectionAgeSeconds`. No default in the binary (ADR-0569)                                                                                                                                                                                                                                                               |
| `LISTEN_TLS_CLIENT_CA_FILE`                                     | optional — rendered only when `tls.enabled` and `tls.clientCaSecret` names a Secret           | the authority a caller's certificate is verified against. Required by `optional` and `required`; an unreadable file, or one holding no certificate, refuses the boot naming the file. Ignored, with a warning, under `off`                                                                                                                                                                                                                                                                                                                                                                      |
| `METRICS_LISTEN`                                                | required — `0.0.0.0:9090`                                                                     |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |

## The Service is headless, deliberately

A normal Service balances at L4, and a gRPC client holds one long-lived HTTP/2
connection — so it would pin to a single pod and leave the rest idle.
`clusterIP: None` publishes every pod address and the client balances across them
(D23).
