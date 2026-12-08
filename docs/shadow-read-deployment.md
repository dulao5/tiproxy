# TiProxy Shadow-Read Deployment Guide (Stock Go TiDB v8.5.8 + tidb-rs)

This guide covers deploying and operating asynchronous shadow reads with topology:

```text
Application / QA Suite  -->  TiProxy  -->  Go TiDB v8.5.8 (primary, authoritative)
                                 \
                                  +----->  tidb-rs (read-only shadow, async compare)
```

The application only ever receives responses from Go TiDB v8.5.8. TiProxy hashes primary responses on the wire, resolves the snapshot read timestamp, and asynchronously forwards `COM_SHADOW_EXEC` envelopes to `tidb-rs` over a bounded drop-not-block queue.

---

## 1. Generate and Distribute the Shared Session-Token Signing Certificate

TiProxy establishes shadow connections using `SHOW SESSION_STATES` on Go TiDB v8.5.8 and authenticates to `tidb-rs` via `tidb_session_token`.

> **Important for stock Go TiDB v8.5.8:** Use an **RSA** or **Ed25519** certificate/key pair. Stock Go TiDB v8.5.8 signs ECDSA session tokens without hashing the JSON payload, which `tidb-rs` rejects unconditionally (`1045`). RSA (2048/4096-bit) and Ed25519 work seamlessly across stock Go TiDB v8.5.8 and `tidb-rs`.

Generate a self-signed RSA certificate pair (valid 1 year):

```bash
mkdir -p /etc/tidb/session-token
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /etc/tidb/session-token/signing-key.pem \
  -out    /etc/tidb/session-token/signing-cert.pem \
  -days 365 \
  -subj "/CN=tidb-session-token"
chmod 600 /etc/tidb/session-token/signing-key.pem
chmod 644 /etc/tidb/session-token/signing-cert.pem
```

Distribute:
- **Go TiDB v8.5.8**: both `signing-cert.pem` AND `signing-key.pem`.
- **`tidb-rs`**: `signing-cert.pem` **only** (no private key needed on read-only nodes).

---

## 2. Go TiDB v8.5.8 Configuration (Primary)

Add the signing certificate and private key to `tidb.toml`:

```toml
[security]
session-token-signing-cert = "/etc/tidb/session-token/signing-cert.pem"
session-token-signing-key  = "/etc/tidb/session-token/signing-key.pem"
```

Verify Go TiDB exposes the cert path via its status port:

```bash
curl -s http://<tidb-go-host>:10080/config | jq '.security["session-token-signing-cert"]'
```

---

## 3. `tidb-rs` Configuration and PD Topology Registration

`tidb-rs` registers itself in PD/etcd under `/topology/tidb/<ip>:<port>/{info,ttl}` with the enforced label `labels: {"role": "read-only"}` by default (`skip-register-to-dashboard = false`). TiProxy's primary pool unconditionally excludes all `role = read-only` (and `/topology/tidb-rs/`) nodes so write traffic can never leak to `tidb-rs`, while TiProxy's shadow observer automatically discovers them.

Configure `tidb-rs.toml`:

```toml
[security]
session-token-signing-cert = "/etc/tidb/session-token/signing-cert.pem"
```

Start `tidb-rs` (`tidb-server`) with shadow execution enabled:

```bash
tidb-server \
  --pd "<pd-endpoints>" \
  --config /etc/tidb/tidb-rs.toml \
  --host 0.0.0.0 \
  -P 27001 \
  --status-port 27080 \
  --new-stack strict \
  --shadow-exec-enabled true \
  --shadow-mismatch-log /var/log/tidb-rs/shadow-mismatches.jsonl \
  --shadow-mismatch-buffer-size 1000 \
  --shadow-schema-wait-timeout 50ms
```

Verify `tidb-rs` is healthy and exposes `/config` for TiProxy's fail-closed shadow health check:

```bash
curl -s http://<tidb-rs-host>:27080/status
curl -s http://<tidb-rs-host>:27080/config | jq '.security["session-token-signing-cert"]'
```

Verify PD topology registration shows `role = read-only`:

```bash
etcdctl --endpoints=<pd-endpoints> get --prefix /topology/tidb/
```

---

## 4. TiProxy Configuration

Add the `[shadow]` section to `tiproxy.toml`:

```toml
[proxy]
addr = "0.0.0.0:6000"
pd-addrs = "<pd-endpoints>"

[api]
addr = "0.0.0.0:3080"

[shadow]
# Start with enabled = false if rolling out gradually, then toggle live via API.
enabled = true

# Phase 1 for stock Go TiDB v8.5.8:
# - "last_query_info": extracts exact snapshot TS from @@tidb_last_query_info
# - "unpinned_fresh": 0 extra Go RTTs (best for pure read-only suites without concurrent writes)
ts-mode = "last_query_info"

# Recommended S3/S4 defaults:
skip-pk-uk-point-get = true    # skip extra RTT after first MaxTS observation on single-table equality lookups
safe-last-stmt-state = true    # skip @@tidb_last_query_info when warning_count > 0 or SQL_CALC_FOUND_ROWS
include-explain = false        # set true to also shadow read-only EXPLAIN statements
sample-rate = 1.0              # [0.0, 1.0]

# Optional static override/supplement when PD discovery is not used:
# backends = ["127.0.0.1:27001"]

# Bounded drop-not-block queue limits:
max-conn-queue-len = 256
max-conn-queue-bytes = 16777216       # 16 MiB per connection
max-total-queue-bytes = 268435456     # 256 MiB process-wide
max-concurrency = 64
exec-timeout = "30s"
token-verify-timeout = "5s"
max-queue-age = "60s"
```

---

## 5. Turning Shadow Reads On and Off Live (No Restart)

Most `[shadow]` fields are `reloadable:"true"` (`max-concurrency` requires a restart, and `max-conn-queue-len` applies to new connections). Toggle shadow reads on or off via TiProxy's admin config API:

```bash
# Turn shadow reads OFF immediately (existing shadow queues drain/stop; primary unaffected):
curl -X PUT http://<tiproxy-host>:3080/api/admin/config/ \
  --data-binary $'[shadow]\nenabled = false\n'

# Turn shadow reads ON (or adjust sample-rate / ts-mode / static backends):
curl -X PUT http://<tiproxy-host>:3080/api/admin/config/ \
  --data-binary $'[shadow]\nenabled = true\nsample-rate = 1.0\nts-mode = "last_query_info"\n'
```

You can also edit `tiproxy.toml` on disk; TiProxy's `ConfigManager` reloads it automatically.

---

## 6. Monitoring Coverage and Mismatches

### TiProxy Coverage Status API

Query live shadow pool health and per-category coverage counters in JSON:

```bash
curl -s http://<tiproxy-host>:3080/api/shadow/status | jq .
```

Key fields in `counters`:
- `shadowed`: read queries hashed and dispatched to `tidb-rs`
- `state_synced`: session state mutations mirrored (`USE`, `SET`, `COM_STMT_PREPARE` / `CLOSE` / `RESET`)
- `pinned`: statements that pinned/dirtied the session (temporary tables, `LOCK TABLES`, advisory locks, `@var :=`)
- `skipped_write`: DML, DDL, locking reads (`FOR UPDATE` / `FOR SHARE`), admin writes
- `skipped_explicit_txn` / `skipped_dirty_txn`: explicit-transaction reads skipped when gated or after an in-txn write
- `skipped_side_effect_func`: queries using `LAST_INSERT_ID()`, `FOUND_ROWS()`, `ROW_COUNT()`, `CONNECTION_ID()`, `@@tidb_*`, etc.
- `skipped_system_table`: `SHOW ...`, `INFORMATION_SCHEMA`, `PERFORMANCE_SCHEMA`, `METRICS_SCHEMA`
- `skipped_preserve_warnings`: queries with `warning_count > 0` skipped to preserve `SHOW WARNINGS`
- `dropped_backpressure`: tasks dropped non-blocking due to `queue_full`, `global_limit`, or `stale_age`
- `dropped_no_backend`: tasks dropped when no healthy redirection-capable `tidb-rs` was available
- `skipped_by_reason` / `dropped_by_reason`: full breakdown by exact reason label

### TiProxy Prometheus Metrics

```bash
curl -s http://<tiproxy-host>:3080/api/metrics/ | grep '^tiproxy_shadow_'
```

- `tiproxy_shadow_requests_total{cmd,action}`
- `tiproxy_shadow_skipped_total{reason}`
- `tiproxy_shadow_dropped_total{reason}`
- `tiproxy_shadow_resync_total{result}`
- `tiproxy_shadow_ts_fetch_duration_seconds`

### `tidb-rs` Verdict Metrics & Mismatch Inspection

```bash
# Verdict distribution (match, match_unpinned, both_error, unsupported, ruled:*, mismatch_*, skipped_*)
curl -s http://<tidb-rs-host>:27080/metrics | grep '^tidbrs_shadow_'

# Recent redacted mismatch records (including replayable read_ts and sample rows)
curl -s 'http://<tidb-rs-host>:27080/shadow/mismatches?limit=100' | jq .
```

### Phase 1 Caveats (`ts-mode = "last_query_info"`)

- **Why `match_unpinned` appears for autocommit PK/UK `Point_Get`s**: Stock Go TiDB v8.5.8 executes autocommit primary-key and unique-key `Point_Get` lookups at `MaxTS` (`math.MaxUint64`, skipping PD TSO allocation). Depending on whether Go takes the general path or the cached `ExecStmt.PointGet` short path, `@@tidb_last_query_info` reports either `start_ts = 18446744073709551615` or `start_ts = 0, for_update_ts = 0`. Because Go itself has no finite snapshot TSO for those autocommit point reads, TiProxy forwards them as unpinned fresh-TS reads (classified by `tidb-rs` as `match_unpinned` rather than `match`), and with `skip-pk-uk-point-get = true` skips redundant `@@tidb_last_query_info` RTTs after the first `MaxTS` observation per template. All non-PointGet queries and **all** reads inside explicit transactions (`BEGIN ... COMMIT`, including PK/UK `Point_Get`s) receive a finite `start_ts` from Go and are pinned (`match`).
- Queries with `warning_count > 0` or `SQL_CALC_FOUND_ROWS` skip `SELECT @@tidb_last_query_info` automatically (`safe-last-stmt-state = true`), preserving `SHOW WARNINGS` / `SHOW ERRORS`, and MySQL `ERR` responses never issue `SELECT @@tidb_last_query_info`.
- Streaming SHA-256 response hashing (`PhysicalFrameTap`) runs synchronously on TiProxy's forwarding path; CPU cost scales with response payload bytes (use `sample-rate` < `1.0` if needed on very high-bandwidth workloads).
- Because TiProxy cannot predict whether a client's *next* statement will inspect `FOUND_ROWS()` (without `SQL_CALC_FOUND_ROWS`), `@@last_plan_from_cache`, `@@last_plan_from_binding`, or `@@tidb_last_query_info`, QA tests asserting those variables immediately after a plain `SELECT` should either be excluded from `last_query_info` mode or run with `ts-mode = "unpinned_fresh"`.
- **Short-lived client connections**: Closing a client connection immediately cancels any in-flight async shadow worker tasks for that connection (recorded as `resync_failed` / `exec_error` if teardown races with attach or trailing `COM_STMT_CLOSE`). Use persistent or pooled connections when verifying shadow coverage, and note that `tidb-rs` registers `tidbrs_shadow_compare_total` Prometheus series lazily after the first completed shadow compare.
