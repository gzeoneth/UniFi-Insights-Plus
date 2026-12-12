# Collection and query performance

Log Stream requests rows without an exact count by default. A filter matching millions of records no longer needs to count all of them before showing its first page. Use **Count events** when you need an exact total. Counting pauses automatic refresh. A retry keeps the original cursor and count request. Changing filters or refreshing starts a new query. An unknown total is shown as unknown, not zero.

Choose 50, 100, 200, 500 or 1,000 rows per page. The default remains 50; larger pages require more transfer and browser rendering work. Changing page size starts a new traversal. API and MCP requests also accept up to 1,000 rows per page.

Timestamp sorting uses a cursor containing the last timestamp and row ID. The ID makes equal timestamps deterministic. Each traversal fixes its time window so moving to the next page does not slide a relative time filter forward. Refresh to start a new traversal and see newer records. Other sorts retain offset pagination. Cursor traversal is not a database snapshot: retention, backfill or edits can still change the records between requests.

Pausing Log Stream stops its automatic row requests. Hidden tabs also suspend polling and abort obsolete requests. Refreshes run serially, with the next scheduled after the current request finishes. Changing filters cancels or discards obsolete browser responses. The API attempts to cancel an active read after a GET client disconnects and discards the affected database connection. Cancellation is best effort; database statement timeouts remain in place.

API and MCP callers retain exact counts and offset pagination by default. Opt into `count_mode=none` and `pagination=cursor` for timestamp browsing. Use `next_cursor` to advance and `page_cursor` to repeat or count the current page, keeping the original filters. `total`, `pages` and `view_counts` are null when counts are skipped. `timings.query_ms` measures page-query work. `timings.count_ms` measures the optional count. The first cursor boundary is part of the count when one was requested and part of the page query otherwise. Neither includes HTTP transit or serialization.

## Dashboard refresh in .19

The Dashboard now uses three requests for a full uncached refresh. Overview and Charts arrive together, followed by Security and Tables. The browser caches the traffic pair together, verifies the cutoff and bucket total, and keeps the last consistent pair for the same filters if a refresh fails. A retry refreshes both. Security and rankings can reflect later commits. Security continues to ignore traffic exclusions.

`GET /api/stats/overview?time_range=1h&include_charts=true&bounds=true` adds a nested `charts` object with the same fields as the standalone charts endpoint. The paired response uses one cutoff and one read-only PostgreSQL snapshot even when analytics are disabled or a filter requires raw messages. Eligible requests reuse the same incremental counts for both outputs. Raw queries normally group visible and hidden events in one scan and evaluate exclusions once. If the result exceeds 8,192 groups, the API falls back to separate exact aggregates in the same snapshot. Metrics wait for the chart data. The standalone routes and the legacy combined endpoint keep their existing defaults and resolutions. Ship the UI and API together.

See [validation and timings](fork-validation.md#collector-freshness-372-gzeon19) for local results.

## Investigating events in .17

Use the search icon or Ctrl+K (⌘K on Mac) to open Quick actions. Type an IPv4 or IPv6 address or CIDR prefix to search both endpoints. Press / outside an editor to focus the raw message search. Opening the menu does not issue a data request.

- Select a Dashboard metric or breakdown to open matching logs. The overview's server cutoff stays fixed, so newer arrivals can join the results. Ranking shortcuts use the selected relative window. The current exclusion profile remains active.
- Select a chart bar, or use the arrow keys and Enter. Inspect all events or a specific firewall action. The first interval respects the cutoff. Calendar boundaries use the database time zone, including daylight saving changes. The inclusive log query ends one microsecond before the next interval. Completed windows wait for manual refresh.
- Pin two to four rows and choose **Compare**. One batch request retrieves the events when comparison opens. Changes are relative to the first pin. A missing or replaced event is flagged. Leaving Log Stream clears pins.
- In Operations → Performance, inspect the last 60 eligible requests in this tab. Browser time ends at the response headers. SQL includes query execution and row retrieval. Check pool wait and admission separately. The reported stages overlap and should not be added together. No URL, filter value, payload or response body goes into this list. The panel generates no benchmark traffic.
- The header uses a compact health response every 30 seconds while visible. Operations and Settings request the detailed health report every minute. The collection monitor has its own cadence. The public health route still defaults to the full response. Release notes open locally and fetch upstream history only on request.

## Database startup and shutdown in .17

The fork Compose template gives Supervisor up to seven minutes to stop the service. PostgreSQL stops last and has up to five minutes for a clean fast shutdown after client processes stop. Check corresponding timeouts in external service managers. A health probe that succeeds during the ten-minute startup grace period reports readiness immediately.

After an unclean stop, [PostgreSQL can sync data files before recovery](https://www.postgresql.org/docs/16/runtime-config-error-handling.html). Check whether elapsed time and files advance. Avoid restarting a server making progress. The API and receiver wait with increasing delays up to ten seconds on recognized English startup or recovery responses. Other failures retain the finite retry budget. If progress stops, inspect database messages, disk space, storage health and available memory. Readiness still requires the API to reach PostgreSQL. Check fresh parsed events independently after startup. UDP traffic sent while collection is down may be lost.

## Database reads in .16

The initial cursor page and the global event ID limit share one database statement when counts are skipped. An exact count can return the limit from its own snapshot. Each page resolves the latest inventory records once per distinct address. Equal recency values use the same label ordering in the page, event details and Flow View.

Flow graphs aggregate normalized native addresses and ports before converting them to display strings. A host's summary and both peer lists share one scan. The port list uses the same database snapshot. Pair exports count service frequencies before choosing each pair's most frequent label.

When [Dashboard analytics](dashboard-analytics.md#incremental-aggregates-in-16) covers the range, compatible broad counts, aggregations, exclusion previews, Flow and IP pair requests can read the smaller event table. Exact IP lookups, unsupported predicates, event details and unprepared ranges still use raw logs. The analytics switch defaults to off. See [measurements](fork-validation.md#database-performance-372-gzeon16) for initial and repeat costs.

## Console behavior in .15

Log Stream requests `projection=table` on `GET /api/logs`. The default response remains full. Open an event for its complete record and raw message. Use the next and previous controls or the left and right arrows to switch records. Press Escape to close. If retention removes a record before you open it, the detail request can fail while the list is still visible.

The table renders a window of rows with a buffer. Browser Find can only search mounted rows. Use the IP, raw-log or condition filters to search the entire time range. Press Enter to apply a text edit immediately. Custom dates use local time and include the final selected minute.

**System** opens API and collector information. The collection warning opens **Operations → Health** directly. **Rule usage** and **Retention** load on demand. Use **Exclusions** in the header to manage profiles. When the embedding extension signals that its tab is hidden, periodic reads pause until both the frame and browser tab are visible.

The Dashboard displays the oldest response time across its loaded sections. Refresh bypasses the browser traffic cache. The server still validates any reusable aggregates against its current database snapshot. The one-hour chart uses five-minute buckets and the six-hour chart uses fifteen-minute buckets. The combined stats endpoint retains its original resolution. The Security summary uses its own scope regardless of exclusions.

The production build emits gzip variants for larger JavaScript and CSS files. Hashed assets have a one-year immutable cache lifetime. The HTML entry point revalidates on each visit. Run `npm run build && node check-build.mjs` from `ui` to verify the variants and the 135 KiB initial JS and CSS transfer budget. See the [measurements and limitations](fork-validation.md#console-performance-and-usability-372-gzeon15).

## Optional Dashboard analytics

Version `.13` can maintain a narrow, transactionally synchronized event table for the Overview, Tables and Charts Dashboard reads, including the combined stats API and MCP call. It omits raw message payloads and uses two indexes. Enable it explicitly with `DASHBOARD_ANALYTICS_ENABLED=true`; see [setup, coverage and rollback](dashboard-analytics.md). Unprepared history and profiles requiring omitted fields use ordinary raw queries. Operations and Security keep their existing query paths.

Authenticated responses report SQL and fetch stages in `Server-Timing`. In .16, `stats_validation` measures the interval check. A combined request can count both Overview and Charts in `stats_overview`, so `stats_charts` can be absent. The three ranking stages remain separate. Time a new window and a repeat with the same filters, then compare both with the browser's full request duration. Timings overlap.

Version `.14` adds `DASHBOARD_ANALYTICS_BACKFILL_ENABLED=false` to pause older-history copying while preserving capture, covered analytics reads and the saved cursor. See [the separate copy control](dashboard-analytics.md#pause-older-history-preparation). It defaults to true and does not tune database memory or storage.

## Address filters

Complete addresses use PostgreSQL's native IP equality, and CIDRs use subnet containment. For example, `203.0.113.7` matches that address and `203.0.113.0/24` matches that subnet. Both IPv4 and IPv6 are supported. Use `contains:203.0.113.` for an explicit partial text search; incomplete legacy address searches remain supported. Text searches can require more work than exact addresses or CIDRs.

Exclusions retain records whose excluded field is missing. Use the separate missing/present operators when you need different behavior. View exclusions still retain raw data and do not change the independent Security view.

Source and destination port parameters accept comma-separated values and inclusive ranges, such as `443,8000-8010`. Prefix the whole expression with `!` to exclude it. Invalid expressions return HTTP 400; they no longer silently remove the port condition. This applies to shared log, export and MCP queries.

## Security searches

The parsed-IPS and retained-CEF predicates have matching partial indexes on timestamp and row ID. Explicit NULL checks preserve classification while letting PostgreSQL use column statistics; wrapping a boolean predicate in `COALESCE` had caused poor selectivity estimates and full chronological scans. Security summaries count their separate candidate sets without applying raw CEF text matching to every ordinary event.

Indexes build concurrently in a background worker after UDP intake starts. The worker uses a separate connection, an advisory lock, a five-second lock timeout and a thirty-minute statement timeout. An interrupted invalid index is rebuilt on the next startup. Check the container's index-maintenance messages and the diagnostic script's `indisvalid` values before assuming the new indexes are available. Queries remain correct while an index is absent, but can remain slow. Concurrent builds still consume I/O and memory.

## Browsing and rule investigation

Flow View has the same advanced include/exclude conditions as Log Stream. For example, choose **Either IP / subnet**, **Exclude**, and `192.0.2.10` to remove flows involving that host. Conditions apply before aggregation to the Sankey graph, zone matrix, endpoint table, host details and CSV exports, and follow a flow into Log Stream. Flow saved views retain them; loading an older view clears conditions that it did not contain. Use exact IPs or CIDRs when recorded device labels are incomplete.

Flow panels serialize changes, defer endpoint aggregation until the matching graph query finishes, and reuse identical results for at most 30 seconds. Manual Refresh bypasses the cache. The cache key includes advanced conditions and view exclusions. A changed filter cannot display data from the previous scope as a current result.

Dashboard tiers, Security and Threat Map serialize their own requests across filter changes and stop starting work while the tab is hidden. Each Dashboard shares one queue for the paired Overview and Charts, Security and Tables, including background refreshes. Cache hits can render immediately. Uncached reads run in display order. An aborted active fetch retains its queue slot until the underlying operation settles. Obsolete queued jobs are removed. The API admission limit also bounds expensive reads across panels and clients. Old-scope responses are discarded. Map failures show an error and a Retry button; an unsuccessful new filter cannot leave old-scope points on the map.

Map and chart dependencies load when their panels are opened. Their loading placeholders no longer import those dependencies into the initial bundle.

Rule Usage starts with **Rule totals**. It groups by recorded gateway, rule, description and action, avoiding a separate group for every endpoint/port combination. Switch to **Endpoint details** to inspect those combinations. A rule-name edit is submitted with **Apply rule filter**, rather than querying after every keystroke. The UI skips an extra total-count scan unless **Count matching events** is selected. API defaults remain endpoint grouping and exact counts; opt into `group_by=rule&count_mode=none` for the new behavior.

These aggregations still inspect the selected time window. A top-200 result does not mean only 200 underlying events were read. Start with a short period, especially for broad exclusions or text matching.

## Ingestion

In .18, [write diagnostics and delivery settings](ingest-writes.md) describe compression, the adaptive hold, optional grouping, how to compare measurements and how to downgrade safely.

UDP reception, parsing/staging and database delivery have separate workers. A slow PostgreSQL batch no longer holds up the worker writing new records to the SQLite retry spool. Staging and acknowledgement retain durable SQLite commits, and database commits remain synchronous before spool acknowledgement. Ingest IDs prevent duplicate rows after a retry or crash following a database commit.

Version `.7` uses SQLite WAL with `synchronous=FULL`, batched insert/delete/lookups, and a bounded cache of committed retry payloads. It removes an unused retry-time index: delivery uses FIFO row order instead. WAL reduces journal creation and synchronization overhead while preserving durable admission. The page cache defaults to 16 MiB; the head cache holds at most 512 rows and 1 MiB of serialized payloads, plus Python object overhead. Cached payloads are decoded into independent rows for each delivery attempt.

Version `.8` combines successful spool cleanup with the next admission transaction. This avoids a separate disk sync to delete each batch already committed to PostgreSQL. Up to 1,000 completed IDs and their byte counts stay in RAM; their payloads remain on disk until cleanup. The delivery worker also checks for cleanup after one second and attempts it during shutdown. Storage stalls can delay that cleanup. A crash before cleanup replays the durable copies with the same ingest IDs, which PostgreSQL deduplicates. Retries and invalid-row removals are still persisted immediately. Admission remains FULL-synchronous, and PostgreSQL commits synchronously before successful cleanup can be queued.

Spool `rows` and `bytes` count events still awaiting database delivery. `stored_rows` includes completed copies awaiting cleanup; `ack_pending_rows`, `ack_pending_bytes` and `ack_pending_age_seconds` describe those copies. Completed copies alone do not make query results incomplete. Older snapshots report these new fields as unknown.

Malformed PostgreSQL batches are isolated with transaction-local savepoints. Valid portions commit together once; a failed or ambiguous commit retries the entire batch. This prevents one invalid event from turning a 200-event batch into hundreds of durable commits. Repeated threat-detail backfills also skip rows whose assigned values are unchanged, including provider records with no usage type. These changes retain the existing event indexes and database memory settings. See PostgreSQL's [savepoint semantics](https://www.postgresql.org/docs/current/sql-savepoint.html).

Keep the spool on a local persistent volume. It is **not** an in-memory database. One receiver owns each spool, with one locked connection shared by its workers. Writes and checkpoints use that same connection. Checkpoints run near 4 MiB of WAL; if an external reader pins the WAL, new writes stop at a 16 MiB threshold until it can be checkpointed. One bounded transaction may exceed the threshold. Inspect checkpoint and storage-error metrics if this happens; do not leave a diagnostic read transaction open.

The WAL file is part of the database. For a live backup use SQLite's backup API; for a filesystem copy stop the receiver cleanly first and retain the whole spool directory. Do not copy only `retry.sqlite3` from a running receiver or delete its `-wal` file. See SQLite's [WAL documentation](https://www.sqlite.org/wal.html) and [synchronous settings](https://www.sqlite.org/pragma.html#pragma_synchronous).

The in-memory queue and the current uncommitted batch remain volatile. The disk spool has finite capacity. UDP cannot report packets lost before the receiver sees them, so zero application drops does not establish lossless transport.

| Variable | Default | Purpose |
| --- | --- | --- |
| `INGEST_BATCH_SIZE` | `200` | Maximum records per durable staging batch; capped at 1,000 |
| `INGEST_FLUSH_INTERVAL_SECONDS` | `1.0` | Flush partial staging batches; valid values are bounded to 0.05–5 seconds |
| `INGEST_DELIVERY_BATCH_SIZE` | `1000` | Maximum already-durable records in one PostgreSQL delivery transaction; capped at 1,000 |
| `INGEST_DELIVERY_FLUSH_INTERVAL_SECONDS` | `2.0` | Base hold for partial durable batches, bounded to 0.05–5 seconds |
| `INGEST_ADAPTIVE_DELIVERY` | `true` | Extend the base hold by up to one second after sustained slow commits |
| `INGEST_SPOOL_COMPRESSION` | `true` | Lossless per-record compression of the temporary queue |
| `INGEST_ROLLUP_RULES` | `[]` | Optional grouping of selected repeated UDP permits, with loss of individual messages |
| `INGEST_QUEUE_CAPACITY` | `16384` | Maximum volatile intake messages; up to 128 MiB of UDP payload plus Python overhead at the 8 KiB receive limit |
| `INGEST_SPOOL_MAX_ROWS` | `100000` | Maximum disk-spool records |
| `INGEST_SPOOL_MAX_BYTES` | `67108864` | Maximum disk-spool payload bytes |
| `INGEST_SPOOL_CACHE_KIB` | `16384` | SQLite page-cache target in KiB; capped at 65,536 |
| `INGEST_SPOOL_HEAD_CACHE_BYTES` | `1048576` | Serialized retry-head cache limit; capped at 8 MiB and 512 rows |

Version `.10` separates PostgreSQL delivery from durable staging. Small staged batches may wait up to two seconds to combine with other committed spool rows; full batches and older backlogs become eligible without a coalescing delay. Retry backoff and database latency still apply. The existing one-second admission interval stays unchanged, so this wait does not add uncommitted events in RAM. A crash during coalescing leaves those rows in SQLite for replay. Explicit staging overrides do not set the new delivery limits; set the delivery variables separately when needed.

The configured delivery size is a ceiling. A retryable database failure or a database call lasting at least ten seconds halves the effective size, down to 50 rows (or the configured size if smaller). Four consecutive full, successful calls under two seconds double it toward the ceiling. Partial batches, rejected rows and moderately slow calls reset that recovery streak. Only database-call time affects adaptation; SQLite cleanup time does not. Health exposes `delivery.effective_batch_size` alongside the configured ceiling. This avoids repeatedly retrying the same large batch when storage is slow, but cannot guarantee progress through a persistent database outage.

Larger transactions amortize commit cost but do not remove per-row heap/index writes. Queue and spool capacity absorb a burst; they do not fix sustained intake exceeding delivery. Compare received, staged and inserted rates over a representative busy period before increasing limits. Spool byte limits describe original JSON payloads, not an exact bound on SQLite filesystem usage.

For embedded PostgreSQL, the optional [buffering profile](postgresql.md) increases shared buffers and spreads checkpoints over a larger WAL budget. It applies at controlled startup to existing clusters. It preserves durable commits and is disabled by default. Unchanged JSON configuration writes also retain their existing heap row and modification time; polling timestamps and actual changed values still update. No log indexes or raw fields are removed automatically.

Existing environment overrides still apply after upgrading. An installation explicitly using `INGEST_QUEUE_CAPACITY=4096` will keep that value until changed. The larger default buys time during a finite storage pause; queued packets and uncommitted batches can still be lost if the process exits before staging. It does not make UDP reliable.

Display labels use one batched configuration read cached for ten seconds, bounded to 1 MiB per database instance. Local committed configuration writes invalidate that cache; writes from another process become visible within the TTL. Concurrent readers share a load for the same key. Authorization, filtering policies and event/security query results do not use this cache. Existing metadata endpoint caches now include all arguments in their keys and have entry/byte limits.

When reputation quota is exhausted, confirmed cache misses have a fifteen-second retry delay, bounded to 1,024 addresses. This avoids reading the same missing database record for each repeated packet. Positive in-memory results, renewed quota and explicit manual refresh bypass that delay. A missing reputation score remains unknown; the cooldown does not create a score or bypass the provider's quota.

GeoIP/ASN results use an 8,192-entry cache with a one-hour TTL. Returned values are independent copies. Successful MMDB replacement invalidates the cache; failed or missing replacements preserve working readers. Reload file opening runs on a separate maintenance worker so it does not hold staging or database delivery. The cache avoids repeated MMDB lookups for active peers, but adds bookkeeping for cold addresses. It does not cache event queries or change security filters.

Version `.9` also permits unrelated cold GeoIP lookups to run concurrently. In `.8`, a slow background lookup held a reader lock needed by ingestion. Each lookup now retains its reader pair until it finishes; a short lock protects only the pair/cache selection and reference counts. Reload publishes the new pair immediately and closes the old pair after its readers finish. Further reloads wait for retirement, bounding retained mappings; shutdown queues retirement without waiting for a slow lookup or close. A lookup already in flight can finish using its original pair, but cannot populate the replacement cache. This follows MaxMind's [concurrent-read guidance](https://github.com/maxmind/MaxMind-DB-Reader-python#thread-safety) while preventing close during a read.

## Health

The database-independent `/api/health/ingest` snapshot includes rolling rates, queue/spool age, producer and delivery worker state, batch settings and stage timings. Older snapshots report unavailable new metrics as unknown. Stale snapshots do not claim a current throughput rate. [Feed health](feed-health.md) also tracks packet arrival, parsed firewall messages and stored event time. A quiet sender can trigger a warning even with an empty backlog.

The Collection Health panel polls receiver metrics independently every ten seconds and the database summary every minute. A pending database request cannot hide a completed receiver snapshot or stop its next refresh. Manual refresh still works for the receiver while the database request is pending, without starting another database request.

By default health snapshots use `/dev/shm/unifi-log-insight/receiver-health.json` where shared memory exists, with `/run` as the fallback. Docker provides `/dev/shm` as tmpfs, so two-second health publication does not require persistent-volume writes. The receiver and API run in the same container and use the same path. `INGEST_STATUS_PATH` still overrides the default: remove an old `/run` override or update it to use shared memory. Only these disposable metrics move to RAM; the retry spool stays persistent.

Worker phases include opening, staging, reading and acknowledging the spool, so a partial-batch commit or acknowledgement wait cannot appear idle. Storage metrics separate lock wait, SQL work, commit and checkpoint time. Maximum timings have timestamps, and the last 32 completed operations taking at least one second remain available until restart. The Collection Health panel shows these recent delays separately from current collection status. These timings narrow an investigation; they do not identify a host disk fault by themselves.

Recent queued, batched or currently writing events show **Processing recent events** without an amber warning. Pending counts and completeness metadata remain available. Attention is required when recorded waiting time exceeds the greater of ten seconds or twice the flush interval, when the intake queue reaches 80% of capacity, or when retries, worker/storage failure, stalls or stale/missing health data prevent a healthy assessment.

Current drop rate and cumulative dropped records have different meanings. A rate returning to zero means new loss has stopped during the sampled window; it does not restore missing history. Historical loss stays visible separately from current processing. Failed workers or spool errors require investigation even if the API still answers. The public snapshot contains only allowlisted metrics, never raw events, query text, device names or credentials.

An empty filtered view is not proof that traffic did not occur. Check collection health, time range, view exclusions and gateway logging before using absence as evidence for a firewall change.

## Database checks

Run [query-diagnostics.sql](../scripts/query-diagnostics.sql) through `psql` against the intended database. It uses a read-only transaction with short timeouts and reads catalog statistics: table/index sizes, estimated rows, index validity, maintenance timestamps and connection waits. It does not read event payloads or change the database. The reported statement timeout belongs to that diagnostic session.

Check actual plans on a disposable restored database with representative filters. Compare row retrieval separately from exact counts. Use `EXPLAIN (ANALYZE, BUFFERS)` only when ready to execute the query; it is not a cost-free preview. Measure both warm and cold-cache behavior where practical, along with insert throughput and index size.

Avoid adding an index for every filter. Indexes cost disk space and insert work; a broad text index can be particularly expensive. The earlier pagination work favored native address predicates, cursor paging and optional counts. Earlier releases added small indexes for sparse security candidates, based on measured query plans. Synthetic timings do not establish production capacity or predict a long-retention database.

See [query and index coverage](query-indexes.md) for the field-by-field audit, measured improvements and remaining scan costs.

Memory settings also need measurement. PostgreSQL `work_mem` applies per sort/hash operation and concurrent queries can use several such allocations. Disk capacity is not a reason to increase it or the connection pool. Keep searchable retention separate from optional archives and summaries.

## Release 3.7.2-gzeon.11

MCP reuses bearer authentication already completed for the current HTTP request. A new request still reads current token, owner and role permissions. Token revocation and empty effective permissions remain enforced. The informational token `last_used_at` timestamp is written at most once per minute; enabled audit records are still written per tool call. This reduces database writes without caching authorization across requests or weakening event-ingest durability.

Pi-hole import has one receiver-owned worker and deterministic event identities using the existing ingest-ID uniqueness index. Overlapping polls and retries cannot add the same newly identified event twice or move the cursor backward. Settings reload waits for the old worker to finish before starting another. See [Pi-hole import](pihole-import.md) for DNS enrichment behavior and upgrade limits.

The service-name migration index now has a lifecycle. Background maintenance retains or rebuilds it while the backfill marker is missing, false or malformed. Only a strictly true completion marker allows concurrent retirement. Resetting that marker allows the index to be rebuilt. Startup does not recreate an already retired index for a completed migration. Other event indexes and historical rows remain intact.

These changes target repeated work rather than adding an index for every filter. The diagnostic script now includes changes since ANALYZE and both global analyze settings and table overrides. Inaccurate row estimates should prompt a statistics check and comparable plans before index or memory changes. This release does not automatically run ANALYZE or change autovacuum thresholds.

## Long time ranges: 3.7.2-gzeon.12

Dashboard Overview combines its totals and dimensions in one event scan. Charts combines total and action buckets in one scan. Tables shares narrow grouped scans across related top lists, reducing eight event scans to three. These remain exact queries over the selected window: exclusions, security retention, NULL values and IP masks retain their existing meanings. No event indexes, raw fields or exact counts are removed by this release.

The zone matrix first combines repeated endpoint pairs, then counts pairs and events per zone. This reduces sorting work when many events share endpoints. A window full of distinct pairs can cost slightly more. A totals-only index scan is not a substitute for the matrix's exact endpoint-pair count.

Threat Map computes exact metrics for its top 500 groups, then samples IDs through one forward database cursor in the same read-only snapshot. It retains at most 50 IDs per group and fetches at most 4,096 narrow ID tuples at a time. The cursor closes when all selected groups have their samples. PostgreSQL still performs the matching and ordering; sorts can spill according to `work_mem`. A rare group can require reading far back through the selected window. The previous query accumulated every group's full ID array before slicing it to 50.

Expensive authenticated API and MCP reads share a FIFO admission limit. Defaults allow two active reads and eight waiting requests, with a two-second admission wait. A full or expired queue returns HTTP 503 and `Retry-After: 1`, rather than starting another wide scan. `API_HEAVY_REQUEST_LIMIT` accepts 1–6, `API_HEAVY_WAITING_LIMIT` accepts 0–32, and `API_HEAVY_WAIT_SECONDS` accepts 0–5 seconds. Increase these only after measuring database and storage headroom. The limits apply within one API process; separate workers each have their own limit.

Fresh authentication and permission checks run before admission. Health, individual-event lookups and the first small, unfiltered cursor page remain outside the expensive-read queue. MCP discovery and lightweight tools also stay available. Arbitrary filters, subsequent cursor pages and exact counts do not receive that exception. GET disconnect cancellation applies only to owned handler-read connections; authentication, audit writes, commits and POST/MCP work are not cancelled. A permit is retained until both the request and its database leases finish.

Authenticated responses include numeric `Server-Timing` measurements for authentication, admission, database checkout/setup, connection hold, handler work and instrumented SQL/fetch/commit phases. They contain no SQL, parameters or identities. Timings are nested and must not be added together. `db_hold` is connection lease time, not SQL execution time; `headers` ends when response headers are sent and does not measure the full streamed response. Browser/network delay is outside these server measurements.

Synthetic PostgreSQL 16 comparisons used 500,000 events, exact before/after result checks and alternating warm-cache runs. They are development measurements, not production latency guarantees:

| Workload | Before | After | Limit |
| --- | ---: | ---: | --- |
| Overview | 188 ms | 93 ms | One scan instead of three |
| Overview with exclusions | 898 ms | 287 ms | One scan instead of four |
| Charts | 163 ms | 117 ms | One scan instead of two |
| Tables, repeated dimensions | 727 ms | 347 ms | Three scans instead of eight |
| Tables, many distinct dimensions | 845 ms | 751 ms | More temporary I/O despite less elapsed time |
| Zones, repeated endpoint pairs | 545 ms | 156 ms | No temporary spill in the new plan |
| Zones, every pair distinct | 611 ms | 646 ms | About 6% slower |

An adversarial Overview fixture with a large cross-product of type and direction labels was about 23% slower without exclusions; normal parser dimensions are much smaller. Profiled Overview still improved in that fixture but spilled to temporary storage. These changes reduce repeated work, not the underlying cost of inspecting a large history. They do not raise global `work_mem`, enlarge the pool, install a statistics extension or change autovacuum settings automatically.

Separate end-to-end map tests used the production numeric coordinate types and 1.36 million events. Median latency fell from 2,191 to 1,932 ms with repeated peers and from 2,306 to 2,005 ms with distinct peers. A 1.02-million-event fixture with many small, rare groups cost 1,300 to 1,364 ms, about 5% more. All results matched; the loader retained at most 25,000 IDs and its largest driver fetch was 4,096 narrow tuples. These are warm local comparisons, not a claim that every map filter or storage device improves.

## Upgrade verification

Back up the database and preserve encryption keys before staging an upgrade. Verify new count/cursor behavior and a fresh event through receipt, parsing, durable staging, database insertion and the intended filtered view. Confirm queue/spool ages settle after a burst and drop counters stop increasing. Compare actual filter latency and memory against the previous version before switching production traffic.
