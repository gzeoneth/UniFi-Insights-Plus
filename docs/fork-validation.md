# Fork validation

The changes were tested against the upstream v3.7.2 base using synthetic events and disposable local databases. No live collector, gateway or production database was modified for these checks.

## Collector freshness, 3.7.2-gzeon.19

### Dashboard measurements

Two sequential requests for Overview and Charts were compared with [one paired request](performance.md#dashboard-refresh-in-19) on the same .19 image. The isolated AMD64 container had two CPUs, 3 GiB of memory and embedded PostgreSQL 16. Each case used 100,000 synthetic firewall rows spanning 20 hours inside a 24-hour window. Both paths were warmed up, then timed ten times each in alternating order. All reported totals and bucket sums matched the input count.

| Query path | Split elapsed | Paired elapsed | Split SQL | Paired SQL |
| --- | ---: | ---: | ---: | ---: |
| Analytics off, no exclusions | 63.03 ms | 25.59 ms | 55.06 ms | 21.39 ms |
| Raw text exclusion with no matches | 144.10 ms | 59.39 ms | 135.49 ms | 54.83 ms |
| Warm incremental aggregates | 9.69 ms | 4.96 ms | 0.51 ms | 0.25 ms |

Elapsed medians cover authenticated loopback HTTPS through JSON decoding. SQL medians use the instrumented `query` duration from `Server-Timing` summed across requests in each sample. Setup and analytics validation have separate timings. These results exclude browser rendering, rankings, Security and ongoing ingestion. Data distribution and cold storage costs can change the outcome.

The raw query matched the two standalone aggregates for six bucket widths, including mixed actions, NULLs, raw filters, protected events and repeated local hours. Tests forced a fallback with a small group limit, then committed additional events on another connection between reads. Both the paired response and the legacy combined response kept a consistent snapshot with projected data, disabled or missing analytics, and exclusions requiring raw messages. New events appeared at the next refresh.

### Feed and release checks

- A simulated 44-minute silence triggered [feed attention](feed-health.md) while the workers stayed ready. Tests covered startup grace, unrelated senders, old replay, partial commits, rejected rows, clock skew, stale snapshots and recovery.
- Two synthetic UDP senders exercised the packaged app. With a 12-second test timeout, one stayed current while the other stopped. The header summary flagged the silent feed, then cleared on recovery. The maximum completed gap remained visible. Certificate-verified HTTPS, login, filtered event retrieval, CSV export, dashboard boundaries and retention of all twelve grouping-test events across a clean restart passed.
- 1,967 backend tests passed with a disposable PostgreSQL 16 database. The separate embedded profile test passed in the AMD64 image. All 485 UI tests passed. Initial JavaScript and CSS totaled 117,857 gzip bytes. Browser checks used synthetic responses at widths from 320 to 1,440 pixels and covered a silent feed, dashboard refresh, errors and retry.

## Ingestion writes, 3.7.2-gzeon.18

The [write settings and rollback guide](ingest-writes.md) explains scope and recovery. The following local measurements use synthetic inputs.

### Retry queue

The production retry queue staged 10,200 synthetic firewall events per run with SQLite 3.49.1. Each admission held 17 events. Every 34 rows were read back, compared with the source and acknowledged with deferred cleanup. Four runs alternated compression off, on, on and off. All rows matched, all four queues drained and each run used 601 FULL synchronous commits.

| Metric | Compression off | Compression on |
| --- | ---: | ---: |
| Serialized payload bytes | 7,666,809 | 2,386,297 |
| SQLite WAL bytes | 21,024,520 | 13,616,728 |
| Process CPU seconds | 0.195–0.205 | 0.300–0.301 |

The queue saved 68.9% of serialized payload bytes and 35.2% of SQLite journal bytes on this fixture. Journal bytes sum WAL lengths at truncating checkpoints and at the end of the run. Results exclude database page writes, PostgreSQL, filesystem overhead and concurrent workloads. Compression costs CPU. The event mix and storage determine actual savings.

### Release checks

- 1,910 backend tests passed including PostgreSQL 16, schema upgrades, restore, ingestion and replay. The separate embedded profile test passed in the AMD64 image. Checks include mixed queues, a process exit before acknowledgement, damaged payloads, bounded decoding, offline rollback, denied WAL diagnostics and adaptive hold limits.
- 466 UI tests passed. The production build passed its initial asset budget. Browser checks covered light and dark themes at widths of 320, 390, 768, 1,024 and 1,440 pixels with synthetic responses.
- The isolated AMD64 image passed certificate-verified HTTPS, authentication, synthetic UDP delivery, filtered pages, raw details, CSV, dashboard and flow checks. An explicit test allowlist grouped repeated permits while keeping two blocks separate. Counts matched all twelve input events, including after a clean stop and restart.

## Investigation workflows, 3.7.2-gzeon.17

### Database and browser

With one million indexed synthetic events on PostgreSQL 16, the normal health route used two SELECT statements per request, down from six in .16. The compact header and container check used one. Auth status used two, down from six. These are local handler timings from 100 interleaved samples per variant after ten warmups. The setup used an external database, an active administrator, a stored quota and disabled analytics. The figures include connection timeout configuration but exclude HTTP and JSON encoding.

| Route | .16 median / p95 | .17 median / p95 |
| --- | ---: | ---: |
| Health, full | 1.89 / 2.85 ms | 0.86 / 1.45 ms |
| Health, compact | unavailable | 0.59 / 0.95 ms |
| Auth status | 1.82 / 3.49 ms | 0.68 / 1.03 ms |

The compact health response used 1,256 bytes against 5,380 bytes for full diagnostics. Diagnostic work can differ with analytics, storage and provider settings. The console requests the summary at half the previous header frequency.

Headless Chrome loaded production bundles with intercepted synthetic responses. Six alternating trials per version and page size measured first visible rows after two animation frames. At 50 rows the median went from 73.3 to 76.4 ms, and at 1,000 from 82.3 to 84.4 ms. Median filter and tab changes stayed between 31 and 33 ms. These measurements exclude live network and database latency. Initial JS and CSS increased to 117,113 bytes gzipped, within the unchanged 135 KiB budget.

### Release checks

- 1,811 receiver tests passed with PostgreSQL 16, including restore tests. The separate embedded profile test passed in the packaged image. All 456 UI tests passed.
- Synthetic browser checks covered 320, 390, 1,024 and 1,440 pixel widths in dark and light themes. Tested quick IP entry, pinned event comparison, exact chart windows, restoring the dashboard, request timings, shared-browser cleanup and explicit upstream release loading. Operations also passed tablet checks. No unrequested release-history fetch occurred.
- Calendar checks included daylight saving boundaries for daily, weekly and monthly intervals. Simulated startup responses lasting over ten minutes kept retrying without worker exits. Unrelated connection errors exhausted the ordinary retry budget.
- The isolated AMD64 image passed native HTTPS, authenticated requests, HTTP cache policy, compact health, static compression, synthetic UDP ingestion, filtered table and batch detail, CSV, dashboard, flow and aggregate checks after data mutations. A normal container stop recorded a completed PostgreSQL shutdown. The same container restarted with retained data and passed its health check.

## Database performance, 3.7.2-gzeon.16

The baseline was `731a4ad` (.15). All workloads below used synthetic records in disposable PostgreSQL 16 databases. Timings are local measurements. Real hardware, disk activity, update patterns, filter selectivity and database cache state can change both costs and benefits.

### Combined Dashboard

A logged database held 50 million initial events and additional test writes. The older 45 million rows were sparse. Five million recent rows included synthetic payloads and metadata. Only the recent interval had complete Dashboard projection coverage. The raw table had a reduced index set for this fixture. Timed reads ran with four CPUs, 4 GiB of memory, 512 MiB shared buffers, 8 MiB work memory and JIT disabled. Both versions used the same analyzed projection, fixed 24-hour lower bound, configuration and data.

| Combined response | .15 | .16 first request | .16 repeat |
| --- | ---: | ---: | ---: |
| 4,973,727 events | 3,673 ms | 3,546 ms | 166 ms |
| Exact rule-name exclusion, 4,823,916 visible | 4,101 ms | 3,871 ms | 169 ms |

Three paired rounds alternated which version ran first. Each .16 process started with empty application caches and made two repeat requests per profile. The table shows medians. All complete responses matched after JSON key sorting. Measurements include source checks, SQL, driver fetches and handler assembly. Authentication, HTTP and rendering are excluded. PostgreSQL and filesystem caches were not flushed.

An initial implementation sorted approximately 4.8 million events and wrote over 24,000 temporary blocks on the plain Overview and Charts query. Grouping by action before counting and collecting expression statistics eliminated that spill on the measured plan. The planner can still choose another plan, particularly before the first analyze cycle. A new interval or changes to historical groups can require a fresh scan.

During a separate local FastAPI TestClient run, a direct writer committed 1,150 events in batches of 50 at half-second intervals. Following the initial requests, ten 1,000-row log page requests took a median 19 ms and ten combined 24-hour requests took 196 ms. Totals matched chart sums within each response. There was no network or authentication overhead. This measures concurrent database writes, excluding UDP processing and historical copying.

With capture enabled, separate 1,000-row insert and commit trials took median 11.06 ms with interval tracking off and 10.96 ms with tracking on. The corresponding 95th percentiles were 13.72 and 15.19 ms. These short samples (32 and 40 batches) cannot establish production ingestion capacity. The new counters require extra writes.

### Smaller controlled comparisons

| Workload on one million events | .15 | .16 |
| --- | ---: | ---: |
| 1,000-row cursor page, planning and execution | 4.29 ms | 2.42 ms |
| First 50 rows with exact count, local API | 45.27 ms | 17.20 ms |
| First 50 rows with exact count and exclusion, local API | 219.71 ms | 63.49 ms |
| Default graph SQL | 626 ms | 226 ms |
| Busy host SQL | 560 ms | 219 ms |
| Zone matrix SQL | 670 ms | 636 ms |
| IP pair list SQL | 478 ms | 434 ms |
| IP pair export SQL | 1,013 ms | 602 ms |

Log pages used 2,000 synthetic clients and 30 devices. The large page touched 2,820 buffers, down from 7,299. Flow SQL measurements used a separate fixture, four alternating trials with `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)` and result comparisons. They exclude HTTP, rendering and source probes. Export temporary writes increased from 5,723 to 5,948 blocks despite lower elapsed time.

High-cardinality rankings can make the first request more expensive. In a separate memory-backed test with about 70,000 DNS groups and 134,000 address groups, .15 ranked the events in 854 ms. A .16 first fill took 1,041 ms, followed by a 307 ms median across five repeats. Oversized groups take the direct path. See [interval limits and opt-out](dashboard-analytics.md#incremental-aggregates-in-16).

### Release checks

The receiver run passed 1,776 tests, including PostgreSQL upgrade and restore, concurrent snapshots, projection coverage, time zones, ingestion, filter equivalence, high-cardinality rankings and the large map benchmarks. The embedded PostgreSQL startup and rollback check passed separately inside the AMD64 image. All 392 UI tests and the initial asset budget check passed.

The local AMD64 archive passed checksum verification. An isolated instance with native HTTPS, authentication and analytics enabled accepted a synthetic UDP event, served filtered log pages, event details, CSV, Dashboard and Flow responses, and updated previously computed rankings after a late insert, change and delete. No deployment or production speedup is implied.

## Console performance and usability, 3.7.2-gzeon.15

The baseline is `a1042e3` (.14). Both production UI builds used the same local Chrome, screen size, synthetic traffic and intercepted API. Each measurement used six fresh browser contexts per version, alternating their order. Times are medians through the second animation frame after the expected content appeared. They include local fixture handling and browser work. They exclude a real collector, network and database.

| Browser workload | .14 | .15 |
| --- | ---: | ---: |
| Startup with 50 rows | 111 ms | 84 ms |
| Startup with 1,000 rows | 327 ms | 83 ms |
| Change the time range with 1,000 rows | 272 ms | 31 ms |
| Switch from 1,000 rows to Dashboard overview | 79 ms | 32 ms |
| Switch from Flow View back to 1,000 rows | 236 ms | 32 ms |
| DOM elements on the 1,000-row page | 45,456 | 1,215 |
| Startup API requests for this configuration | 12 | 7 |
| Initial JavaScript and CSS, before compression | 1,115,180 bytes | 395,806 bytes |
| Dashboard JavaScript chunk | 356,184 bytes | 22,197 bytes |

Small interactions were already fast. The 50-row time filter measured 29 ms before and 32 ms after. Switching from Dashboard to the Flow View heading measured 29–32 ms before and 32–33 ms after. These heading timings do not measure completion of a large aggregation. MapLibre remains a large on-demand download. External map tiles were stubbed for browser checks.

### Receiver measurements

- In a separate local FastAPI test using disposable PostgreSQL 16, 20,000 synthetic events and 384 bytes of raw text per event, a 1,000-row first cursor page with counts disabled went from 1,650,630 to 801,629 response bytes. Warm medians over eleven alternating calls were 60.7 ms for full rows and 14.4 ms for table rows. Authentication and network transit were excluded.
- With 100,000 preloaded groups, requesting 50 values per dimension and fitting 14, Python graph assembly fell from 954 to 68 ms. The five alternating trials checked ordered node and link equality. A sparse uncapped 1,000-group case took about 0.7 ms in both versions. SQL work is separate.
- On 10,000 rows, IP-pair CSV generation and consumption fell from 616 to 46 ms. Log CSV peak traced Python allocations fell from 79.4 to 9.6 MB with identical bytes. The log export traded a small increase in median time, from 134 to 138 ms, for the memory reduction. The complete encoded file still occupies memory before transfer.

### Verification

- 392 UI tests passed. Browser checks covered desktop and phone layouts, both themes, large-page scrolling, event details, custom dates, profile editing, navigation, drill filters, settings and sign-out. Seven synthetic popup scenarios passed without installing an extension.
- 1,716 receiver tests passed with the PostgreSQL integration, upgrade/restore, 500,000-event Dashboard and million-event map cases enabled. The embedded PostgreSQL startup and rollback test passed separately inside the AMD64 image.
- The local AMD64 archive passed SHA-256 verification. An isolated instance with a fresh database, HTTPS and authentication enabled served the initial JS and CSS in 112,547 gzip bytes. All compressed bundles matched their originals. A synthetic UDP event appeared in a filtered table, full detail and CSV. Authenticated reads passed for overview, rankings, five-minute chart buckets, security, flow graph and IP pairs.
- These checks establish local behavior. Wide queries still depend on filter selectivity, available storage throughput, retained history and analytics coverage. No public publication or live rollout was part of this validation.

## Independent historical-copy control: 3.7.2-gzeon.14

- All 1,682 backend tests passed with disposable PostgreSQL integration and eleven upgrade/restore tests enabled; six optional platform/benchmark checks were skipped. All 349 UI tests and the production UI build passed.
- The store's 78 PostgreSQL cases include six new checks for default behavior, fresh installation with copying paused, transactional live capture during a pause, preserved partial coverage and source eligibility, cursor resume without an epoch reset/rebuild, overall-disable precedence and interruptible shutdown with owner cleanup.
- A packaged `.13 → .14` upgrade preserved a 2,000-event raw table, partially prepared facts, nonempty copy cursor, coverage, epoch and token hashes. With copying disabled, 100 synthetic UDP events reached both raw and derived storage; the historical facts/cursor stayed unchanged and authenticated 24-hour statistics worked. Recreating with copying enabled resumed the same epoch and finished at exactly 2,100 raw and derived rows. No existing facts were cleared or raw indexes changed.
- The new environment variable defaults to true. It pauses only historical work after capture setup and ownership; it does not change query SQL, database memory, storage bindings, ingestion durability or overall enablement. The public health response adds the boolean `backfill_enabled`, and Collection Health distinguishes a paused historical copy from disabled analytics or missing coverage.

These checks establish control/state behavior, not a production speedup or proof that historical copying caused a particular I/O wait. See [pause and resume instructions](dashboard-analytics.md#pause-older-history-preparation).

## Narrow Dashboard analytics: 3.7.2-gzeon.13

- The backend suite passed 1,674 tests with disposable PostgreSQL 16 integration and all eleven upgrade/restore tests enabled; six optional platform/benchmark checks were skipped. All 346 UI tests and the production UI build passed. The new store has 72 PostgreSQL cases, including deterministic concurrent timestamp/update/delete/truncate races, interrupted copying, damaged catalog shapes, re-enablement and 108 raw/projection exclusion comparisons.
- The large fixture contained 46,016,728 permanent full-schema raw events, 25 valid raw indexes, a 30.54 GB raw heap and 10.24 GB raw indexes. A covered recent slice contained 4,878,547 derived rows with two indexes: 1.00 GB heap and 0.47 GB indexes. **Only that recent slice was prepared**, not all 46 million events. Full-history preparation adds further storage. Timed trials used a 4 GiB/4 CPU ARM64 container, PostgreSQL 16.15, 512 MiB shared buffers, 8 MiB work memory, JIT enabled, two parallel workers and durable commits. Seeding used 16 GiB; timed reads did not.
- Actual Dashboard helpers ran all five statements over a fixed 24-hour window containing 4,706,675 events. Each workload alternated raw and derived sources in ABBA/BAAB order after diagnostic plans; caches were not flushed. All complete assembled responses matched exactly, including top-N rows, counts, exclusions, security preservation and chart buckets.

| Fixed 24-hour workload | Raw combined SQL | Narrow combined SQL |
| --- | ---: | ---: |
| No exclusion profile | 5.62–6.62 s | 3.54–3.55 s |
| Supported structured exclusions | 12.28–12.40 s | 4.01–4.29 s |

- Those measurements are five SQL helpers plus response assembly, excluding HTTP/authentication and browser rendering. Inventory/threat metadata were synthetic and sparse; storage and event distributions differ from a deployed installation. The raw table retained intentionally stale recent-window statistics; the new derived table was analyzed. A narrower heap, stored security predicates, statistics and cache locality all contribute, so this is not an isolated index-only speedup or a production latency guarantee.
- A separate packaged-image test used real authenticated API/MCP routing and coverage selection. Four combined 24-hour requests, in two concurrent pairs, completed in 3.92–4.29 seconds while a direct database writer committed 1,500 events at 50 events/second. All 1,500 corresponding facts were present. Fifty-row transaction times, including commit, ranged from 12.9 to 29.7 ms. HTTP windows moved with real time. The receiver and historical copier were stopped after startup for this load test; it does not measure concurrent UDP delivery or historical backfill throughput.
- A guarded, rolled-back 1,000-row insertion experiment compared the same full raw schema with only the four projection triggers enabled/disabled. After an initial full-page-image-heavy run, a second ABBA trial measured 136–164 ms raw and 152–153 ms with capture. Global WAL insertion-LSN distance was 8.70–8.98 MB raw and 9.20–9.28 MB with capture. These short samples exclude commit, rollback and client packing; page history/background WAL can confound them. They show additional WAL and no stable throughput conclusion. Projection maintenance is therefore explicit opt-in, not a free performance default.
- ARM64 and AMD64 images built and started. The packaged ARM64 receiver accepted 2,000 synthetic UDP events and stored exactly 2,000 raw and derived rows. All four Dashboard API routes and health passed with Bearer authentication; an unauthenticated protected request was denied after initial user setup. Numeric stage timing and covered-store health were present. A disable/recreate test retained raw data and token hashes, disabled all four database triggers, accepted one event during the disabled interval, then rebuilt exactly 2,001 facts on re-enablement with authenticated browsing working afterward.

No existing raw index was dropped, no production database was changed, and no 24-hour production timeout is declared resolved. Flow, Security, Operations and Log Stream retain their current paths. See [enablement, coverage and downgrade instructions](dashboard-analytics.md).

## Long time ranges: 3.7.2-gzeon.12

- The backend suite passed 1,569 tests with disposable PostgreSQL 16 integration and all eleven upgrade/restore tests enabled. Five optional query-benchmark variants passed separately, as did the Linux embedded-profile test. All 343 UI tests and the production UI build passed.
- Exact before/after comparisons cover Overview, charts, all ten dashboard tables and zone matrices, including exclusions, protected security events, NULL values, IPv4/IPv6 masks and inventory metadata. Alternating 500,000-event benchmarks measured fewer scans and lower median latency for normal dimensions. High-cardinality zone and adversarial Overview fixtures also record their regressions and temporary I/O. See [performance](performance.md) for results and limits.
- Sixteen map checks, including three benchmarks with 1.02–1.36 million events, preserve counts, scores, distinct peers and timestamp-ordered ID samples. Tests use the production numeric coordinate type and cover snapshot consistency during insertion, pool-default restoration, NULL/empty text, custom text collations, numeric precision and cancellation. At most 25,000 IDs are retained; driver fetches contain at most 4,096 narrow tuples. Equal-timestamp boundary ordering remains unspecified, as before.
- Real PostgreSQL cancellation tests stop an abandoned read, discard its connection and verify that a replacement borrower is unaffected. Race tests protect existing leases during commits and authentication/audit phases, including nested critical phases. FIFO admission tests cover overload, disconnects, fresh authorization, MCP body delivery and lightweight-route exceptions. Dashboard tests include background refreshes, obsolete queued filters, hidden tabs, failures, unmount and StrictMode replay.
- ARM64 and AMD64 images built and started successfully; fifteen critical source files matched the tested checkout in both images. The ARM64 image stored all 2,000 synthetic UDP events with unique ingest IDs, an empty pending spool and no reported drops, parse failures or database errors. Eleven API paths passed, including the 24-hour dashboard, Flow, rules, Security and both map modes. Authenticated responses supplied numeric timing headers; invalid tokens were denied and all three MCP audit calls were retained.
- A packaged `.11` to `.12` upgrade preserved all 200 fixture events, token identities and an encrypted configuration value. Authenticated browsing, invalid-token rejection and decryption worked afterward. PostgreSQL durability settings remained enabled. This validates the disposable fixture, not a production backup or deployment.

No production index retirement, statistics maintenance or memory change is implied by these tests. Large time windows still inspect many events; local warmed fixtures do not predict production latency or continuous UDP delivery.

## Import and request efficiency: 3.7.2-gzeon.11

- The backend suite passed 1,501 tests with disposable PostgreSQL 16 integration enabled. The Linux-only embedded-profile test passed separately in the built image. All 332 UI tests and the production UI build passed.
- In a controlled 100-request HTTP/auth test, fresh authorization reads and auth commits fell from 200 to 100, and actual token timestamp updates fell from 200 to one. All 100 audit callbacks remained. A separate packaged-image test confirmed 200 versus one token timestamp updates with all 100 audit records written. These compare work performed, not production response-time guarantees.
- Two overlapping 1,000-event Pi-hole transactions stored exactly 1,000 events; the stale worker could not move the cursor backward. A 5,000-event replay retained exactly 5,000 unique events using the existing ingest index. Tests cover lost commit acknowledgements, restarted workers, endpoint aliases, reused query IDs with different timestamps and stale source generations. Historical rows are not rewritten.
- A real collector-to-PostgreSQL test imported 1,200 events in three chunks. Replaying after an endpoint alias change retained 1,200 rows; an explicit cursor reset followed by a reused ID at a new time produced the expected 1,201st row. Chunk failures and cancellation retain committed cursor boundaries.
- With enrichment enabled, 100 distinct domains required one cached resolver-endpoint lookup instead of one lookup per domain. Numeric DNS endpoints require no hostname lookup. With enrichment set to None, import issued no DNS/enricher calls. Budget exhaustion retained every fetched event. Tests cover blocked lookups, repeated starts, cancellation, transient reload failure and recovery.
- Real PostgreSQL tests exercise completed, incomplete and malformed service-backfill markers, concurrent index creation, fail-fast marker contention, interrupted builds, retirement and rebuilding after a reset. Re-running bootstrap SQL does not recreate a retired completed-migration index. Other event indexes remain intact.
- The packaged ARM64 image stored all 2,000 synthetic UDP events with 2,000 unique ingest IDs, an empty pending spool and no reported drops, parse failures or database errors. Durability settings remained enabled. ARM64 and AMD64 image builds and runtime health checks passed; ten critical source hashes matched the tested checkout in both images.
- A packaged `.10` to `.11` upgrade preserved all 200 fixture events, token identities and an encrypted configuration value. Authenticated browsing and decryption worked afterward. This validates that disposable upgrade fixture, not an operator's production backup or deployment.

Tests and documentation use reserved addresses, synthetic users and disposable databases. Local timings depend on the test host. No production throughput, lossless UDP transport or historical deduplication is claimed. See [performance](performance.md) and [Pi-hole import](pihole-import.md) for behavior and upgrade limits.

## Database buffering: 3.7.2-gzeon.10

- All 1,440 backend tests passed with disposable PostgreSQL integration enabled. The separate embedded-profile integration test passed against PostgreSQL 16: applying the profile to an existing cluster, starting it with the intended settings, preserving existing data, disabling the profile, and rejecting a conflicting durability override without changing the original configuration. Eighteen focused UI tests and the production UI/image build passed.
- A deterministic 40-events/second test staged all 2,400 events durably at the original cadence. Coalescing reduced successful database calls from 60 to 30 with FIFO ordering and no missing records. Failed/slow writes shrink the effective batch; tests cover recovery, partial retries, bounded growth, clock rollback and shutdown while records await delivery.
- The final local ARM64 image received and stored all 2,000 synthetic UDP events in two delivery transactions, with 2,000 distinct ingest IDs, an empty spool and zero reported drops/errors. Seven key source hashes matched the image. Effective PostgreSQL settings confirmed the balanced profile and durability safeguards. AMD64 and production storage were not tested in this run.
- The real-schema benchmark inserted 50,000 events after 10,000 seed events, with 900-byte synthetic raw payloads and 26 valid indexes. Moving from 200 to 1,000 rows per transaction reduced durable insert commits from 250 to 50. Baseline median throughput increased from approximately 17,900 to 19,400 rows/s on local Docker storage. This is not production capacity; schema creation, generation, concurrent queries and SQLite staging are excluded.
- WAL compression saved only about 0.35% on that append workload. A separate post-checkpoint update of 4,615 existing rows reduced WAL from 66.13 to 55.46 MB (16.1%), while elapsed time increased from 0.125 to 0.680 seconds. Compression trades CPU for I/O and stays configurable. The small fixture fits approximately within the old cache, so it does not establish a larger-cache benefit.
- Disposable index-removal experiments reduced WAL by roughly 7%, but did not validate query performance. Existing indexes and raw log fields remain intact. An integration test confirms that repeated identical JSON configuration saves preserve the heap version and modification timestamp; actual changed values still update.

Reproduce the write measurements with `scripts/benchmark-ingest-io.py`. It uses isolated disposable Docker resources, no production DSN or deployment environment, and bounds both fixture memory and container memory. See [PostgreSQL settings and rollback](postgresql.md) and [batching behavior](performance.md).

## GeoIP concurrency audit fix: 3.7.2-gzeon.9

The audit reproduced a `.8` regression: a slow background GeoIP read held the shared reader lock and prevented an unrelated cold lookup on the ingestion worker from proceeding. A receiver-level test failed before the fix and passed after it. Reader leases now permit concurrent lookups while keeping old readers open until their users finish. Replacement results cannot enter the wrong cache generation. Serialized reloads and one retirement worker bound retained reader pairs, including during a stalled lookup or close.

- All 1,354 backend tests passed with disposable PostgreSQL integration enabled. GeoIP concurrency tests passed in twenty consecutive runs. Independent checks covered unrelated reads, old/new cache isolation, queued reload bounds, shutdown with active generations, close during file opening and exception-path lease release.
- The local ARM64 image passed the concurrency reproduction using actual MaxMind synthetic test databases: a cold lookup completed while another read remained blocked, replacement readers served immediately, and shutdown returned before old-reader retirement. Its enrichment source hash matched the reviewed source. No frontend code changed; AMD64 and production storage were not tested in this run.
- The broader spool audit found no actionable defect in 15,000 randomized operations and twelve abrupt-exit/reopen cases, including recovery with `.6` and `.7` code. A separate PostgreSQL audit checked 4,896 mixed entries and their replay, synchronous commits and unchanged metadata updates. These are bounded tests, not proof against every failure or physical power loss.
- Dense malformed batches remain more expensive than `.7`: a synthetic 1,000-row all-invalid-INET batch took approximately 1.2 seconds versus 0.42 seconds, while a 200-row batch with one invalid row improved from 198 to 25 ms. The extra round trips did not produce incorrect acknowledgements or stored duplicates. This is an error-path cost to monitor, separate from the fixed GeoIP lock regression.

## Coalesced cleanup and caching: 3.7.2-gzeon.8

- All 1,348 backend tests passed with disposable PostgreSQL integration enabled. A local ARM64 image received and stored all 1,210 synthetic UDP events with zero reported drops/errors. Cursor pages, DNS parsing, log/flow/CSV exclusions and rule counts agreed. No frontend source changed; AMD64 and production storage were not tested in this run.
- The image committed 300 events to PostgreSQL, queued their SQLite cleanup in RAM, and was killed before that cleanup. A fresh process replayed all 300 as duplicates, leaving exactly 300 unique database rows and an empty, valid spool. Admission remained SQLite WAL/FULL and PostgreSQL synchronous commit remained enabled. This tests process death, not host power failure.
- Independent checks covered 4,000 randomized spool operations, FIFO/capacity/retry accounting, failed cleanup/admission, pinned-WAL recovery, bounded acknowledgement memory, cold-reader/reload/shutdown races and slow reloads that do not block staging or database delivery.

The following synthetic comparisons use `.7` as baseline and the same FULL durability setting. Each spool case stages/delivers 6,000 events of roughly 650 bytes. Bytes are requested SQLite writes, not physical SSD writes.

| Spool workload | Sync calls before → after | Requested write bytes before → after |
| --- | ---: | ---: |
| Steady, batch 60 | 215 → 113 | 10,888,828 → 5,533,108 |
| Steady, batch 200 | 75 → 43 | 10,396,604 → 10,209,532 |
| Full backlog, batch 200 | 75 → 51 | 19,666,916 → 18,629,660 |

With 5 ms injected per sync, steady batch-60 time fell from 1.78 to 1.01 seconds. A separate paced 30,000-event concurrent test reduced syncs from 997 to 534 and requested writes from 75.23 to 37.42 MB. Stage p95 fell from 20.76 to 12.02 ms, while acknowledgement p95 fell from 22.97 to 0.83 ms. All unique IDs were delivered. Both concurrent runs lasted approximately ten seconds because input was paced; this is a latency comparison, not a higher throughput claim.

Real PostgreSQL tests found a 200-row batch with one malformed row needed 199 commits before and one after, with median time 288 to 29 ms. Repeating an unchanged threat-detail patch over 10,000 rows changed 10,000 updates to zero, reducing approximately 12 MB WAL to 0–35 KB. First-time and changed metadata still update normally. Ordinary valid batches still use one commit; these tests do not identify malformed data or backfill as the production stall's cause.

The GeoIP cache reduced reader calls from 60,000 to 16 for 30,000 events involving eight repeated addresses, with median time 146.12 to 6.43 ms. All-cold misses cost 17.26 to 28.84 ms for 12,000 addresses. Cache bookkeeping therefore has a cost when addresses never repeat. Positive-cache Python allocation peaked around 5.87 MB in the synthetic memory test; this is not a universal RSS bound. These measurements show less repeated MMDB work, not measured physical disk savings.

## Ingestion I/O release: 3.7.2-gzeon.7

- All 1,306 backend tests passed with disposable PostgreSQL integration enabled; all 329 UI tests and the production UI build passed. A local ARM64 image passed actual UDP-to-PostgreSQL/filter checks. AMD64 and production storage were not tested in this run.
- The image received, parsed and inserted all 1,210 synthetic UDP events with zero reported drops or errors. Cursor pages, DNS query parsing, host exclusions across Log Stream/Flow/CSV, and rule counts returned the expected results. Ten snapshots during ordinary batching remained normal processing without an attention warning.
- Crash tests cover termination after durable admission, within staging, during acknowledgement and after PostgreSQL commit before acknowledgement. The final-image database replay returned 300 duplicates, zero new inserts and exactly 300 unique rows, then emptied the spool. SQLite integrity checks passed. SIGKILL tests process failure, not sudden power failure.
- Other checks cover FIFO/retry/capacity behavior, reader-pinned WAL growth and recovery, DELETE-to-WAL upgrade and clean downgrade, bounded caches, stale-load invalidation, concurrent metadata reads, quota cooldown, storage-phase visibility and a permanently pending database-health request. Independent review found and fixed database-health polling holding up receiver display, and an optional quota check that could wait on provider persistence.
- Browser inspection of the built image confirmed the version, 1,210 received/committed records, zero drops, idle workers, six stage timings with maximum-observation timestamps, and the independent refresh descriptions. No JavaScript errors were observed. This is a local synthetic run, not a deployment check.

The SQLite benchmark compared `.6` with `.7` in a Linux ARM64 container. Each case stages and acknowledges 6,000 synthetic records of roughly 650 bytes. Both use FULL synchronization. Counts include initialization and final checkpoint/close; bytes are SQLite-requested writes measured with `strace`, not physical SSD writes.

| Workload | Sync calls: .6 → .7 | Requested write bytes: .6 → .7 | SQL SELECTs: .6 → .7 |
| --- | --- | --- | --- |
| Alternating stage/ack, batch 60 | 808 → 215 | 19,392,728 → 10,888,828 | 12,200 → 400 |
| Alternating stage/ack, batch 200 | 248 → 75 | 15,792,648 → 10,396,604 | 12,060 → 120 |
| Stage full backlog, drain in 200s | 248 → 75 | 19,162,760 → 19,666,916 | 12,060 → 120 |

With a fixed 5 ms delay injected into every sync call, the batch-60 run took 8.02 seconds before and 2.27 seconds after. Steady batches reduced requested write bytes by 34–44%; the backlog case wrote 2.6% more bytes with 70% fewer syncs. A separate 60,000-record spool run used about 15 MiB more peak process RAM with the larger page cache. These are synthetic comparisons, not production capacity claims.

One hundred identity-label requests used one database transaction through the cache versus 300 separate transactions previously. Exact-IP queries on a one-million-row synthetic table already used existing indexes efficiently; this run did not justify adding more event indexes or changing PostgreSQL memory defaults. See [performance and upgrade details](performance.md) for memory limits, WAL backup requirements and health-path overrides.

## Browser-preferences release: 3.7.2-gzeon.6

- All 327 UI tests and the production UI build passed. This release changes browser state handling, documentation and version references; backend code and database schema are unchanged, so backend and container checks were not repeated.
- Tests cover local persistence, migration from session storage, malformed and oversized values, unavailable storage, explicit drilldown precedence, custom dates, relative ranges, saved-view labels, view exclusions and per-view settings. Remembered filters are applied before the first query; result rows and pagination cursors are not restored.
- A local browser using synthetic API fixtures retained Log Stream's IP exclusion, six-hour range, paused updates, 200-row page size and hidden country column after closing the tab and opening a new one. The export URL retained the same scope. Flow retained its selected tab, exclusion, expanded filter panel, matrix view and 50-pair limit across another tab closure.
- Independent review found and fixed stale saved-view labels, legacy custom dates carrying a relative range, and invalid stored Rule Usage scopes. Shared filter validation enforces the backend's size and field limits.

These browser checks verify persistence and request scope with fixtures, not live ingestion or production filtering. The release does not change gateway rules, collection, retention or server settings. See [browser preferences](browser-preferences.md) for the saved choices and their limits.

## Flow and query performance release: 3.7.2-gzeon.5

- 1,264 backend tests passed with all disposable PostgreSQL checks enabled. All 275 UI tests, the production UI build and a local ARM64 image build passed. All 48 runtime receiver files matched the tested checkout by SHA-256.
- A disposable container received and inserted 1,207 synthetic firewall events and three DNS query events through UDP, with zero reported drops, parsing failures or flush errors. Both new security indexes were valid after startup.
- Excluding a synthetic host removed its 1,205 firewall records consistently from the graph, matrix, pairs, host details, CSV and Log Stream, leaving two events between other endpoints. Rule totals returned one group without an implicit exact-count query. Port-list filters and 1,000-row cursor pagination returned the expected results.
- Browser checks against that container confirmed the host exclusion, remaining graph/table entries and Flow-to-Log Stream drilldown with the exclusion and row protocol intact. Shared-hook tests cover rapid filter changes, deferred panels, hidden tabs, cache expiry and explicit refresh.
- PostgreSQL tests cover full security-predicate equivalence, index-backed plans, qualified repair of a genuinely interrupted concurrent index, repeat upgrades, and IPv4/IPv6/masked/NULL zone pairs. Directional interface filters preserve reverse-path distinctions.
- Independent review found and fixed lost drilldown scope and ambiguous empty-interface matrix selection. Empty-interface cells retain counts but cannot be selected. Oversized drill scopes fail validation instead of silently dropping conditions.

Synthetic query measurements and field coverage are documented in [query indexes](query-indexes.md). The initial JavaScript bundle fell from approximately 2.03 MB to 613 KB before compression by loading map/chart dependencies only with their panels. The map chunk remains large when opened. None of these tests establishes production capacity or proves an image was published or deployed.

## Collection-status release: 3.7.2-gzeon.4

- 1,226 backend tests passed with all disposable PostgreSQL checks enabled. All 243 UI tests and the production UI build passed. A local ARM64 image build passed.
- A disposable container received 1,205 synthetic firewall events and three dnsmasq queries through UDP. All 1,208 were parsed and inserted, with zero reported drops, parse errors or flush errors. Ten observed snapshots of ordinary processing had pending records without requiring attention.
- REST cursor pagination returned 1,000 and 205 firewall rows with 1,205 unique IDs. The browser displayed 1,000 rows on the first page and the remaining 208 mixed firewall/DNS rows on the next page. The page-size control and version label matched the build.
- Health tests cover normal batching, aged queues/spools/batches, queue pressure, retries, worker/storage failures, stale snapshots and historical loss. Empty-batch timestamps cannot incorrectly classify newly queued work as stalled. The public endpoint recomputes collection status from allowlisted fields.
- UI tests cover neutral processing, delayed collection, historical loss, older snapshots, persisted page size, cursor resets and DNS-only empty-state guidance. Synthetic A, AAAA and HTTPS query messages reached the DNS view through the built container's parser and database.

These checks validate application behavior with supplied query messages. They do not establish that a particular gateway exports DNS query names. See [DNS logging](dns-logging.md) for source-side diagnosis.

## Performance release: 3.7.2-gzeon.3

- 1,179 backend tests passed with all disposable PostgreSQL checks enabled. 218 UI tests and the production UI build passed. A local ARM64 container build passed; its application source hashes matched the tested checkout.
- A disposable container received 2,000 synthetic UDP firewall events at about 400 packets/second. All 2,000 reached PostgreSQL, with zero reported drops and an empty queue/spool afterwards. Cursor traversal returned 2,000 unique row IDs. Exact IP, CIDR, partial-text and negative filters returned the expected counts.
- Browser checks against that container confirmed unknown totals, explicit counting with automatic updates paused, Next/Previous cursor navigation, and the new collection metrics/timing details. Unit tests cover hidden tabs, slow requests, rapid filter changes and stale-response handling.
- PostgreSQL tests cover both timestamp orders, ties, late-arriving rows, frozen recounts, cursor/filter mismatches, NULL complements and unchanged legacy API defaults. Query timings separate page retrieval from exact counts.
- Ingestion tests cover a blocked database while the producer continues durable staging, concurrent spool stage/acknowledgement, SQLite-full rollback, ambiguous commits, failed acknowledgements, malformed results and bounded shutdown with volatile work reported.
- Health tests verify unknown metrics from older snapshots, stale rates, separate worker stalls, recently started work after idle, parser losses and public-field sanitization. Independent review found two incorrect stall classifications; regression tests cover both fixes.

On a 200,000-row synthetic PostgreSQL 16 fixture, median exact IP lookup was 1.34 ms versus 38.65 ms for the previous substring query. These queries intentionally have different matching semantics. A deep offset query took 33.41 ms versus 0.040 ms for a cursor query. An exact raw-text count took 360.86 ms; the corresponding first page without counting took 0.196 ms. Existing indexes were retained: extra composites increased index storage without enough evidence to justify their ongoing write cost.

A separate 4,000-event ingestion microbenchmark used real parsing, SQLite FULL durability and synchronous PostgreSQL commits, with network enrichment disabled. Batches of 200 reduced database transactions from 80 to 20 compared with batches of 50. Across two runs each, throughput was approximately 12,700–12,900 versus 8,200–9,200 rows/second. With an injected 25 ms database delay, it was approximately 3,200–3,800 versus 1,300–1,400. All runs retained exactly 4,000 unique events without reported drops.

These small local benchmarks compare code paths; they do not establish production throughput, peak memory or performance over long retention. No production memory settings, retention, indexes or gateway logging policies were changed. See [performance guidance](performance.md) for deployment checks and limits.

## View-exclusion release: 3.7.2-gzeon.2

- 1,097 backend tests passed, including disposable PostgreSQL queries, upgrade/restore, replay, retention and TLS checks.
- 204 UI tests passed. The production UI build and a local ARM64 Docker image build passed.
- PostgreSQL tests verified AND-within/OR-between group matching, NULL behavior, literal comma/case matching, counts before pagination, and parity across logs, CSV, Rule Usage, stats, flows and MCP.
- Parsed IPS records and raw CEF candidates remained visible under broad profiles. Fixtures include `Threat Detected and Blocked` and explicit IPS metadata, plus the separate unparsed-candidate warning.
- Twelve built-in views reset conflicting filters and preserve page size/sort. Discovery includes replies, and private-traffic blocks include gateway-local paths. Security classifications use the same predicate across views and counters.
- New firewall records retain their reported emitter without replacing DHCP client names. Delivery/retry counters distinguish ordinary batch sends from retries; old snapshots report unknown actual retries.
- UI tests cover preview invalidation, delayed requests, profile loading/saving/deletion, browser defaults, delayed deletion, reversible Show all, scoped caches, collection-loss alerts and Security independence.
- A local browser with synthetic API fixtures confirmed rule-scoped drafting, preview/save/apply, restoration through Show all, export parameters, default reload, built-in private/discovery filter selection and the unparsed-CEF warning. Backend behavior was tested separately against PostgreSQL; the browser fixture is not a live-gateway ingestion test.
- Privacy review covered the outgoing source and new files. Exact private-value checks found only an unchanged upstream example URL. Gitleaks found the same two `retention_policy_v1` identifier false positives. Local test caches are excluded from Docker builds.

No production workload, long-retention query benchmark or new image publication was performed for these checks. Active profiles inspect raw CEF text and add count-query work; measure latency and memory against a restored database before changing production retention.

## Earlier release checks: 3.7.2-gzeon.1

- 1,004 backend tests passed, including explicit PostgreSQL integration tests.
- 167 UI tests passed.
- Vite production build and a local ARM64 Docker build passed.
- A tagged v3.7.2 schema was populated, dumped with `pg_dump`, restored into a separate database, and migrated twice without losing row IDs or raw messages.
- CEF preview, apply and repeat repaired the expected records once, preserving raw text, reputation data and recorded labels.
- Duplicate insertion and crash-after-commit replay were acknowledged without inserting duplicate rows.
- Invalid IPs, integers and NUL-containing fields were isolated without blocking valid records.
- Insert transactions flushed WAL before acknowledging the retry spool, including when the database session's default used asynchronous commit.
- Retention tests verified archive-before-delete behavior, rollback, summary idempotence, capacity failure and longer security-event retention.

PostgreSQL tests are opt-in: see `test_upgrade_restore_postgres.py`, `test_retention_identity_postgres.py`, and `test_field_filters.py` for their explicit test-environment variables. They never infer a production database connection.

## Container and browser checks

Synthetic RFC5424/CEF events traveled through UDP reception, parsing, persistence and the HTTP API. The dashboard displayed blocked, allowed and unknown IPS actions separately from reputation. Browser checks confirmed that excluding a destination port changed the rows, carried through to the CSV URL, and could be saved as a log view. Operations displayed collector counters and optional retention settings.

A local container received 3,000 synthetic firewall packets at 100 packets/second. All 3,000 were committed with zero reported drops. A resource snapshot after the run showed about 210 MiB of container memory. This was a small database with external enrichment providers unconfigured; it does not establish production throughput, peak memory, or long-term storage requirements.

The in-memory UDP queue remains volatile until parsed batches reach the spool. UDP cannot report events lost before reception. Archive quotas stop affected deletion when exhausted; operators must manage archive storage separately.

## Native HTTPS

TLS tests cover generated SANs and permissions, stable certificate reuse, supplied certificates, and startup rejection of invalid, incomplete, expired or mismatched material. Loopback health checks verify the configured certificate, including custom certificates without loopback SANs, and reject an unexpected server certificate.

A disposable container served HTTPS using a generated certificate trusted explicitly by the test client. Administrator setup, login and authenticated API requests succeeded with Secure/HttpOnly cookies. The listener rejected plaintext HTTP and ignored an untrusted forwarded scheme header. A container restart preserved the certificate. The final AMD64 image also passed certificate-verified HTTPS and container health checks. A separate default-HTTP container passed health checks, rejected an unauthenticated forwarded-HTTPS header, and accepted the existing authenticated proxy header.

## Publication review

Only source, documentation and synthetic fixtures are included. The candidate changes were reviewed independently, checked against known private values, and scanned with Gitleaks. Its two generic-key findings were the literal configuration identifier `retention_policy_v1`, not credentials. Site-specific defaults were removed. Deployment secrets, data, logs, screenshots, database dumps and image exports remain outside Git.

Container publishing runs after a pull request merges into `main` or an explicit manual `workflow_dispatch`. The workflow builds AMD64 and ARM64 images from the exact merge commit or the selected ref's commit SHA at dispatch time. Branch and tag pushes do not publish automatically. Both paths publish only to this fork's GHCR package and require a `X.Y.Z-gzeon.N` version. Browser-extension publishing and upstream service integrations remain disabled in this fork. Tests can run in GitHub Actions. Build and export staging images locally with `scripts/build-local.sh` when a registry publication is not wanted.
