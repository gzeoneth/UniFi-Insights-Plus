# Reducing ingestion writes in .18

The default settings keep every event eligible for ingestion. The receiver compresses its temporary SQLite retry queue and adapts the hold on already durable records. Raw PostgreSQL messages, existing indexes, dashboard analytics settings and audit logging remain intact.

## Upgrade and rollback

**Older images cannot read compressed pending records.** Before upgrading, record the image digest, mounts, environment and recovery procedure. Verify a database backup and preserve the encryption key separately. Confirm that the database and retry directory use persistent storage. Allow time for a clean stop and checkpoint. UDP packets can be missed while the receiver is stopped.

1. Preserve a consistent copy of the entire stopped retry directory, including any WAL and shared-memory files. Keep enough free space for rollback. Never attach two writers to the same spool or database.
2. Start .18 on the same data. Startup adds two nullable columns to the logs table and requires permission to alter it. Existing records remain individual. Legacy JSON and new compressed records can coexist.
3. In **Operations → Health**, check the latest filtered event, queue age, retries, drops and write diagnostics. Verify an event through Log Stream and its detail panel. Use comparable traffic windows when comparing versions.
4. To stop compression without downgrading, set `INGEST_SPOOL_COMPRESSION=false` and restart .18. Pending compressed records are still readable. To stop adaptive delivery, set `INGEST_ADAPTIVE_DELIVERY=false`.

For an image downgrade, first stop sending new records during a maintenance window and let .18 drain. Disable optional grouping before draining. Stop cleanly, preserve the complete stopped spool and check for **stored** rows, including records awaiting cleanup. A zero pending count alone cannot establish an empty spool.

In a stopped-service maintenance environment with the .18 tools and the same spool path, inspect the stopped copy first.

```sh
python /app/spool_codec.py /var/lib/unifi-log-insight/ingest/retry.sqlite3
```

If stored rows remain, prefer draining on .18. For ungrouped rows only, the offline tool can restore legacy JSON in one transaction. Run it on the intended stopped spool after verifying a backup, then verify zero compressed records before switching images.

```sh
python /app/spool_codec.py /var/lib/unifi-log-insight/ingest/retry.sqlite3 --restore-json
python /app/spool_codec.py /var/lib/unifi-log-insight/ingest/retry.sqlite3
```

A failed check, corrupt payload or pending group requires attention on .18. Never discard pending data to force a rollback. Older versions cannot display occurrence counts for groups already in PostgreSQL. Keep the added columns and a compatible reader for historical data.

## Settings

| Environment variable | Default | Effect |
| --- | --- | --- |
| `INGEST_SPOOL_COMPRESSION` | `true` | Independently compress eligible JSON records with a versioned zlib dictionary and store the result only when smaller. |
| `INGEST_ADAPTIVE_DELIVERY` | `true` | Adjust the hold on durable partial batches using successful PostgreSQL commit times. |
| `INGEST_DELIVERY_FLUSH_INTERVAL_SECONDS` | `2.0` | Base hold in seconds. The maximum adaptive hold is the smallest of 1.5 times the base, the base plus one second and five seconds. |
| `INGEST_ROLLUP_RULES` | `[]` | Optional JSON array of exact rule names. This setting discards individual messages within each group. |

Compression uses a fixed synthetic dictionary. JSON below 128 bytes or over 64 KiB stays plain. The configured queue byte limit continues to count original JSON bytes. SQLite commits remain FULL synchronous. A malformed compressed record stops delivery for retry and investigation. The decoder validates the format, length, stream boundary and ingest ID before acknowledgement.

Three consecutive successful partial batches with commits of at least 250 ms extend the default hold from two to three seconds. Four consecutive commits under 100 ms restore the base hold. Full batches, retries, rejected rows or database calls lasting at least ten seconds reset the extension. Old backlogs and queues at 80% of either spool limit can drain immediately once eligible. Retry backoff and a slow database can add further delay. The default one-second staging interval is unchanged.

## Optional grouping

Keep the empty list for exact event history. A synthetic example for a private environment file follows.

```dotenv
INGEST_ROLLUP_RULES='["EXAMPLE-A-10"]'
```

Use exact, case-sensitive recorded rule names. A malformed or unsupported list disables grouping. The receiver considers only matching UDP firewall permits with a complete source, destination, ports, hostname, direction and interfaces. Legacy rules must explicitly permit. Zone rules need a single enabled, logged permit in the cached policy snapshot. This snapshot normally refreshes every five minutes, so recent controller changes may be missing. Leave grouping off when that uncertainty matters. Contradictory action hints, blocks, detected threats, IPS, CEF and records with reputation fields stay individual.

All parsed fields except timestamp, raw message and ingest ID must match within one UTC second and a single admission batch. The earliest representative retains its original message, ID and timestamp. The stored row also carries `occurrence_count` and `last_seen_at`, available in Log Stream, details and CSV. The individual repeated messages cannot be recovered. Search and exports see only the retained message. Totals, charts and rule usage count stored rows. An individual row represents one occurrence even when its count is null. Turning grouping off leaves historical groups unchanged and removes the active grouping notice.

## Reading the measurements

Operations uses the existing health polls. Counters reset on receiver restart. Compare the same workload over a sustained period and record data freshness alongside savings.

- **Mean commit time** covers the end of a successful delivery transaction, including returning its connection to the pool. Overall batch time also includes SQL and connection work.
- **Estimated WAL per row** samples the PostgreSQL cluster's write-ahead log position before and after an insert in one out of 32 batches. Duplicate batches and isolated malformed inserts do not contribute samples. Concurrent writers can contribute bytes and the final commit is outside the sample. Missing permissions disable this estimate. Physical disk writes require host measurements.
- **Retry payload saved** compares serialized bytes before and after encoding for newly staged records in this session. SQLite page writes and PostgreSQL writes have separate costs.
- **Delivery window** shows the current hold. A growing queue, retries, drops or rising oldest age warrant investigation even if compression saves space.
