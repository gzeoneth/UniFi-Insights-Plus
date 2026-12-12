# Firewall feed health

Open **Operations → Health → Feed freshness** or click a feed warning in the header. A receiver can be running normally while a sender has stopped forwarding events. The panel separates three observations and shows the first stage that needs attention for each feed.

| Header warning | Evidence after startup grace | First checks |
| --- | --- | --- |
| Feed silent | No recent UDP packets from the expected source | Check forwarding, the destination and the source address seen by the receiver. |
| No firewall logs | UDP is current but no recent packet parsed as a firewall event | Check that the gateway exports firewall events. Compare the parse counters and queue age. |
| Feed delayed | Firewall packets are current but the newest saved firewall event is missing or old | Check database delivery, retries, backlog and the sender clock. Replaying older events can cause this. |
| Invalid feed settings | The receiver cannot use the supplied settings | Check the address list and both time limits. Ingestion continues. |

**UDP** and **Firewall** use arrival at the socket. Time spent in the queue never makes an old packet fresh. **Stored** uses the latest acknowledged firewall event timestamp, including the last event in a group. A rejected or deferred row cannot refresh this reading. Unusable timestamps and timestamps over five seconds in the future are ignored. Keep clocks aligned.

**Max gap** measures the longest completed interval between two successfully parsed firewall packets using their arrival times. It is blank or marked *Not yet* until two packets have arrived. During an outage, watch the current age. The gap updates when traffic resumes. Healthy readings cannot prove that every UDP packet arrived. A quiet network can produce a real gap without any loss.

## Choose feeds and thresholds

The default combines all senders into one feed. A busy sender can hide another sender's silence. To distinguish sources, set their UDP source addresses in a private environment file, then recreate the container. For example, two synthetic senders would use these settings.

```dotenv
INGEST_EXPECTED_GATEWAYS=192.0.2.10,2001:db8::10
INGEST_FEED_TIMEOUT_SECONDS=60
INGEST_FEED_GRACE_SECONDS=120
```

- Provide up to 16 distinct IPv4 or IPv6 addresses in display order. Use the address seen at the socket after any relay or address translation. Senders that share one source address cannot be distinguished. Other senders are still collected but do not refresh these readings.
- With the list empty, the label is **All sources**. With a list, **Gateway 1** is the first entry. Feed health publishes ordinals and measurements without sender addresses, hostnames or packet contents. The list controls monitoring only.
- Both time settings accept whole seconds from 0 through 86,400. The default timeout is 60 seconds. Choose a timeout longer than normal quiet periods and delivery delays. Set the timeout to 0 to disable feed monitoring on a collector that does not expect regular firewall messages.
- Startup grace begins at socket bind and defaults to 120 seconds. All three stages can become current immediately. Missing or expired readings show *Waiting* until grace expires. A missing stage at that point alerts immediately. A previously observed stage alerts when its age reaches the timeout, subject to the same grace period.
- A receiver restart resets the readings and maximum gaps. Configured feeds use temporary per-run queue identifiers so reordering gateways cannot credit a new gateway with an old queue entry. These identifiers are never inserted into the events table.

## Health integrations

The receiver publishes its snapshot about every two seconds and logs changes into a warning state and recovery. The header and Operations use their existing refresh schedules. No additional database reads or external notifications are required.

- `GET /api/health/ingest` returns `feeds` and `collection` even when database queries cannot complete. The full `GET /api/health` response nests them under `ingestion`. A stale receiver snapshot makes feed states unknown.
- The compact `GET /api/health?summary=true` response carries `ingestion.collection.attention_reasons` without per-sender measurements. Look for `feed_silent`, `feed_no_firewall`, `feed_delayed` or `feed_config`.
- Feed warnings alone leave the process health check successful. Use collection health to alert an operator. Restarting a healthy receiver resets the evidence and does not repair a silent sender.

## Upgrade and rollback

Deploy the matching UI and API together. Version .19 introduces no schema migration and keeps the .18 retry queue format. To revert to .18, stop cleanly, preserve the existing database and queue volumes, and restore the previous image and configuration. Read the [retry queue rollback instructions](ingest-writes.md) before going back to .17 or earlier.
