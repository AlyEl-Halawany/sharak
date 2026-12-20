# Architecture

Sharak is one process. Requests come in on three ingest paths, hits go through a single pipeline, cases and evidence are written to SQLite in the same transaction that records the hit, and the analyst view reads the same database.

```
                        +-------------------------------+
  document fetch  ----> |  GET /t/{id}                  |
  pixel fetch     ----> |  GET /t/{id}/pixel.png        |---+
                        |                               |   |
  DNS resolution  ----> |  udp listener (zone)          |   |
                        |                               |   |
  cloud key use   ----> |  POST /sts                    |   |
  CloudTrail      ----> |  POST /ingest/cloudtrail      |   |
                        +-------------------------------+   |
                                                            v
                                             +-----------------------------+
                                             |  HitIngestService           |
                                             |  1 identify token           |
                                             |  2 describe source          |
                                             |  3 classify                 |
                                             |  4 deduplicate              |
                                             |  5 attach to a case         |
                                             |  6 append evidence, alert   |
                                             +--------------+--------------+
                                                            |
                                          +-----------------+-----------------+
                                          v                                   v
                                  +---------------+                 +--------------------+
                                  |  SQLite       |                 |  analyst pages     |
                                  |  tokens/hits  | <-------------- |  /api/*            |
                                  |  cases/evid.  |                 |  dashboard, cases  |
                                  +---------------+                 +--------------------+
```

## Components

| Component | Responsibility |
| --- | --- |
| `Database` | One SQLite connection per unit of work, WAL mode, `busy_timeout` so ingest and the UI do not collide, schema creation on start |
| `TokenFactory` | CSPRNG token material: 100 bit token ids that are valid DNS labels, 20 character access key ids, 40 character secrets |
| `TokenService` | Registration, lookup by id or access key, retirement. Stores only a SHA-256 hash of a cloud secret |
| `SourceReputation` | Normalises a source address to a network, classifies it as private, hosting or unknown, recognises scanner and browser user agents |
| `HitClassifier` | Pure scoring function from request facts to label, confidence and severity |
| `HitIngestService` | The pipeline. Opens one transaction, records or collapses the hit, hands it to correlation |
| `CaseService` | Case lookup and creation, hit attachment, severity escalation, status changes, sealing on close |
| `EvidenceChain` | HMAC linked append only log per case, seal and verification |
| `AlertService` | Alert row inside the caller's transaction, webhook delivery after commit |
| `DnsServer` | UDP listener, token zone only, sinkhole answers, NXDOMAIN for anything unknown |
| `CanaryEndpoints` | Document, cloud and CloudTrail ingest plus the JSON API |
| Razor pages | Dashboard, cases, case detail, tokens, alerts |

## Ingest flow, in order

1. **Identify.** Look the token up by id, or by access key id on the cloud paths. Unknown or retired tokens are rejected and nothing is written. A rejected probe leaves no row on purpose: unauthenticated writes are the cheapest way to fill a database.
2. **Describe the source.** The address is normalised to `/24` for IPv4 and `/64` for IPv6, so correlation is on a network rather than a single address that changes every request. The network class and user agent are read here.
3. **Classify.** A pure function, described below.
4. **Deduplicate.** The key is `token | source network | stage | floor(epoch / window)`. A repeat inside the same window increments `occurrences` and `last_seen_at` and stops there, unless the new request classifies stronger than the stored row, in which case the row and the case are raised.
5. **Correlate.** One open case per `(kind, token, source)`. A source that has touched three distinct tokens inside the campaign window produces a campaign case instead, and later hits from that source attach there.
6. **Record.** The hit row, the case update, the evidence entry and the alert row all commit together. A case cannot exist without its opening evidence and an evidence entry cannot point at a case that does not exist.

## Classification

Score starts from the token type, because the type already says something about intent: a document or a DNS name can be reached by accident, a cloud key cannot.

| Input | Effect |
| --- | --- |
| Base: cloud credential | 75 |
| Base: document token | 55 |
| Base: DNS token | 50 |
| User agent is a known scanner or automation library | -30 |
| No user agent at all | -10 |
| User agent is a mainstream browser | +15 |
| Source is hosting or datacenter space | -12 |
| Source is private or loopback | 0, noted |
| Pixel fetched within 15s of the page | +20 |
| Token planted more than an hour before use | +5 |
| Source has triggered canary infrastructure before | +8 |
| Source has touched three or more distinct tokens | +15 |

Severity: `>= 85` critical, `>= 65` high, `>= 40` medium, below that low. The labels are `automated_scanner`, `interactive_human`, `cloud_credential_use`, `dns_lookup`, `deliberate_sweeper` and `unclassified`.

The weights are tuned for one property: a noisy scanner must not produce work, and a single deliberate use must not need a second event to become visible. A cloud key presented with a browser user agent from residential space scores 90 and opens as critical on its own.

## Data model

| Table | Purpose |
| --- | --- |
| `tokens` | Id, kind, label, memo, access key id, secret hash, active, creation facts |
| `hits` | One row per token, source network, stage and window, with an occurrence count |
| `cases` | One row per open case, unique on `(kind, token_id, source_key)` while not closed |
| `evidence` | Append only chain per case: `seq`, `kind`, `payload`, `prev_hash`, `hash` |
| `case_seals` | Head hash and entry count at seal time |
| `sources` | Per network: first and last seen, hit count, distinct tokens |
| `alerts` | One row per case open and escalation, with delivery state |

The unique index on `(kind, token_id, source_key)` filtered to `status <> 'closed'` is what makes "one open case per token and source" a database guarantee rather than a race in application code.

## Evidence chain

```
h0 = "0000...0000"                              (64 zeros)
hi = HMAC-SHA256(key, hi-1 || "\n" || i || "\n" || kind || "\n" || payload)
```

The key is `Sharak:EvidenceKey`, read from configuration or the environment. It is never written to the database. Verification walks the chain from entry one, checks that sequence numbers are contiguous, that each `prev_hash` matches the previous `hash`, that each `hash` recomputes from its own content, and that the head still matches the seal when a seal exists.

That gives four properties:

- Editing a payload breaks that entry and every hash after it.
- Deleting an entry leaves a hole in the sequence.
- Reordering entries breaks the `prev_hash` links.
- Rebuilding the chain after an edit requires the key, which is not in the database.

`POST /api/cases/{id}/status` with `closed` seals the case in the same transaction that appends the status change.

## DNS listener

The listener answers only for names under the configured zone, only for `A` queries, and only for the label form `<token-id>.<zone>`. A registered, active DNS token gets the sinkhole address with a 60 second TTL, so a resolver re-resolves and produces another signal. Everything else gets `NXDOMAIN`, including tokens of other kinds and retired tokens.

Queries are answered before the hit is written, so a slow database never delays a resolver, and a hit that fails to record still gets an answer.

## Concurrency and failure behaviour

- SQLite in WAL mode with a 5 second busy timeout. Ingest takes a write lock per hit; the analyst pages read.
- Webhook delivery happens after commit and never blocks or fails a hit. Delivery failure is recorded on the alert row.
- The DNS listener catches per query exceptions so one bad packet cannot stop the loop.
- On startup the schema is created if missing and the service logs a warning while any signing key is a development default.

## Deployment shape

One process, one volume for the SQLite file, one UDP port for DNS, one TCP port for HTTP behind a TLS terminating proxy. Scale up rather than out: the design assumes a single writer, and the evidence chain assumes a single sequence per case.
