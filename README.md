# Sharak

Sharak is a canary token service. You plant a token where it does not belong: a document only a careless insider would open, a DNS name only a recon script would resolve, a cloud key only a compromised pipeline would use. When something touches it, Sharak records the hit, decides whether it looks like a scanner or a person, folds repeats together, opens a case, and seals the evidence so the record still holds later.

It is a single ASP.NET Core process on .NET 10 with SQLite. No external database, no message broker, no cloud account, no third party service.

```
plant a token  ->  something uses it  ->  hit  ->  classification  ->  dedup
                                                             |
                                                     case + alert
                                                             |
                                              evidence chain, sealed on close
```

## What it does

- **Three token types.** A document token is a URL that serves a decoy page and a tracking pixel. A DNS token is a hostname under the service zone that is detected when it is resolved. A cloud token is an access key pair shaped like a long lived provider key, detected when it is presented to the token endpoint or delivered by a CloudTrail style event.
- **Classification.** Each hit is scored from the token type, user agent, network class, interaction depth, token age and the history of the source, then labelled and given a severity. A scanner lands Low. A rendered browser, or any use of a cloud key, reaches High or Critical on its own.
- **Deduplication.** Repeats from the same token, source, stage and time window collapse into one row with an occurrence count. A repeat that classifies stronger than the first one raises the row and the case instead of being swallowed.
- **Source correlation.** One open case per token and source. When a single source touches three distinct tokens inside the window, a campaign case opens and later hits from that source attach to it.
- **Alerts.** A row for every case open and every escalation, plus an optional webhook.
- **Evidence.** Every case carries an append only chain, each entry HMAC linked to the one before it under a key held outside the database. Closing a case records a seal. Editing or deleting a row in SQLite is detectable, and there is a test that proves it.
- **Analyst view.** Server rendered pages for the dashboard, cases, case detail with the evidence chain and its verification result, tokens and alerts. A JSON API mirrors all of it.

## Requirements

.NET SDK 10.0 or later. Nothing else.

```bash
dotnet --version    # 10.0.x
```

## Run it

```bash
git clone <this repo> sharak && cd sharak
dotnet build
dotnet run --project src/Sharak
```

Then open <http://localhost:5080>. The DNS listener binds `udp/5353` by default so the service runs without root. The SQLite file is `src/Sharak/canary.db`.

Run the tests:

```bash
dotnet test
```

## Worked example

With the service running, `./scripts/demo.sh` registers one token of each kind, triggers them, and prints the cases and the evidence verification result. This is its real output from a local run:

```
1. Register a document token, a DNS token and a cloud credential
  document token : http://localhost:5080/t/tkmjsfoa34e5upvacxqplh
  dns token      : tkbgomxsvmsi7hmgqfo3tq.canary.test
  cloud key      : AKIA7L3A... / ...Tvh    (generated locally, shown truncated)

2. An automated fetcher opens the document
  http 200

3. A browser opens the same document, then loads the tracking pixel
  http 200
  http 200 (image/png)

4. The DNS token is resolved
  tkbgomxsvmsi7hmgqfo3tq.canary.test -> 10.66.0.1

5. The cloud key is presented to a token endpoint
  http 403
  provider replied InvalidClientTokenId

6. Cases
  severity  kind      hits  title
  critical  campaign     1  Multiple canary tokens triggered from 127.0.0.0/24
  critical  token        2  url token tkmjsfoa34e5upvacxqplh used from 127.0.0.0/24
  medium    token        1  dns token tkbgomxsvmsi7hmgqfo3tq used from 127.0.0.0/24

7. Evidence chain for every case
  case_99b08620f1b901f0 valid entries=3 head=1a2440ef28edbdc2...
  case_ffa7651b720cdff4 valid entries=5 head=d5b5a407faa1267d...
  case_c42174ad774d20f5 valid entries=2 head=12efb88ecb82356b...
```

Sharak issues that key pair itself: `TokenFactory` mints the access key id and secret when a
cloud token is registered, and there is no provider account behind them. The worked example
shows them truncated, and the full values stay in the local database the demo created.

The same flow by hand, one step at a time:

```bash
# register a document token
curl -s -X POST http://localhost:5080/api/tokens \
  -H 'X-Admin-Key: dev-admin-key-change-me' -H 'Content-Type: application/json' \
  -d '{"kind":"url","label":"Finance shared drive, supplier pack"}' | jq .
# -> {"id":"tk...","artifact":"http://localhost:5080/t/tk...", ...}

# trigger it the way a person would
curl -s -o /dev/null -w '%{http_code}\n' \
  -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36' \
  http://localhost:5080/t/<token-id>

# see the case
curl -s http://localhost:5080/api/cases | jq .
curl -s http://localhost:5080/api/cases/<case-id> | jq .
curl -s http://localhost:5080/api/cases/<case-id>/evidence/verify | jq .
```

The DNS token without owning a domain:

```bash
curl -s -X POST http://localhost:5080/api/tokens -H 'X-Admin-Key: dev-admin-key-change-me' \
  -H 'Content-Type: application/json' -d '{"kind":"dns","label":"wiki host"}' | jq -r .artifact
dig @127.0.0.1 -p 5353 <token-id>.canary.test A +short
# 10.66.0.1
```

Prove the evidence property yourself. `scripts/tamper-demo.sh <case-id>` edits one evidence row directly in SQLite with a plain `UPDATE`, then asks the service to verify the case again:

```
Before:  {"valid": true,  "entries": 5, ...}
After:   {"valid": false, "failure": "entry hash does not match its content", "failureSeq": 2, ...}
```

## Configuration

Everything lives under the `Sharak` configuration section, so environment variables work without a rebuild (`Sharak__DnsPort=53`).

| Key | Default | What it does |
| --- | --- | --- |
| `Zone` | `canary.test` | Zone the DNS listener answers for |
| `DnsPort` | `5353` | UDP port for the listener; 53 in production |
| `DnsAnswer` | `10.66.0.1` | Sinkhole address returned for every token lookup |
| `PublicBaseUrl` | `http://localhost:5080` | Base URL printed in a URL token |
| `DedupWindowSeconds` | `600` | Repeat window for the same token, source and stage |
| `CampaignTokenThreshold` | `3` | Distinct tokens from one source before a campaign case |
| `CampaignWindowHours` | `24` | Window for that count |
| `InteractionWindowSeconds` | `15` | How soon a pixel after a page counts as the same interaction |
| `AdminKey` | `dev-admin-key-change-me` | Required in `X-Admin-Key` on mutating API calls |
| `EvidenceKey` | dev value | HMAC key for the evidence chain. Must not be stored with the database |
| `CloudTrailHmacKey` | dev value | Shared secret for the CloudTrail delivery path |
| `AlertWebhookUrl` | empty | Optional webhook for case alerts |
| `DatabasePath` | `canary.db` | SQLite file |
| `ExtraHostingRanges` | empty | Extra CIDRs to treat as hosting space, comma separated |

The service logs a warning at startup while any of the three keys is still the development default.

## HTTP surface

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/t/{id}` | Document token: records a `page` hit, returns the decoy document |
| GET | `/t/{id}/pixel.png` | Document token: records a `pixel` hit, returns a 1x1 image |
| POST | `/sts` | Cloud credential endpoint, records the use, answers like a provider refusing an invalid key |
| POST | `/ingest/cloudtrail` | CloudTrail style delivery, HMAC signed with `X-Sharak-Signature` |
| GET | `/api/health` | Liveness and database path |
| GET, POST | `/api/tokens` | List tokens, register a token (admin key) |
| POST | `/api/tokens/{id}/retire` | Retire a token (admin key) |
| GET | `/api/cases` | Cases, optional `?status=` filter |
| GET | `/api/cases/{id}` | Case, hits, evidence and verification in one response |
| POST | `/api/cases/{id}/status` | `open`, `acknowledged` or `closed`; closing seals the chain (admin key) |
| GET | `/api/cases/{id}/evidence` | The chain |
| GET | `/api/cases/{id}/evidence/verify` | Recompute and compare |
| POST | `/api/cases/{id}/seal` | Seal without closing (admin key) |
| GET | `/api/alerts` | Alert log and delivery state |
| GET | `/api/sources` | Sources seen, with hit and token counts |

## Project layout

```
src/Sharak/
  Data/            SQLite connection, schema, pragmas
  Domain/          token kinds and severity
  Tokens/          token generation, registration, lookup
  Ingestion/       source reputation, classification, the ingest path
  Correlation/     case creation, attachment, escalation
  Evidence/        HMAC linked evidence chain and seals
  Alerts/          alert rows and webhook delivery
  Dns/             DNS wire format and the UDP listener
  Endpoints/       HTTP ingest paths and the JSON API
  Pages/           analyst pages
tests/Sharak.Tests/
  UnitTests.cs     token material, reputation, classification, DNS wire format
  IngestTests.cs   ingest, dedup, correlation, evidence integrity
  ApiTests.cs      HTTP paths and the analyst pages
  DnsTests.cs      the listener over a real socket
scripts/
  demo.sh          the worked example above
  tamper-demo.sh   edit the database, watch verification fail
docs/
  architecture.md  components, data model, flows, tradeoffs
  threat-model.md  assets, actors, threats, residual risk
  limitations.md   what this design does not do
```

## Analyst view

The dashboard shows token counts, open cases, the evidence verification result for every case, and recent hits with their classification and confidence.

![Dashboard](docs/images/dashboard.png)

A case carries its hits, the strongest classification seen, and the evidence chain with the verification result. Closing the case seals the chain.

![Case detail](docs/images/case-detail.png)

## Further reading

- [docs/architecture.md](docs/architecture.md)
- [docs/threat-model.md](docs/threat-model.md)
- [docs/limitations.md](docs/limitations.md)

## License

MIT. See [LICENSE](LICENSE).
