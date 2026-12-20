# Threat model

This is the threat model for Sharak as implemented here: a single node service on SQLite, with the ingest paths, classification, correlation and evidence chain described in [architecture.md](architecture.md). It is written to be useful to the person operating it, so it says plainly where the design holds and where it does not.

## What the service is for

Three outcomes, in order of importance:

1. **A use of a planted token is noticed.** The token exists to be touched, so the failure that matters is a touch that never becomes a case.
2. **The record of that use survives.** A case is only worth something if it can be handed to someone else, weeks later, and still be trusted.
3. **The noise does not bury the signal.** A service that alerts on every scanner gets muted, and a muted service detects nothing.

Everything below is judged against those three.

## Assets

| Asset | Why an attacker wants it |
| --- | --- |
| Token ids and cloud secrets | A token id that is known can be avoided; a secret that is known can be planted to frame someone |
| Hit and case records | Deleting a hit erases the evidence of a use |
| The evidence chain and its key | Rewriting history in the case file, or discrediting the whole system |
| The admin key | Minting tokens, retiring tokens, closing cases |
| The analyst view | Reading which decoys exist, which is the reconnaissance an insider needs |
| Source and user agent data | Knowing what the service can see tells an attacker what to change |

## Actors

- **An external attacker who obtained a token.** Found a planted credential in a repository, a document, a CI variable, a paste, a phished mailbox. Wants to use it without being noticed, or wants to know whether it is real.
- **An insider.** Has legitimate access to the document store, the wiki or the pipeline. Is the actor the decoys are actually aimed at, and the one most likely to recognise a decoy.
- **A scanner.** Not an actor with intent. Crawls, brute forces and indexes. The main source of noise.
- **Someone with the database file.** Backup, snapshot, stolen disk, a compromised host, an over privileged operator. Can edit any row but does not have the configuration.
- **The operator.** Can do everything by design. The threat is mistake, not malice: a wrong close, a deleted token, a rotated key.
- **The cloud provider path.** Trusted for delivery of CloudTrail events, and only for that.

## Trust boundaries

| Boundary | What crosses it | How it is controlled |
| --- | --- | --- |
| Internet to `/t/{id}` and `/t/{id}/pixel.png` | Unauthenticated GET | Token id is the only credential, 100 bits, no other authority |
| Internet to `/sts` | Unauthenticated POST or GET with an authorization header | Access key id is the only credential; the answer is always a refusal |
| Internet to `/ingest/cloudtrail` | Event body plus `X-Sharak-Signature` | HMAC-SHA256 with a shared secret, constant time comparison |
| Resolver to the DNS listener | UDP query | Zone check, label check, token lookup, NXDOMAIN otherwise |
| Analyst to the pages and API | Session-less HTTP | `X-Admin-Key` on mutations only; the pages themselves are unauthenticated in this build |
| Process to the database | SQL | Parameterised everywhere; the schema is created on start |
| Process to configuration | Environment or appsettings | Holds the evidence key, admin key and CloudTrail secret |

## Threats

Each row states whether the current design prevents the technique, partially mitigates it, or does not address it.

| # | Technique | Status | Reasoning |
| --- | --- | --- | --- |
| T1 | Use a token once, from a residential address, with a real browser, and never return | **Fails to address** | This is the case the service is built to catch and it does catch it, but nothing stops the use itself. A single use is a detection, not a prevention. The case opens at High or Critical and the operator has one chance to act on it. |
| T2 | Use a token from a scanner-shaped client to be classified as noise | **Partially mitigated** | A scanner user agent drops 30 points. It does not hide the hit: the case still opens, at Low, and the pixel stage still fires if the document is rendered. An attacker who sends `curl` shaped requests and never renders the document gets a Low case and a real chance of being ignored during triage. This is the single most useful evasion against this service. |
| T3 | Use a token from a datacenter or hosting address | **Partially mitigated** | Hosting space costs 12 points, which is deliberate: most legitimate automated use of a leaked key comes from cloud infrastructure, and the cloud credential base weight is high enough that the use still lands High. |
| T4 | Trigger the same token repeatedly to bury the first hit | **Prevented for the case, not for the record** | Repeats inside the window collapse into one row with a count, so flooding adds noise to `occurrences` and nothing else. The count itself is visible, and the case keeps its first evidence entry. |
| T5 | Poison correlation by hitting many tokens from one source to force a campaign case | **Partially mitigated** | A campaign case is the intended outcome, so the "poison" is the feature. The real risk is the opposite: one shared NAT egress (an office, a CI provider, a VPN exit) makes unrelated users look like one actor. Normalising to `/24` makes that worse. |
| T6 | Evade correlation by rotating source addresses within a cloud region | **Fails to address** | Each `/24` becomes its own source and its own case. Address rotation across a region, which is trivial from cloud infrastructure, splits one actor into many cases. Correlating on an ASN or on a token set rather than an address would be the fix; it is not implemented. |
| T7 | Erase a hit by deleting the row from the database | **Partially mitigated** | Deleting a `hit_observed` evidence entry is detected, because the chain has a hole. Deleting the whole case, or the whole `evidence` table, is not detected by verification, because there is nothing left to verify against. The seal only helps if a copy of the sealed head exists somewhere the attacker does not control. |
| T8 | Edit a hit or evidence payload to remove a detail | **Prevented** | The HMAC link covers `prev_hash`, sequence, kind and payload. Editing one row invalidates that row and every hash after it, and rebuilding the chain needs the key. Proven by `TamperingWithAPayloadBreaksTheChain` and `scripts/tamper-demo.sh`. |
| T9 | Delete the last evidence entry of a sealed case | **Prevented** | The seal stores the head hash and the entry count. Removing the tail leaves a head that no longer matches the seal. Proven by `ASealedCaseNoticesEvidenceAddedAfterwards` for the additive case; the same comparison catches truncation. |
| T10 | Rebuild the whole chain after editing, with a new key | **Partially mitigated** | An attacker who has both the database and the configuration can produce a valid chain under a new key, and the verification endpoint has no independent trust anchor. Off site shipping of the seal, or signing with a key the application cannot read, is the fix. Documented in limitations. |
| T11 | Frame a colleague by planting a token and triggering it from their address | **Fails to address** | A token id is a bearer secret: whoever holds it can trigger it from anywhere, and the case records the source, not the person. The design deliberately records facts (address, user agent, time) rather than attributing them to a person. Any attribution in a report has to come from the network and identity logs around it. |
| T12 | Enumerate token ids to find live decoys | **Partially mitigated** | Token ids are 100 bits of CSPRNG output, so enumeration is not practical. The DNS listener does answer differently for a live token (sinkhole address) than an unknown one (NXDOMAIN), which leaks validity for a guessed label, but a guess is not feasible. |
| T13 | Use the admin key to close cases or retire tokens | **Not prevented, only recorded** | Closing a case appends a `status_changed` entry with the actor string `api` or `analyst`, which is not an authenticated identity. Anyone with the admin key can close a case; the record will show the case was closed, not who did it. |
| T14 | Flood the ingest endpoints to fill the database | **Fails to address** | There is no rate limiting, no request size cap on the CloudTrail body beyond the server default, and no per source quota. Unknown tokens are rejected without a write, which is the only brake. |
| T15 | Exhaust the service with expensive requests | **Fails to address** | Every hit opens a write transaction and runs several queries. A sustained write load from one source will slow ingest for everyone. SQLite serialises writers by design. |
| T16 | Read the analyst view to learn which decoys exist | **Fails to address in this build** | The pages and the read API have no authentication. Deployment guidance is to put them behind an authenticating proxy, but the application does not enforce it. |
| T17 | Use the leaked cloud key somewhere real | **Prevented** | The key is not a provider key. It exists only in this database, it authorises nothing, and presenting it to the token endpoint returns the same refusal a provider gives for an invalid key. The only thing it can do is produce a detection. |
| T18 | Forge a CloudTrail delivery to create a false case | **Prevented for authenticity, not for replay** | The body is HMAC signed and compared in constant time, so a delivery without the shared secret is rejected with 401. A captured, correctly signed body can be replayed: there is no timestamp window or nonce check. Replays only produce duplicates inside the dedup window. |
| T19 | Resolve the DNS token through a resolver the service cannot see | **Fails to address** | Detection depends on the query reaching this listener. If the zone is not delegated to it, or the query is answered from a cache, nothing is recorded. The 60 second TTL limits caching but does not eliminate it. |
| T20 | Deny detection by taking the service down | **Fails to address** | Single node, no replication, no heartbeat. A dead service detects nothing, and nothing reports that it is dead. A heartbeat with an external monitor is the obvious missing piece. |

## Where this design is weak

Stated plainly, because an operator needs to know before trusting a case file:

1. **Deletion is weaker than editing.** Editing is caught by the chain. Deleting a case row, or the evidence table, is not, unless a copy of the seal lives elsewhere.
2. **The trust anchor is the configuration.** The evidence key and the database sitting on the same host means one compromised host defeats both. Real tamper evidence needs the seal shipped somewhere the application cannot rewrite.
3. **A scanner that behaves like a person is invisible, and a person who behaves like a scanner is muted.** Classification is heuristics over request facts. T2 is the evasion to expect.
4. **Correlation is address based.** `/24` for IPv4 and `/64` for IPv6 handles rotation within a network badly and shared egress badly, in opposite directions.
5. **The analyst surface has no identity.** Closing a case is an action with no authenticated actor behind it.
6. **The DNS path is the least reliable.** It depends on delegation, on cache misses, and on the listener being reachable from wherever the attacker resolves from.

## Assumptions

- The host running the service is not already compromised. If it is, the evidence key is available and the chain proves nothing.
- The zone, if used, is delegated to this listener and the listener is reachable.
- The CloudTrail delivery path, if used, is configured to deliver every relevant event, and the shared secret stays out of the database.
- Operators understand that a case records a source and a client, not a person.
