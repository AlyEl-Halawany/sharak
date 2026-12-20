# Limitations

What this build does not do, and what a production deployment would need instead.

## Token types

1. **The DNS token needs a delegated zone to be useful outside a lab.** The listener answers for `<token>.<zone>` on a UDP port. In production that means a real domain with `NS` records pointing at this host, a public address, port 53, and usually more than one nameserver. The demo proves the mechanism against `127.0.0.1:5353` and nothing more. It does not prove reachability from the internet, and it does not exercise the resolver behaviour that matters (caching, forwarding, `SERVFAIL` retries).
2. **The DNS listener speaks the minimum.** `A` queries over UDP, one question, no EDNS, no truncation and therefore no TCP fallback, no DNSSEC, no `AAAA`, no `TXT`. A resolver that needs any of those will get a poor answer.
3. **The cloud credential is only detected where it is used.** The key is not a provider key: it authorises nothing. Detection needs either the CloudTrail delivery path configured (which requires a real cloud account, an event rule and a shared secret) or an attacker who presents the key to `/sts`. If the key is used against a provider that is not instrumented to deliver to this service, nothing is recorded.
4. **`/sts` is a decoy, not a provider.** It parses the credential out of the authorization header or the `X-Amz-Credential` query parameter and refuses. It does not implement signature verification, sessions, or any provider API, and it should never be presented to anyone as an identity service.

## Detection quality

5. **Classification is heuristics over request facts.** User agents are trivially forged, and the scanner list is a fixed set of substrings. The weights are tuned for the demo cases in the tests, not for a specific environment's traffic. Expect to retune after the first weeks of production noise.
6. **Deduplication uses fixed windows.** The key includes `floor(epoch / window)`, so a burst that straddles a window boundary produces two rows. That is deliberate (it bounds the row count without a background job) but it is visible in the hit count.
7. **A repeat hit keeps the first classification unless the new one is stronger.** That is an improvement over first-hit-wins, but a repeat that classifies weaker does not lower the stored row either. The row records the strongest classification seen inside the window, not every classification.
8. **Source correlation is address based.** `/24` for IPv4, `/64` for IPv6. Cloud address rotation splits one actor across many cases; a shared NAT or CI egress merges unrelated users into one. No ASN, no token-set analysis, no graph across cases.
9. **No allow list for known good sources.** An internal vulnerability scanner that resolves the DNS token will open cases. The reputation list only subtracts points; it never suppresses.

## Evidence

10. **The evidence key lives next to the database.** The chain resists edits by someone with database access only. Someone with the host has both the database and the configuration, and can rebuild a consistent chain under a new key. Verification also trusts the local seal, so a copied seal elsewhere is the only real anchor.
11. **Deletion of a whole case is not detected.** Verification can only report on evidence that exists. Deleting a case row removes the thing that would have been verified.
12. **Evidence is append only and there is no retention story.** There is no expiry, no redaction and no erasure path. That conflicts with a data protection regime that expects deletion on request. Sealing does not help; it makes deletion detectable, which is the opposite of what an erasure request needs.

## Operations

13. **The analyst view has no authentication.** The pages and the read API are open to anyone who can reach the port. Put them behind an authenticating proxy, or bind to loopback, before exposing the service anywhere.
14. **The admin key is a shared secret in configuration.** No rotation, no per-operator identity, no audit of which human used it. Case status entries record `api` or `analyst`, not a person.
15. **No rate limiting, quotas or request size limits** on the ingest paths, and no back pressure when the write lock is contended. Unknown tokens are rejected without a write, which is the only cheap brake.
16. **Single node, single writer.** SQLite in WAL mode with a 5 second busy timeout. There is no replication, no failover and no health signal outside the process. A dead service detects nothing and nothing notices.
17. **Alerting is one webhook with no retry.** Delivery failure is recorded on the alert row and never retried. There is no queue, no dead letter, no paging integration.
18. **No pagination.** The API caps lists at 200 rows and the pages render whatever they get. Fine for a demo, not for a year of cases.
19. **Time comes from the host clock.** Hit and evidence timestamps are the local clock. Clock drift is not detected, and a host with a wrong clock writes wrong evidence.

## Data handling

20. **User agents and source addresses are stored in full**, along with a JSON detail blob per hit (accept, referer, language, action). There is no minimisation, no field level encryption and no access control on the database file.
21. **Cloud secrets are shown once and stored only as a SHA-256 hash.** A lost secret cannot be recovered, only reissued. That is intentional, but it means a token cannot be re-displayed to an operator who needs to re-plant it.

## Testing

22. **Tests run against SQLite and loopback.** They cover the pipeline, the chain, the API and a real UDP query, but they do not cover a real resolver, a real cloud delivery, a proxy in front of the app, or concurrent load beyond what a handful of parallel tests produce.
23. **No load or soak test.** The claim that the design is fine at low volume is an argument, not a measurement.
