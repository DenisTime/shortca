# shortca

[![ci](https://github.com/DenisTime/shortca/actions/workflows/ci.yml/badge.svg)](https://github.com/DenisTime/shortca/actions/workflows/ci.yml)

**A small ACME CA for short-lived certificates, built to be killed.**

Certificate lifetimes are collapsing. Public TLS certificates are dropping to 200, then 100, then 47 days
(CA/Browser Forum ballot SC-081), and Let's Encrypt already offers 6-day certificates. Inside a company,
certificates that live for hours make revocation almost unnecessary. But a short life only works if
renewal never stalls: when the CA hiccups at the wrong moment, the next expiry is minutes away, not months.

shortca is an RFC 8555 (ACME) server, so standard clients work with it. It is tested with cert-manager and
with `golang.org/x/crypto/acme`. It is built and tested around one claim: **you can SIGKILL the CA in the
middle of renewals, repeatedly, and no client ever holds an expired certificate.**

```
00:36:19  chaos for 6 minutes: the shortca process is SIGKILLed every 60s
00:36:19  killed shortca (#1); revisions: app 1, wild 1
00:37:23  killed shortca (#2); revisions: app 2, wild 1
00:38:27  killed shortca (#3); revisions: app 3, wild 2
00:39:27  killed shortca (#4); revisions: app 3, wild 2
00:40:31  killed shortca (#5); revisions: app 4, wild 3
00:41:36  killed shortca (#6); revisions: app 5, wild 3
00:42:24  summary app: CA killed 6 times; revisions 1 -> 6 (5 renewals); expired observations: 0
00:42:24  summary wild: CA killed 6 times; revisions 1 -> 4 (3 renewals); expired observations: 0
00:42:24  PASS: both certificates never expired, kept renewing, chains verify against the same root
```

That is cert-manager in a kind cluster renewing two 1-hour certificates every minute or two, with External
Account Binding required, while the shortca process is SIGKILLed every 60 seconds: `app.demo.test` through
real HTTP-01 validation via Contour, and `*.demo.test` through `dns-01`, with the TXT records written into
BIND by cert-manager's RFC 2136 solver. It runs in CI on
every push to main and every pull request.

## What the testing found

Each of these was a real bug, and the first fix for each one was wrong or incomplete until a test showed it.

**1. Orders kept in memory.** The first design said "after a restart, a client just creates a new order".
The in-process chaos test agreed, because its client did exactly that. The kind demo then ran cert-manager
against it:

```
"failedIssuanceAttempts": 1,
"message": "The certificate request has failed to complete and will be retried: Failed to wait for order
            resource ... order is in \"errored\" state: Failed to retrieve Order resource: 404 ... no such order",
```

The CA had been killed 4 seconds into a renewal. **cert-manager treats a vanished order as a failed
issuance and backs off for an hour.** For a 1-hour certificate, that backoff is longer than the certificate
has left. Orders, authorizations and challenges are now persisted, and a validation in flight is resumed at
startup.

**2. The chaos tests were not crashing anything.** An independent review pointed out two problems:
- the in-process "kill" closed the listener but let handlers already running finish their writes;
- the kind demo deleted the pod, which sends SIGTERM, so shortca shut down gracefully.

Under a real crash, a kill between an order's `processing` and `valid` states left it stuck forever: the CSR
existed only in memory. That ends in the same 404 an hour later. Now the CSR is persisted with the move to
`processing`, and a restart finishes the issuance.

Both chaos tests now SIGKILL a real process: the test binary re-executes itself as the CA. After the chaos,
the in-process test kills the CA once more and asserts that nothing is left `processing`. Its clients
simply re-order after a timeout, which on its own would hide a stuck order; cert-manager does not.

**3. Expiry with no crash at all.** shortca's own HTTPS certificate was issued once, at start, for 90 days.
On day 90 every client would fail TLS, renewals would stop, and every certificate would expire. It is now
renewed in place at 2/3 of a 7-day lifetime. The intermediate (3 years) is rotated from the root with a
third of its life left; the previous one is kept, so the certificates it issued can still be revoked and
queried.

**4. Backdating.** Certificates are backdated for client clock skew. A fixed minute made a 10-second
certificate expire before it was issued. Skew is now `min(1 minute, lifetime/10)`.

## How the reliability works

- **Renew early, and know the margin.** shortca's ARI window (RFC 9773 `renewalInfo`) runs from 2/3 to 3/4
  of the lifetime. The margin that leaves must exceed the worst CA outage plus the time a renewal takes.
  The in-process chaos test makes that concrete: 12-second certificates, renewed at 2/3, leave a 4-second
  margin while the CA is SIGKILLed every 2.5 seconds. With 10-second certificates and a kill every 2
  seconds, one run under full-suite load had a certificate expire 4 ms before its renewal landed.
- **Nothing that matters lives only in memory.** The root, the intermediate, and every account, order,
  authorization, challenge and issued certificate is a file, written atomically (temp file, fsync, rename,
  directory fsync). A restart finishes whatever the crash interrupted: validations and issuances. The root
  never changes, so every client's trust bundle stays valid.
- **Nonces are the exception, by design.** On a single replica they are single-use and die with the
  process, so after a restart clients get `badNonce` and retry (RFC 8555 §6.5); with a database they are
  shared by every replica. Client retry backoff matters here:
  `x/crypto/acme` defaults to 1 s, 2 s, 4 s. That is irrelevant for real lifetimes, but it would eat a
  12-second certificate's renewal window, so the test clients use 100 ms.

## Several replicas, one database

```
09:27:48  chaos for 8 minutes: a random one of the 3 shortca replicas is SIGKILLed every 20s
09:27:48  killed shortca-557d4bd65-ggmkg (#1); revisions: app 1, wild 1
09:28:10  killed shortca-557d4bd65-5jn24 (#2); revisions: app 1, wild 1
09:28:32  killed shortca-557d4bd65-57whm (#3); revisions: app 2, wild 1
          … 18 more kills, one every ~22 s …
09:35:25  killed shortca-557d4bd65-t92r2 (#22); revisions: app 7, wild 4
09:35:46  killed shortca-557d4bd65-rp4mg (#23); revisions: app 7, wild 5
09:35:52  summary app: CA killed 23 times; revisions 1 -> 7 (6 renewals); expired observations: 0
09:35:52  summary wild: CA killed 23 times; revisions 1 -> 5 (4 renewals); expired observations: 0
09:35:52  PASS: both certificates never expired, kept renewing, chains verify against the same root
```

That is the same demo with `MODE=ha`: three shortca replicas on PostgreSQL (on a persistent volume, its
password given through `PGPASSWORD` from a Secret, never on a command line) behind a Service, a random one
SIGKILLed every 20 seconds. With `--database-url` and `--kek-file`, shortca runs as any number of active
replicas:

- **Everything is shared.** Accounts, orders, authorizations, certificates and nonces live in the database (a
  nonce from one replica works once, on any replica). So does the CA itself: the root and the intermediates,
  with their private keys sealed with AES-256-GCM under the key-encryption key, which never enters the
  database. Replicas starting together on an empty database create one root, under an advisory lock, and an
  intermediate rotated by one replica is picked up by the others within a minute.
- **Unfinished work has a lease.** The replica that starts a validation or an issuance leases it (20
  seconds, renewed when the check actually starts). Every replica looks for expired leases every 2 seconds
  and finishes that work, using `FOR UPDATE SKIP LOCKED` so concurrent claims split it. A result is written
  only by the holder of the current lease token, so a replica that was merely paused cannot overwrite a newer
  result. A restarted replica takes back its own unfinished work at once: its replica ID is its pod name,
  which survives a container restart.
- **The same transitions.** Every state change is a row-locked transaction with the file store's guards,
  and one contract test suite runs against both stores.
- **Outages are answered, not hung.** With the database down, requests fail within seconds with a 503
  (ACME clients retry those) that names no database; service resumes by itself when it comes back.
- **The limit.** PostgreSQL is now the single point of failure: run it highly available (CloudNativePG or a
  managed service). The new-account rate limit counts per replica.

## Proven, not claimed

| Test | What it proves |
|---|---|
| **Conformance** | A full issuance driven by `golang.org/x/crypto/acme`, an independent ACME client: register, order two names, real HTTP-01 validation, finalize, download, ARI, revoke. The chain verifies to the root. |
| **Rejections** | Raw hand-signed JWS requests: a replayed nonce, a URL for another endpoint, `jwk` where `kid` is required and the reverse, an unknown account, an alg/key mismatch, finalizing before ready, a CSR naming something extra, IP identifiers and misplaced wildcards (`*.test`, `a.*.b.test`), validity windows longer than the maximum. The JOSE parser's own tests add an unknown `crit`, trailing data, case-variant member names and oversized RSA keys. |
| **External Account Binding** | `x/crypto/acme` registers with a valid binding. Refused: no binding when one is required, an unknown key ID, the wrong HMAC key, `alg: none` or a signature algorithm, the URL of another endpoint, a valid binding carrying someone else's key (mutation-checked), and bindings with case-variant or duplicate members, a `crit` header or an `ALG` header (bindings go through the same strict JWS parser as every request). Revocation by an account authorized for only some of the names, or with expired authorizations, is refused too. |
| **Hostile HTTP-01** | A wrong body, a 404, a 2 MB body, a redirect loop, a redirect to another port, a redirect off the challenge path, a responder that never answers. Each marks the challenge and order invalid. Errors carry neither the redirect target nor the raw network error. |
| **dns-01 and wildcards** | `x/crypto/acme` gets a `*.w.test` certificate through `dns-01` against an in-process DNS server, and it verifies for `api.w.test`. A stale record beside the right one, a record split into several strings, and a CNAME chain answered in one response all validate. A wrong value, NXDOMAIN, SERVFAIL and a resolver that never answers fail within the timeout, with errors that name no resolver; a truncated UDP answer is retried over TCP. A wildcard offers only `dns-01`; `*.test` and wildcards in other positions are refused; an authorization for `w.test` cannot revoke a `*.w.test` certificate. |
| **Crashes** | An order and a validation interrupted by a SIGKILL complete after the restart. So does an order a crash left between `processing` and `valid`; the test reproduces that on-disk state exactly. A crash in the middle of rotating the intermediate is finished at the next start. |
| **Chaos (in-process)** | 4 clients, 12-second certificates, the CA process SIGKILLed every 2.5 s for 36 s: `CA killed 15 times; renewals per client: 5,5,5,5; expired certificates held: 0`, and nothing left `processing`. The clients renew on their own timer at 2/3 of the lifetime, the start of the ARI window. They do not poll ARI. |
| **Store contract** | One suite runs against the file store and PostgreSQL: accounts, orders, authorizations, persistence across a restart, sweeping, pruning bounds, leases. Twenty racing transitions have exactly one winner (mutation: without the row lock, four). |
| **Leases** | A validation whose lease is taken over while it runs does not write its result. On PostgreSQL, a replica finishes a dead replica's validation once its lease expires, and never touches it before. A replica paused inside an issuance is overtaken by another: its late write is refused and its own certificate deleted, the order keeps the other replica's certificate, and its client still gets the order (200), not a 4xx that cert-manager would count as a failure. A claim takes at most 100 items, so a restarted replica does not grab more than it can work on. An authorization deactivated mid-validation is not validated again. Each mutation-checked. |
| **CA in the database** | No row holds a private key in the clear, and a wrong key-encryption key is refused. Three replicas bootstrapping at once create one root (mutation: without the advisory lock, different roots). A rotation by one replica is adopted by another. |
| **Database outage** | A 503 within the operation timeout, no database detail in the problem, and recovery without a restart. |
| **HA chaos (in-process)** | 3 replica processes on one database behind a load balancer, a random one SIGKILLed every second for 36 s, 4 clients with 12-second certificates, 200 ms of HTTP-01 latency: `35 SIGKILLs; renewals per client: 4,4,4,4; expired certificates held: 0; requests served per replica: 69, 65, 74`, and nothing left unfinished. Every other victim comes back under a new replica ID, as a new pod would, so other replicas must take its unfinished work over (mutation: if no replica takes another's expired lease, work stays unfinished). |
| **Chaos (kind + cert-manager)** | The runs above, single and HA, both in CI. It asserts at least 3 renewals, no expired certificate, the same root, and a served chain that verifies against it. With `renewBefore: 58m`, the renewal count is the real signal. |

Several of these were mutation-checked: disabling nonce reuse checks, URL binding, the HTTP-01 body
comparison, the issuance resume or the rotation recovery makes the suite fail.

## Protocol coverage

| RFC 8555 / RFC 9773 | Status |
|---|---|
| directory, `newNonce`, `newAccount` (including `onlyReturnExisting`), account update and deactivation | ✓ |
| External Account Binding (HS256/384/512), optionally required (`externalAccountRequired`) | ✓ |
| JWS: ES256, ES384, RS256, EdDSA; `jwk`/`kid` rules; `url` binding; single-use nonces; `badSignatureAlgorithm` with `algorithms` | ✓ |
| `newOrder` (DNS identifiers and wildcards, `notBefore`/`notAfter`), orders list, authorizations and their deactivation | ✓ |
| `http-01`, and `dns-01` (the only challenge for a wildcard); one validation per authorization at a time | ✓ |
| `finalize` with CSR policy: exactly the order's names; P-256, P-384, Ed25519, or RSA of 2048 to 4096 bits | ✓ |
| certificate download (PEM chain), `revokeCert` (by the ordering account, by any account holding valid authorizations for every name, or with the certificate's key) | ✓ |
| ACME Renewal Information `renewalInfo` (RFC 9773); a revoked certificate is told to renew now | ✓ |
| `tls-alpn-01`, key rollover | not yet |

## Try it

```sh
go install github.com/DenisTime/shortca/cmd/shortca@latest

shortca root  --state ./state > root.pem       # the CA is created on first use; trust this root
(umask 077; echo "team-a $(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')" > eab-keys)   # kid and HMAC key
shortca serve --state ./state --tls-names ca.internal --lifetime 24h --require-eab --eab-keys eab-keys
# ACME directory: https://ca.internal:14000/directory
```

For `dns-01` (and so for wildcards), shortca looks up `_acme-challenge.<name>` TXT records. Point
`--dns-resolver host:port` at the zone's authoritative server: a caching resolver may still hold the "no such
record" answer from before the record was published. One resolver serves every lookup, so it must answer for all the zones you issue
in. A CNAME (delegating `_acme-challenge` to another zone) works only when the resolver returns the whole chain,
as a recursive resolver does; an authoritative server without recursion answers it with the CNAME alone, and
the validation fails.

shortca serves HTTPS with a certificate from its own CA, renewed in place. To serve one managed elsewhere
(cert-manager writing a Secret, say), pass `--tls-cert` and `--tls-key`: the files are re-read every 30
seconds and reloaded when they change; a pair that fails to load is logged and the last good one keeps
serving. Issued certificates are kept for `--cert-retention` (30 days) after they expire, then pruned.
Pruning cannot be turned off (use a long retention); certificates issued before the expiry index existed
have no entry in it and are kept.

With cert-manager:

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: {name: shortca}
spec:
  acme:
    server: https://shortca.shortca.svc:14000/directory
    caBundle: <base64 of root.pem>
    privateKeySecretRef: {name: shortca-account}
    externalAccountBinding:       # with --require-eab
      keyID: team-a
      keySecretRef: {name: shortca-eab-hmac, key: secret}   # the base64url key
    solvers:
      - http01: {ingress: {ingressClassName: contour}}
```

Several replicas share one PostgreSQL database and a key-encryption key:

```sh
openssl rand -base64 32 > kek            # keep it like a CA key: it unseals the CA's keys
shortca serve --database-url postgres://shortca@db/shortca --kek-file kek --tls-names ca.internal \
              --require-eab --eab-keys eab-keys        # the same on every replica, behind one Service
```

`hack/kind-demo.sh up && hack/kind-demo.sh chaos` (or `MODE=ha hack/kind-demo.sh up`) builds the whole demo locally: kind, Contour (pinned),
cert-manager, and shortca on a persistent volume, with External Account Binding required. It also runs BIND as
the authoritative server for `demo.test`, so a `*.demo.test` certificate renews through `dns-01`: cert-manager's
RFC 2136 solver writes the TXT records with a TSIG-signed update, and shortca reads them from BIND.

## Security model

shortca is an **internal** CA. It validates names that resolve inside your network, so validation
targets may be private addresses. Anyone who can reach it can do the following, and no more:

- **Register an account, if you let them.** With `--require-eab`, registering needs a key the operator issued
  (External Account Binding; the demo and CI run this way). The binding must be MACed with that key and must
  carry the very key being registered, so a binding seen once cannot register anyone else's key. Without
  `--require-eab`, registration is open: capped at 10,000 accounts and 60 new accounts a minute, so put the
  CA behind a network policy.
  - **What an EAB key allows:** one key (say, one per team) registers any number of accounts, and the
    account cap and the per-minute limit are shared by all keys, so a team that registers in bulk can use up
    registration for everyone. Removing a key from `--eab-keys` stops new registrations with it; accounts it
    already bound keep working (each records its key ID).
- **Make the validator GET `http://<name>/.well-known/acme-challenge/<random token>` on port 80**, for names
  they ordered. Redirects are followed at most 10 times, and only to http, port 80, a host name (not an IP
  literal) and the same challenge path with no query, so a redirect cannot aim the request at another
  path or service.
- **Make shortca look up the TXT record `_acme-challenge.<name>`** at its resolver, for names they ordered
  (`dns-01`). Whoever can write that record can get a certificate for `<name>`, and for `*.<name>`: a wildcard
  is only as safe as the zone's update access (cert-manager's RFC 2136 solver needs a key that can write it).
- **Learn a coarse outcome:** whether the name resolved, whether port 80 accepted the connection, the HTTP
  status, whether a TXT record existed, and whether the body or record matched. That much is inherent to useful HTTP-01 errors. The requester never
  sees an IP address, a raw network error or the response body; the details go to the server log.
- **Use bounded resources.** Each account may hold 300 orders (orders expire after an hour). The whole CA
  holds at most 10,000 orders and 50,000 authorizations, and runs at most 64 validations at once. RSA keys
  must be 2048 to 4096 bits with e = 65537, checked before any signature, so a huge key cannot burn CPU.
  Past a limit, requests get `rateLimited` with `Retry-After`.

The root and intermediate keys are stored mode 0600 in the state directory, or, with `--database-url`, sealed
with AES-256-GCM under the key-encryption key, each bound to its name. The root key stays online, because
shortca rotates its own intermediate. Protect that volume like the CA it is. With a database, protect the
key-encryption key *and* the database: the database never sees a private key in the clear, but write access
to it is enough to mint certificates (an attacker could insert a valid authorization) without any key.

## Scope

- **Not included:**
  - certificate transparency;
  - CRL or OCSP (revocations are recorded and reflected in ARI; short lifetimes are the revocation story);
  - high availability of PostgreSQL itself.
- **Not automated:** replacing the root itself, which is valid for 10 years.
- **Roadmap:** ARI-driven renewal in the demo.

MIT licensed.
