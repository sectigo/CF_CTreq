# CF_CTreq [![Tests](https://github.com/sectigo/CF_CTreq/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/sectigo/CF_CTreq/actions/workflows/test.yml) [![Differential tests](https://github.com/sectigo/CF_CTreq/actions/workflows/differential.yml/badge.svg?branch=main)](https://github.com/sectigo/CF_CTreq/actions/workflows/differential.yml) [![Origin drift](https://github.com/sectigo/CF_CTreq/actions/workflows/drift.yml/badge.svg?branch=main)](https://github.com/sectigo/CF_CTreq/actions/workflows/drift.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sectigo/CF_CTreq/badge)](https://scorecard.dev/viewer/?uri=github.com/sectigo/CF_CTreq) [![Release](https://img.shields.io/github/v/release/sectigo/CF_CTreq)](https://github.com/sectigo/CF_CTreq/releases/latest) [![License: GPL-3.0](https://img.shields.io/github/license/sectigo/CF_CTreq)](LICENSE) [![Cloudflare Snippet](https://img.shields.io/badge/Cloudflare-Snippet-F38020?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/rules/snippets/)

## Contents

- [What is it?](#what-is-it)
- [Why is it needed?](#why-is-it-needed)
- [How does it work?](#how-does-it-work)
  - [Origin environment](#origin-environment)
  - [Rejection responses](#rejection-responses)
  - [Rejection reasons](#rejection-reasons)
    - [`method-not-allowed`](#method-not-allowed), [`body-too-large`](#body-too-large), [`invalid-json`](#invalid-json), [`chain-missing`](#chain-missing), [`entry-not-base64`](#entry-not-base64), [`entry-too-short`](#entry-too-short), [`entry-not-der`](#entry-not-der), [`cert-unparseable`](#cert-unparseable), [`poison-invalid`](#poison-invalid), [`precert-on-add-chain`](#precert-on-add-chain), [`cert-on-add-pre-chain`](#cert-on-add-pre-chain), [`psc-not-supported`](#psc-not-supported), [`issuer-mismatch`](#issuer-mismatch), [`cert-duplicated`](#cert-duplicated), [`algorithm-unsupported`](#algorithm-unsupported), [`root-not-accepted`](#root-not-accepted), [`key-blocked`](#key-blocked)
  - [Checks that are not done](#checks-that-are-not-done)
- [Deployment](#deployment)
  - [Accepted roots](#accepted-roots)
  - [Limits](#limits)
- [Monitoring rejections](#monitoring-rejections)
  - [Cloudflare dashboard](#cloudflare-dashboard)
  - [Logging the header](#logging-the-header)
  - [Elastic](#elastic)
  - [Grafana](#grafana)
- [Testing](#testing)
  - [Differential tests](#differential-tests)
  - [Running the snippet locally](#running-the-snippet-locally)
  - [Testing a deployed log](#testing-a-deployed-log)
    - [Rejections](#rejections), [Forwarding](#forwarding), [Resubmission](#resubmission)

## What is it?

CF_CTreq is an edge validator for Certificate Transparency (CT) log submissions (RFC 6962 and Static CT), implemented in JavaScript as a [Cloudflare Snippet](https://developers.cloudflare.com/rules/snippets/).  It rejects `add-chain` and `add-pre-chain` requests at the edge when the log would reject them anyway, and forwards everything else unchanged.

## Why is it needed?

A CT log's `add-chain` and `add-pre-chain` endpoints have to be open to anyone on the Internet: any CA, monitor or researcher must be able to submit a certificate, without authentication.  That openness means a log also receives a steady stream of requests that it can never accept: truncated or mangled JSON, chains that aren't valid base64 or DER, precertificates sent to the wrong endpoint, chains in the wrong order, and so on, from buggy clients, misconfigured CAs, scanners and deliberate abuse.  A single faulty client in a retry loop can send them by the million.

Every one of those requests costs the origin something, even though it will be rejected:

- **Capacity**: the origin reads the body, decodes the JSON and parses the certificates before it can reject the request, using the same CPU, memory, bandwidth and connections that valid submissions need.
- **Error logging**: rejected submissions are logged, sometimes with the whole request.  A large volume of malformed requests can bury real problems, inflate storage and alerting costs, or overwhelm the logging pipeline altogether.
- **Collateral damage**: if the origin has to shed load or apply rate limits, legitimate CAs can be slowed down or turned away along with the junk.

CF_CTreq stops these requests at the CDN edge instead, before they reach the origin:

- **It never turns away a valid submission.**  Each check mirrors the origin's own parsing and rejection criteria, so it only rejects requests that the origin would reject anyway (see [How does it work?](#how-does-it-work)), and it forwards everything else byte for byte.
- **It is cheap and fast.**  It runs as a Cloudflare Snippet, typically in about 0.05 ms per request, and well within a Snippet's 5 ms limit even for the largest requests (see [Limits](#limits)).
- **It helps submitters fix their mistakes.**  Each rejection says precisely what is wrong, as a JSON problem details object, with a reason code that links to its explanation below.
- **It makes the problem visible.**  The reason code is also in an `X-CTreq-Reject` header, so rejections can be counted and charted by cause (see [Monitoring rejections](#monitoring-rejections)), showing which clients are misbehaving and how.

## How does it work?

Requests to the `/ct/v1/add-chain` and `/ct/v1/add-pre-chain` endpoints are checked in the order of the [rejection reasons](#rejection-reasons) below, and are rejected at the first check that fails.  As the origin's router (Go's `http.ServeMux`, in TesseraCT, Sunlight and Trillian) does, each segment of the path is percent-decoded before matching, so e.g. `/ct/v1/add%2Dchain` is also checked.  All other requests (and valid submissions) are forwarded to the origin unchanged.  The limits mentioned below, and the [origin environment](#origin-environment), are set in the `CONFIG` object at the top of [`cf_ctreq.js`](src/cf_ctreq.js).

The body is interpreted as the origin would interpret it, so that the snippet neither rejects a request that the origin would accept nor checks a different chain from the one the origin would use.  For example, the `Content-Type` is not checked, the `chain` key is matched regardless of the case of its letters, and line breaks in base64 are ignored.

### Origin environment

The origins differ slightly in what they reject, so `CONFIG.environment` selects whose rejection criteria apply:

| `environment` | Rejects |
|---|---|
| `common` (default) | Only what TesseraCT, Sunlight and Trillian would all reject, so it is safe in front of any of them. |
| `tesseract` | What [TesseraCT](https://github.com/transparency-dev/tesseract) would reject (it uses Go's `encoding/json`, and Sunlight's [`chain`](https://github.com/FiloSottile/sunlight/tree/main/chain) verifier, since v0.3.0, which replaced its `lax509` package). |
| `sunlight` | What [Sunlight](https://github.com/FiloSottile/sunlight) would reject (it uses Go's `encoding/json`, and its own [`chain`](https://github.com/FiloSottile/sunlight/tree/main/chain) verifier, since v0.11.0). |
| `trillian` | What the [Trillian](https://github.com/google/certificate-transparency-go/tree/master/trillian) CT front end (CTFE) would reject (it uses Go's `encoding/json`, and `certificate-transparency-go`'s `x509` package). |

If one Snippet serves several logs that run different software, `CONFIG.logEnvironments` selects the environment for each log: it is a list of `[regular expression, environment, accepted roots]` entries, and a request uses the environment of the first entry whose regular expression matches its hostname followed by its path (e.g. `tiger2027h1.ct.sectigo.com/ct/v1/add-chain`), or else `CONFIG.environment`.  So a log can be identified by its hostname or by a path prefix.  The optional accepted roots are a list from `ACCEPTED_ROOTS` (see [Accepted roots](#accepted-roots)), which are only checked for logs that have one, e.g.:

```js
logEnvironments: [
  [/^(tiger|elephant)\d{4}h[12]\.ct\.example\.com\//, "trillian", ACCEPTED_ROOTS.example],
  [/^ct\.example\.com\/2027h1\//, "sunlight"],
],
```

It lists Sectigo's [logs](https://github.com/sectigo/CTLogs) by default (TesseraCT for Monument, Statue, Billboard and Standee, and Trillian for Elephant, Tiger, Dumbo and Tigger), each with its accepted roots (the production logs that accept submissions, Monument, Statue, Elephant and Tiger, all accept the same roots), which doesn't affect other logs.  They're grouped by the Cloudflare zone that they're in (`ct.sectigo.com` or `ctlabs.sectigo.com`), in conditions on `ZONE`, so that only each zone's snippet has them, and the generic snippet has none of them (see [Deployment](#deployment)).  Entries that aren't in such a condition are in every snippet.  A misspelt environment, here or in `CONFIG.environment`, or accepted roots that are neither a list nor a placeholder URL, makes the Snippet fail as soon as it is deployed.

All the origins parse the request body in the same way, but they differ as follows, so these checks depend on the environment:

| Request | TesseraCT | Sunlight | Trillian | `common` |
|---|---|---|---|---|
| `OPTIONS` (CORS preflight) | `method-not-allowed` | answered by Sunlight | `method-not-allowed` | forwarded |
| Body of more than 128 KiB, up to 512,000 bytes | accepted | `body-too-large` | accepted | forwarded |
| Body of more than 512,000 bytes, up to 512 KiB | accepted | `body-too-large` | `body-too-large` | forwarded |
| Certificate whose version is not v1, v2 or v3, or is not minimally encoded | `cert-unparseable` | `cert-unparseable` | accepted | forwarded |
| Certificate with two basicConstraints, keyUsage, extKeyUsage or CT Poison extensions | `cert-unparseable` | `cert-unparseable` | accepted | forwarded |
| Extension whose OID has an arc that is truncated, longer than 5 bytes, or 2<sup>31</sup> or more | accepted | accepted | `cert-unparseable` | forwarded |
| Extension whose OID is not minimally encoded (an arc with a leading `0x80` byte), e.g. a CT Poison one | compared byte for byte, so not the same OID | compared byte for byte, so not the same OID | decoded as if minimally encoded | forwarded, unless all would reject the request regardless |
| `[0]` (version) or `[3]` (extensions) whose declared length doesn't match the element inside it, or `[3]` containing something other than a `SEQUENCE` | `cert-unparseable` | `cert-unparseable` | length ignored, and such a `[3]` treated as absent | forwarded |
| Anything after an extension's value, after the `SEQUENCE` inside `[3]`, or between the public key, the unique IDs and the extensions, or after them | `cert-unparseable` | `cert-unparseable` | ignored, unless it is a malformed header (or an element with nothing after its header) after the public key | forwarded, unless all would reject the request regardless |
| Extensions in a v1 or v2 certificate | `cert-unparseable` | `cert-unparseable` | read, as in a v3 certificate | forwarded, unless all would reject the request regardless |
| The last certificate of a chain of two or more, which may be one of the log's roots | only checked as loosely as a root (see [`cert-unparseable`](#cert-unparseable)) | only checked as loosely as a root | checked like any other | forwarded, unless all would reject the request regardless |
| Precertificate issued by a Precertificate Signing Certificate | `psc-not-supported` | `psc-not-supported` | accepted | forwarded |
| Key or signature algorithm OID that is RSA or ECDSA only when decoded as if minimally encoded (an arc with a leading `0x80` byte) | `algorithm-unsupported` | `algorithm-unsupported` | accepted | forwarded |
| Certificate (not the last of two or more) signed with MD2 or MD5 with RSA | `algorithm-unsupported` | `algorithm-unsupported` | accepted | forwarded |
| Last certificate of two or more (which may be a root) signed with SHA-224 with RSA | accepted | accepted | `algorithm-unsupported` | forwarded |

In the `common` environment, the snippet checks the request against each origin's criteria, and only rejects it if all of them would, with the TesseraCT reason.  The environments model the current versions of the origins: Sunlight v0.11.0 or later, TesseraCT v0.3.0 or later (from when it uses Sunlight's `chain` verifier), and Trillian built with `certificate-transparency-go` v1.5.0 (which rejects non-RSA/ECDSA chains, and is its final release).  Deploy a snippet only once the logs in front of which it runs have been upgraded to these versions: with an earlier version, it might reject a request that the origin would accept.

### Rejection responses

Every rejection response has an `X-CTreq-Reject` header containing a short reason code, so that rejections can be analysed in Cloudflare logs.  The body is a JSON [problem details](https://www.rfc-editor.org/rfc/rfc9457) object (`Content-Type: application/problem+json`) whose `type` is `https://github.com/sectigo/CF_CTreq#` followed by the reason code (so the URL leads to that reason's description below), whose `title` is a short description, and whose `status` repeats the HTTP status code, e.g.:

```json
{"type":"https://github.com/sectigo/CF_CTreq#poison-invalid","title":"CT poison extension must be critical and contain NULL","status":400}
```

When a particular chain entry is at fault (for `entry-not-base64`, `entry-too-short`, `entry-not-der`, `cert-unparseable`, `issuer-mismatch`, `cert-duplicated` and `algorithm-unsupported`), the object also has a `detail` that identifies it by its index in `chain`, e.g.:

```json
{"type":"https://github.com/sectigo/CF_CTreq#cert-unparseable","title":"chain entry cannot be parsed as an X.509 certificate","status":400,"detail":"chain[1] cannot be parsed as an X.509 certificate"}
```

In the `sunlight` and `common` environments, rejection responses (other than `405` ones, which Sunlight's router sends without it) also have an `Access-Control-Allow-Origin: *` header, as Sunlight's responses do, so that browser-based clients can read them.

### Rejection reasons

#### method-not-allowed

`405 Method Not Allowed`, with an `Allow` header, if the method is not `POST` (or, in the `sunlight` and `common` environments, `OPTIONS`).

#### body-too-large

`413 Content Too Large`, as the origin responds, if the `Content-Length` exceeds the limit, which is checked before the body is read, or if the body itself turns out to exceed it (e.g. when it is sent without a `Content-Length`), in which case reading stops at the limit.  The limit is the origin's default: 128 KiB for Sunlight (which can't be changed), 512 KiB for TesseraCT (`--max_cert_chain_bytes`) and 512,000 bytes for Trillian (`--max_cert_chain_size`, though its handlers also limit every `POST` body to 512 KiB, so a larger setting has no effect), and 512 KiB in the `common` environment.  If the origin is configured with a different limit, set `CONFIG.maxBodyBytes` to it.

#### invalid-json

`400 Bad Request` if the body is not valid JSON (including when it starts with a byte order mark).

#### chain-missing

`400 Bad Request` if `chain` is missing, is not an array, or is empty.  As for the origin, `chain` is matched regardless of the case of its letters, and if there is more than one such key (e.g. both `chain` and `Chain`), the last one is used.  (The origin would also reject the request if an earlier one isn't a valid chain, but the snippet doesn't check those.)

A `chain` of more than 10 entries (`CONFIG.maxChainLength`) is forwarded to the origin without any further checks.  Real chains have at most about 5 (the longest among 86,000 recent entries in all the logs in Google's log list), and while Sunlight and TesseraCT reject longer ones, Trillian accepts up to 100, and checking them would only spend the Snippet's limited CPU time on requests that hardly ever occur.

#### entry-not-base64

`400 Bad Request` if any `chain` entry is not a string containing standard, padded base64.  Line breaks (`\r` and `\n`) anywhere in the string are ignored.

#### entry-too-short

`400 Bad Request` if any `chain` entry decodes to fewer than 128 bytes.

#### entry-not-der

`400 Bad Request` if any `chain` entry does not start with a DER `SEQUENCE` tag (`0x30`), its DER length is not minimally encoded, or its declared DER length does not match its decoded length.

#### cert-unparseable

`400 Bad Request` if any certificate in `chain` (not only the first) cannot be parsed as X.509 as far as its issuer and subject names and its extensions.  The TBSCertificate is read field by field as the origin's X.509 parser reads it: as in DER, every length must be minimally encoded, an extension's `critical` flag, if present, must be `0x00` or `0xFF`, and the signature algorithm after the TBSCertificate must be byte-identical to the one inside it.  The optional unique IDs and the extensions are only read directly after the public key.  As described [above](#origin-environment), the parsers differ:

- Sunlight's [`chain`](https://github.com/FiloSottile/sunlight/tree/main/chain) verifier (Sunlight and TesseraCT) requires every field to be DER: the version must be v1, v2 or v3, only a v3 certificate may have extensions, nothing may follow an extension's value, the extensions, or the signature value, and a certificate may not have two basicConstraints, keyUsage, extKeyUsage or CT Poison extensions.  It compares OIDs byte for byte, without decoding them, so e.g. a non-minimally encoded poison OID isn't the poison OID, and any OID is accepted.  But it doesn't parse the last certificate of a chain of two or more if it is byte for byte one of the log's roots, which it only reads as far as its extensions, without checking the version's contents, a `critical` flag's value, the signature algorithm after the TBSCertificate, or anything after the extensions or an extension's value.  The snippet doesn't know which certificates are roots, so it only checks the last certificate of such a chain in that way.
- `certificate-transparency-go`'s `x509` package (Trillian) accepts any version, reads the extensions of any certificate, and ignores anything after the extensions or after an extension's value.  It decodes each extension's OID, whose arcs must not be truncated, longer than 5 bytes, or 2<sup>31</sup> or more, so that e.g. a non-minimally encoded poison OID counts as one.  Its `encoding/asn1` also ignores the declared length of the explicitly tagged `[0]` (version) and `[3]` (extensions) fields, reading the element after their header instead, treats `[3]` as absent if that element isn't a `SEQUENCE`, and rejects a malformed header after the public key (or an element there with nothing after its header).

#### poison-invalid

`400 Bad Request` if the first certificate has a CT Poison extension (OID `1.3.6.1.4.1.11129.2.4.3`) that is not critical or whose value is not `NULL`.

#### precert-on-add-chain

`400 Bad Request` if the first certificate has a CT Poison extension and the request was sent to `add-chain`.

#### cert-on-add-pre-chain

`400 Bad Request` if the first certificate has no CT Poison extension and the request was sent to `add-pre-chain`.

#### psc-not-supported

`400 Bad Request`, in the `sunlight` and `tesseract` environments only, if the first certificate has a CT Poison extension and the second certificate is a Precertificate Signing Certificate (extended key usage `1.3.6.1.4.1.11129.2.4.4`, compared byte for byte).  Sunlight's `chain` verifier (which TesseraCT also uses) doesn't support them, as [c2sp.org/static-ct-api@v1.1.0](https://c2sp.org/static-ct-api@v1.1.0) allows.

#### issuer-mismatch

`400 Bad Request` if a certificate in `chain` has an issuer name that is not byte-identical to the subject name of the next certificate in `chain`.  Signatures are not verified.

#### cert-duplicated

`400 Bad Request` if the same certificate (byte for byte) appears more than once in `chain`, which all the origins reject.  Distinct certificates with the same subject and key (e.g. cross-signed ones) aren't a repetition.

#### algorithm-unsupported

`400 Bad Request` if a certificate in `chain` has a public key algorithm other than RSA (`rsaEncryption`) or ECDSA (`id-ecPublicKey`), or a signature algorithm other than RSA (PKCS #1 v1.5 with SHA-1, SHA-256, SHA-384 or SHA-512, or RSASSA-PSS) or ECDSA (with SHA-1, SHA-256, SHA-384 or SHA-512).  All the origins reject such a chain, as Chrome's [CT Log Policy](https://groups.google.com/a/chromium.org/g/ct-policy/c/mfIHqsrqgV8/m/vXRdQ42xAwAJ) requires of logs from 15 December 2026: Sunlight's `chain` verifier (Sunlight and TesseraCT), and Trillian since `certificate-transparency-go` v1.5.0.  Every certificate in `chain` is checked, as the origins only accept the submitted chain (perhaps followed by a root).  The origins check the algorithms as they parse each certificate, before they look for a root, so the snippet checks them before [`root-not-accepted`](#root-not-accepted) and [`key-blocked`](#key-blocked), and rejects such a chain for the same reason whether or not it has the log's accepted roots.  The parsers differ slightly, as described [above](#origin-environment):

- Sunlight's `chain` verifier identifies the algorithms by the exact bytes of their OIDs, so e.g. a non-minimally encoded OID isn't RSA or ECDSA, and nor is an algorithm whose OID can't be read.  As it doesn't verify a root's signature, the last certificate of a chain of two or more (which may be a root) may also be signed with MD2, MD5 or SHA-224 with RSA.
- `certificate-transparency-go`'s `x509` package (Trillian) decodes the OIDs, so a non-minimally encoded RSA or ECDSA OID still counts; an OID whose arcs it can't decode is left to the origin.  Any certificate may also be signed with MD2 or MD5 with RSA, but none with SHA-224 with RSA.

An RSASSA-PSS signature algorithm is never rejected, though the origins only accept the parameters that they support.  Trillian also rejects an RSA key with a modulus of more than 8192 bits or a public exponent of more than 2<sup>31</sup>−1 in any certificate but the first, and leaves out roots that don't meet these requirements, which the snippet doesn't check.

#### root-not-accepted

`400 Bad Request` if `chain` doesn't lead to one of the log's accepted roots: no certificate in `chain` has an issuer name that is byte-identical to the subject name of an accepted root, and nor is `chain` just one certificate with such a subject name.  The origins find a chain's root by name in the same way (TesseraCT, Sunlight and Trillian all require the root's subject name to match the issuer name of the certificate that it signs), and only accept the chain if it is the submitted chain, perhaps followed by the root.  Only names are compared, so a chain may still be rejected by the origin, e.g. if a signature is invalid.  The lookup stops at the first certificate whose issuer is an accepted root, so the certificates after it aren't checked against the roots (but must still meet [`issuer-mismatch`](#issuer-mismatch)).

This check is only made for logs that `CONFIG.logEnvironments` gives a list of accepted roots, which the minified snippets contain (see [Accepted roots](#accepted-roots)).  It isn't made for logs whose entry has no list (or `""` or `null`), or that use `CONFIG.environment`, nor by the readable source [`cf_ctreq.js`](src/cf_ctreq.js), whose lists are placeholders.  The snippet can't read the log's own `get-roots` endpoint instead, as Cloudflare fails a request with [error 1201](https://developers.cloudflare.com/rules/snippets/errors/) ("Snippet tried to continue to origin multiple times") if a Snippet makes more than one request to the origin.

The list holds the hashes of the roots' subject names, which are kept in a sorted `Uint32Array` (4 bytes per root) and searched by binary search (about 10 comparisons for 700 roots).  A name whose hash matches a root's, but which isn't the root's name, only makes the snippet forward the chain, for the origin to reject as it would without the snippet, so hash collisions (even contrived ones) can never cause a false rejection.

#### key-blocked

`400 Bad Request` if `chain` needs a certificate with one of the keys that TesseraCT, Sunlight and Trillian all block by default to lead to an accepted root: they block the keys of eMudhra's EM DV/EV/OV TLS CA - G3B and G3C and EM OV CS CA - G3B and G3C intermediates (since TesseraCT v0.2.0, Sunlight v0.10.1 and `certificate-transparency-go` v1.4.0), after eMudhra's key compromise incident.  Sunlight and TesseraCT reject a chain with such a key anywhere in it, including its root, and Trillian leaves such certificates out when it looks for a path to a root, so it rejects a chain that has no other path.

The snippet checks names rather than keys, for performance: it already hashes each certificate's issuer name to look for an accepted root, whereas checking keys would mean hashing each certificate's `SubjectPublicKeyInfo` with SHA-256 (with `crypto.subtle`, asynchronously).  It doesn't need to catch every such chain, as the origin checks the keys itself: a chain that the snippet misses (e.g. one through a blocked key under a name that isn't listed) is forwarded, and the origin rejects it, which only costs a request to the origin.  So `BLOCKED_KEY_NAMES` lists the hashes of those certificates' subject names: each of these names is only used with a blocked key, so a certificate whose issuer has one of these names (as the origins match a certificate's issuer to the subject name of the next one in a path) can only lead to a root through a blocked key.  The snippet follows `chain` from the first certificate as far as the path to a root must follow it: until a certificate's issuer is an accepted root, or the next certificate isn't the only one in `chain` with its subject name (as the origin might find a path through another), and rejects it if a certificate on the way has an issuer with one of these names.  So, like [`root-not-accepted`](#root-not-accepted), it is only checked for logs that have a list of accepted roots.  A name whose hash matches one of these names' would cause a false rejection, unlike a root's, but that is very unlikely: about 1 in 500 million for each CA name, and none of the CA names in Mozilla's CCADB reports matches one.

`npm run blocked-keys` ([`tools/blocked-keys.mjs`](tools/blocked-keys.mjs)) regenerates `BLOCKED_KEY_NAMES` in [`cf_ctreq.js`](src/cf_ctreq.js) from the upstream projects' default lists of blocked keys, which must all be the same.  It finds every certificate with each key in [crt.sh](https://crt.sh/) (or the instance that `CRTSH_URL` gives), and fails if a certificate with one of their names doesn't have a blocked key.  The [origin drift](#differential-tests) workflow watches the files that define those lists.

### Checks that are not done

As far as possible, the snippet aims to only reject requests that the origin would also reject, so that it never stops a submission from being logged.  Further checks may be added in the future, but the following checks are deliberately not done:

- **`Content-Type`**: RFC 6962 doesn't require a particular `Content-Type`, and none of the origins checks it, so a client that omits it or sends e.g. `text/plain` must still succeed.
- **Signatures**: verifying signatures needs the public key algorithms, and is the most expensive part of chain validation, so it is left to the origin.  `issuer-mismatch` and `root-not-accepted` only compare names.
- **The log's acceptance policy**: TesseraCT can be configured to reject certificates by expiry date (`not_after_start`, `not_after_limit`, `reject_expired`, `reject_unexpired`), extended key usage (`ext_key_usages`), or blocked public key (`blocked_spki`); Trillian similarly by expiry date, extended key usage, extension, intermediate, or (to accept only CA certificates) the CA flag; and Sunlight by expiry date, or by blocked public key, and it requires the first certificate to have the `serverAuth` extended key usage (or, for a log of mark certificates, the Verified Mark Certificate one).  Repeating these checks would duplicate each log's configuration in the snippet, where it could drift out of sync.
- **Precertificate Signing Certificate as the issuer on `add-chain`**: RFC 6962 says that a Precertificate Signing Certificate (extended key usage `1.3.6.1.4.1.11129.2.4.4`) can only sign precertificates, so a certificate that one has issued is misissued.  Sunlight's `chain` verifier (Sunlight, TesseraCT) only rejects one if the log requires an extended key usage (e.g. `serverAuth`) that the Precertificate Signing Certificate's extended key usage doesn't allow, which is the log's policy, and Trillian doesn't check extended key usage along the chain.  On `add-pre-chain`, Sunlight and TesseraCT reject one ([`psc-not-supported`](#psc-not-supported)).
- **Embedded SCT list in a precertificate**: a precertificate with an embedded SCT list (OID `1.3.6.1.4.1.11129.2.4.2`) makes little sense, but none of the origins rejects one.
- **Certificate fields other than the names and extensions**: the contents of the serial number, signature algorithm (beyond matching the one after the TBSCertificate, and its OID), validity, public key (beyond its algorithm's OID) and signature are not checked.  Checking them would add code for little benefit, because the origin rejects a certificate that it can't parse.
- **Sunlight's `chain` verifier's other checks**: it also rejects a chain with an intermediate that doesn't have the `basicConstraints` extension with `cA` set or whose `keyUsage` doesn't include `keyCertSign`, a leaf whose validity can't be read, an issuer's public key that isn't encoded as in the Baseline Requirements (or is an RSA key of fewer than 1024 or more than 8192 bits, or an EC key on a curve other than P-256, P-384 or P-521), and more than 10 certificates (which the snippet forwards; see [`chain-missing`](#chain-missing)).  The snippet doesn't check these, so such chains are left to the origin.

The snippet's body size limit is the origin's (see [`body-too-large`](#body-too-large)).  None of the origins has a minimum certificate size, but the snippet's 128-byte minimum (`entry-too-short`) can't reject a chain that the origin would accept: every certificate in such a chain either has a valid signature from the next certificate in a path to a trusted root, or is byte-identical to one of the log's roots, so its names, public key and signature alone make it much larger than that.

## Deployment

Set `CONFIG.environment` in [`cf_ctreq.js`](src/cf_ctreq.js) to `tesseract`, `sunlight` or `trillian` if the log runs that software (or leave it as `common`), or `CONFIG.logEnvironments` if the Snippet serves logs that run different software or their accepted roots are to be checked (see [Origin environment](#origin-environment) and [Accepted roots](#accepted-roots)), and `CONFIG.maxBodyBytes` if the origin's body size limit isn't its default (see [`body-too-large`](#body-too-large)). Then generate the deployment files:

```
npm ci
npm run build
```

This runs [`tools/build.mjs`](tools/build.mjs), which fetches the lists of accepted roots (see [Accepted roots](#accepted-roots)), and uses [Terser](https://terser.org/) to remove comments, compress code and shorten variable names, without changing the readable source.  It writes, in [`dist/`](dist), a snippet for each Cloudflare zone that `CONFIG.logEnvironments` compares `ZONE` with, such as [`cf_ctreq.ct.sectigo.com.min.js`](dist/cf_ctreq.ct.sectigo.com.min.js) and [`cf_ctreq.ctlabs.sectigo.com.min.js`](dist/cf_ctreq.ctlabs.sectigo.com.min.js), in which `ZONE` is set to that zone, so that the minifier removes other zones' logs and their lists of accepted roots; and the generic [`cf_ctreq.min.js`](dist/cf_ctreq.min.js), in which `ZONE` is `""`, so that it has no zone's logs (and so none of Sectigo's).  Do not edit the generated files directly. To rebuild them after changing only the code, with the lists that they already have rather than fetching them, run `npm run build -- --offline`. The [minification workflow](.github/workflows/minify.yml) regenerates and tests them whenever the source, build tools or minifier configuration change on a push, hourly (in case the lists have changed), or when run manually.  If they have changed, it commits them to the same branch, except on the default branch, which only accepts changes through a pull request: there, it pushes them to the `minify/main` branch and opens a pull request (or updates the open one).  This needs the repository's "Allow GitHub Actions to create and approve pull requests" setting.  Pull requests opened by the workflow don't trigger other workflows, but the minification workflow has already run the tests on them.

Create a Snippet in the Cloudflare dashboard with the contents of the zone's snippet (e.g. [`cf_ctreq.ct.sectigo.com.min.js`](dist/cf_ctreq.ct.sectigo.com.min.js) in the `ct.sectigo.com` zone), or else the generic [`cf_ctreq.min.js`](dist/cf_ctreq.min.js), and attach a rule that matches the log's `add-chain` and `add-pre-chain` endpoints, e.g.:

```
ends_with(http.request.uri.path, "/ct/v1/add-chain") or ends_with(http.request.uri.path, "/ct/v1/add-pre-chain")
```

The snippet forwards every request that isn't for an `add-chain` or `add-pre-chain` path unchanged, so a broader rule (up to "All incoming requests") won't cause any additional requests to be rejected.  (Matching only those two paths is recommended though: it avoids running the snippet on other traffic, so that traffic never passes through the snippet's `fetch()`).

Keep **Normalize incoming URLs** turned on (under **Rules** > **Settings** > **URL Normalization**; it is on by default).  The origin also routes percent-encoded forms of these paths, such as `/ct/v1/add%2Dchain`, to the same endpoints, and [URL normalization](https://developers.cloudflare.com/rules/normalization/how-it-works/) decodes them before the rule above is evaluated.  If it were turned off, the rule wouldn't match them, so they would reach the origin without being checked.

The snippet makes one subrequest per request that it doesn't reject: forwarding it to the origin.

### Accepted roots

To check that chains lead to one of a log's accepted roots (see [`root-not-accepted`](#root-not-accepted)), the snippet needs a list of the hashes of the roots' subject names, precalculated so that it takes little CPU time even for hundreds of roots.  `ACCEPTED_ROOTS` in [`cf_ctreq.js`](src/cf_ctreq.js) defines each list as a placeholder: the URL of a bundle of PEM certificates, or of a log's `get-roots` endpoint, e.g.:

```js
const ACCEPTED_ROOTS = {
  sectigo: "https://raw.githubusercontent.com/sectigo/CTLogs/main/pem/monument-ca-roots.pem",
  ...
};
```

`npm run build` fetches each one, and replaces it in the snippets of the zones whose logs use it with the 32-bit [FNV-1a](https://datatracker.ietf.org/doc/html/draft-eastlake-fnv) hashes of the roots' DER-encoded subject names (including the tag and length), sorted, as 8 hex digits per root (about 2 KB for 238 roots, and 7 KB for 907).  Give a list to each log that accepts those roots, as the third element of its entry in `CONFIG.logEnvironments` (see [Origin environment](#origin-environment)), e.g.:

```js
[/^tiger2027h1\.ct\.example\.com\//, "trillian", ACCEPTED_ROOTS.sectigo],
```

Several logs that accept the same roots can share a list, which is included once.  Each list adds to the size of its zone's snippet, which is [limited](#limits) to 32 KB: the generic `cf_ctreq.min.js` is about 10 KB, `cf_ctreq.ct.sectigo.com.min.js` (250 roots) about 13 KB, and `cf_ctreq.ctlabs.sectigo.com.min.js` (1,716 roots) about 24 KB, leaving room for about 950 more roots in it.

Sectigo's lists come from the [CTLogs](https://github.com/sectigo/CTLogs) repository, whose PEM bundles are authoritative: a log's `get-roots` may briefly differ from its bundle while the log is updated.  Rebuild the snippets, and redeploy the log's zone's snippet, whenever a log's accepted roots change: if a root is missing from its list, chains that lead to that root are rejected, although the log would accept them.  (The minification workflow rebuilds them hourly, and opens a pull request if the lists have changed, but it must still be merged and the snippets redeployed.)  After deploying, check the log with the [resubmission](#resubmission) check: it fails if the snippet rejects any of the log's own recent entries, e.g. because the list is missing one of their roots.

### Limits

Cloudflare [limits](https://developers.cloudflare.com/rules/snippets/#limits) a Snippet to 5 ms of CPU time (time spent waiting for subrequests doesn't count), 2 MB of memory and 32 KB of code. Deploy a minified snippet (see [Deployment](#deployment)), which is tested against that size limit, rather than the larger readable source. Measured with Node.js on a typical machine (where CPU time is only an approximation of Cloudflare's), a typical request takes about 0.05 ms, and a real certificate as large as the body size limit allows (e.g. one with 20,000 DNS names in 512 KiB) takes about 2 ms.  Only crafted certificates take longer: the slowest that the 128 KiB limit allows (one with about 10,000 extensions) takes about 1 ms in the `sunlight` environment, but the slowest that the 512 KiB limit allows (about 43,000 extensions) takes about 4 ms in the `trillian` environment, 10 ms in the `tesseract` environment (which also checks for duplicate extensions), and 12 ms in the `common` environment (which parses each certificate with both X.509 parsers).  A request that exceeds the CPU time limit fails with Cloudflare [error 1203](https://developers.cloudflare.com/rules/snippets/errors/), rather than being forwarded or rejected.  No CA would issue such a certificate, so a log could only receive one from a client that was testing it; set `CONFIG.maxBodyBytes` to `131072` to keep even those within the limit, at the cost of rejecting larger chains that the origin would accept.

Checking the chain against the accepted roots adds no measurable time.  The lists make a zone's snippet larger, which adds about 0.5 ms to the start-up of each copy of it (for `ctlabs.sectigo.com`'s lists, about 14 KB), and each list is decoded when a copy first needs it, which takes at most about 0.2 ms (for 907 roots) and 4 bytes of memory per root.

## Monitoring rejections

Every rejection carries an [`X-CTreq-Reject`](#rejection-responses) response header, so counting rejections by reason is a matter of getting that header into your logs.  This section is based on the Cloudflare, Elastic and Grafana documentation and has not been tested end to end.

### Cloudflare dashboard

[Custom dashboards](https://developers.cloudflare.com/analytics/custom-dashboards/) can chart HTTP traffic for the log's hostname, with the status code and path as dimensions or filters.  Rejections appear there as `405`, `413` and `400` responses on the two endpoints.  That gives volumes and trends, but not the reason: most reasons share `400`, which the origin also uses for its own errors.

The reason is only available in logs.  For a per-reason breakdown, log the header (below) and either chart it in your log tool, or, if you have [Log Explorer](https://developers.cloudflare.com/log-explorer/) (which is being merged into Observability Logs), check whether its `http_requests` dataset contains the `ResponseHeaders` field.

### Logging the header

The header is added to a response generated by the Snippet, so it only reaches logs if it is configured as a Logpush [custom field](https://developers.cloudflare.com/logs/logpush/logpush-job/custom-fields/) (per zone):

1. In the dashboard, go to **Observability** > **Export** > **Logpush**, select the **Configuration** tab, and under **Custom log fields** choose **Edit Custom Fields** > **Set new Custom Field**.  Set the type to *Response Header* and the name to `x-ctreq-reject` (header names must be lower case).  Alternatively, use the Rulesets API: a rule with action `log_custom_field` and `"response_fields": [{"name": "x-ctreq-reject"}]` in the zone's `http_log_custom_fields` phase.
2. Create a Logpush job for the `http_requests` dataset whose `field_names` include `ResponseHeaders`, for example:

```
curl "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/logpush/jobs" \
	--request POST \
	--header "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
	--json '{
		"name": "ctreq-rejections",
		"destination_conf": "<DESTINATION>",
		"dataset": "http_requests",
		"output_options": {
			"field_names": [
				"RayID", "EdgeStartTimestamp", "ClientIP", "ClientASN", "ClientRequestHost", "ClientRequestMethod",
				"ClientRequestPath", "ClientRequestUserAgent", "EdgeResponseStatus", "OriginResponseStatus",
				"MatchedRules", "ResponseHeaders"
			],
			"timestamp_format": "rfc3339"
		},
		"enabled": true
	}'
```

Each logged request then has `"ResponseHeaders": {"x-ctreq-reject": "<reason>"}`, and `ClientIP`, `ClientASN` (its network's AS number) and `ClientRequestUserAgent` identify the client that sent it.  `ClientIP` is the address that connected to Cloudflare, so it is the client's own unless the client used a proxy.  IP addresses are personal data under the GDPR, so your retention and privacy policies may need to cover them; logging `ClientASN` without `ClientIP` identifies clients less precisely, but without their addresses.  `OriginResponseStatus` is `0` when Cloudflare answered without contacting the origin, as the Snippet does when it rejects a request, and `MatchedRules` lists the Cloudflare Rules products (including snippets) that matched.  Logpush [filters](https://developers.cloudflare.com/logs/logpush/logpush-job/filters/) and sampling can reduce the volume.  Response headers are logged as transformed values by default; the raw variant, which is only configurable through the API, refers to headers received from the origin.

### Elastic

Cloudflare supports Elastic as a Logpush destination (see [Enable Elastic](https://developers.cloudflare.com/logs/logpush/logpush-job/enable-destinations/elastic/)), via the Elastic Cloudflare Logpush integration:

1. Create the Logpush job above, delivering to an object store that the Elastic Agent reads (S3 with SQS is the mode Elastic recommends; R2, GCS and Azure Blob Storage also work), or to an HTTPS endpoint hosted by the Elastic Agent (default port `9560`; set the same secret header on the job's `destination_conf` as `header_<name>=<value>` and in the integration).
2. In Kibana, add the **Cloudflare Logpush** integration and enable the `http_request` data stream with the matching collection method.  It comes with a prebuilt HTTP Request dashboard.
3. The header is stored in the `flattened` field `cloudflare_logpush.http_request.response.headers`, next to `cloudflare_logpush.http_request.edge.response.status` and `cloudflare_logpush.http_request.client.request.path`.  In Discover, `cloudflare_logpush.http_request.response.headers.x-ctreq-reject : *` selects the rejections.  For charts, break down by that sub-field path; if your visualisation tool will not aggregate on a `flattened` sub-field, copy the value into a keyword field with a runtime field or an `@custom` ingest pipeline.

### Grafana

Cloudflare does not list Grafana or Loki as a Logpush destination, so there are two routes:

- **Through Elastic**: add an Elasticsearch data source in Grafana for the `logs-cloudflare_logpush.http_request-*` data stream, and group a time series by the `cloudflare_logpush.http_request.response.headers.x-ctreq-reject` terms (the same `flattened` sub-field caveat applies).
- **Into Loki**: either send Logpush to an HTTPS endpoint that you operate (it must accept `POST`, present a trusted certificate and check the secret `header_*` value) and forward to Loki, which needs a component that converts Cloudflare's batches into Loki's push format; or use Grafana Alloy's [`loki.source.cloudflare`](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.cloudflare/), which pulls logs from Cloudflare's Logpull API with `fields_type = "all"` (or `additional_fields = ["ResponseHeaders"]`).  Cloudflare describes Logpull as a legacy feature that is only available on the Enterprise plan, and does not say that custom fields apply to it, so check that `ResponseHeaders` contains the header before relying on this route.  Extract the value in LogQL with `| json`.

## Testing

Requires Node.js 22.19 or later (no dependencies):

```
npm test
```

The test output groups related checks into named suites, roughly following the request-validation flow. The tests also run on [GitHub Actions](.github/workflows/test.yml) for every push and pull request, in each [origin environment](#origin-environment), on Node.js 22, the current LTS version and the latest version. Besides checking behaviour, they check the minified file's size and the snippet's CPU time against a Snippet's [limits](#limits).  CPU time is measured with `process.threadCpuUsage()`, taking the fastest of several runs, so that garbage collection and other processes don't cause spurious failures. To run the same behaviour tests against the minified code, including checking that the generated file matches the current source and minifier settings:

```
npm ci
npm run build
npm run test:minified
```

To also print every certificate chain the tests submit (decoded with `openssl x509`, which must be installed) and how the snippet responds to it, use npm's verbose flag:

```
npm test --verbose
```

The tests use the snippet's own `CONFIG.environment`, unless `CTREQ_ENVIRONMENT` selects another [origin environment](#origin-environment) (applied to a copy of the snippet loaded by the tests; `cf_ctreq.js` itself isn't changed):

```
CTREQ_ENVIRONMENT=sunlight npm test
```

Whichever environment is selected, one test also checks the differences between all of them.

### Differential tests

The differential tests check that, in each environment, the snippet never rejects a request that one of that environment's origins would accept.  They generate a corpus of request bodies (10,000 by default) with many structural variants of certificates and chains, JSON and base64, and compare the snippet's response to each, on both endpoints, with the verdicts of [models of the origins](test/differential/origins/main.go) that use the origins' own code: Go's `encoding/json`, and Sunlight's [`chain`](https://github.com/FiloSottile/sunlight/tree/main/chain) verifier (Sunlight and TesseraCT) or `certificate-transparency-go`'s `x509` package (Trillian), at the versions in [`versions.json`](test/differential/versions.json).  The models check what the origins check, and body size, but (like the snippet) don't verify signatures (a copy of the `chain` package is used whose signature check accepts any signature; see [`chain/model.go`](test/differential/origins/chain/model.go)) or apply a log's acceptance policy.  Nor do they check that the chain leads to an accepted root: they accept a chain if the origin would with some root, either its last certificate (as one of the log's roots) or one named by its last certificate's issuer, so the snippet's requests are for a log that has no list of accepted roots (and so skip [`root-not-accepted`](#root-not-accepted)).  They require Go:

```
npm run test:differential
```

`CTREQ_DIFF_COUNT` and `CTREQ_DIFF_SEED` change the corpus, `CTREQ_DIFF_SUNLIGHT` and `CTREQ_DIFF_TESSERACT` the versions of `filippo.io/sunlight` (whose `chain` package each uses), and `CTREQ_DIFF_TRILLIAN` the version of `certificate-transparency-go`. Set `CTREQ_DIFF_SNIPPET=dist/cf_ctreq.min.js` to test the generated file instead. They also run on [GitHub Actions](.github/workflows/differential.yml) for every push and pull request, against both the readable source and the minified code.

Generated requests can only explore the variants that the generator knows about, so the tests can also replay real ones: recent entries (256 per log by default) from every usable or qualified log in [Google's log list](https://www.gstatic.com/ct/log_list/v3/log_list.json), both RFC 6962 logs (`get-entries`) and static-ct-api logs (data tiles and issuers), each rebuilt as the `add-chain` or `add-pre-chain` request that could have submitted it and compared in the same way.  This needs network access:

```
npm run test:replay
```

`CTREQ_REPLAY_ENTRIES` changes the number of entries per log, and `CTREQ_REPLAY_LOGS` limits the logs to those whose descriptions contain one of its comma-separated substrings (e.g. `argon,tuscolo`).  [`replay.mjs`](test/differential/replay.mjs) on its own writes the requests as JSON lines.

The origins change over time, so an [origin drift](.github/workflows/drift.yml) workflow also runs weekly (and for pull requests that change the differential tests).  It runs the differential tests and the replay against the latest versions of the origins' parsers (the latest Go, the `chain` verifier on Sunlight's `main` branch and at the version that TesseraCT's `main` branch requires, and `certificate-transparency-go` on Trillian's `master` branch), and it checks whether any of the upstream source files that determine the origins' rejection criteria (listed in [`upstream.json`](test/differential/upstream.json)) have changed since they were last reviewed.  For a `go.mod`, only the lines that can affect the parser are watched, rather than its many other dependencies, which change weekly: the `filippo.io/sunlight` requirement in TesseraCT's (whose `chain` verifier it uses), the `go` versions, and any `godebug` settings.  Likewise, Sunlight's `cmd/sunlight/sunlight.go`, which mostly configures features unrelated to submissions, is only watched for its default list of blocked keys (see [`key-blocked`](#key-blocked)) and the lines that pass it to each log.  A watched file that is deleted is reported too, as it may have been replaced by others that need watching:

```
node test/differential/upstream.mjs
```

If any of these fails, the workflow opens an issue.  After reviewing upstream changes (and updating the snippet, the origin models or `versions.json` if necessary), record them with `node test/differential/upstream.mjs --update`.

### Running the snippet locally

Cloudflare's [Wrangler](https://developers.cloudflare.com/workers/wrangler/) can run the snippet on your own machine, in Cloudflare's Workers runtime, in front of a real log (it needs no Cloudflare account in this mode):

```
npm run build
npx wrangler dev dist/cf_ctreq.ct.sectigo.com.min.js --compatibility-date=2026-11-01 --local-upstream tiger2027h1.ct.sectigo.com --upstream-protocol https
```

Requests to `http://localhost:8787` then go through the snippet, which forwards those that it doesn't reject to the log, e.g.:

```
curl -X POST --data 'not json' http://localhost:8787/ct/v1/add-chain
```

The snippet sees the log's hostname, so `CONFIG.logEnvironments` applies as it would when deployed.  But Wrangler runs it as a Worker, so the limits that only apply to Snippets (such as their CPU time limit, and error 1201 for more than one request to the origin) aren't enforced: check those against a deployed snippet (see below).  Requests that the snippet forwards are real submissions to the log.  Wrangler keeps its local state in `.wrangler/`, which Git ignores.

### Testing a deployed log

Four checks send requests to a deployed snippet, and so to the log behind it.  Each needs `CTREQ_LOG_URL` set to the log's base URL (including any path prefix such as a shard name), and is only run when requested:

| Check | Command | Checks that | Sends to the log | Logs |
|---|---|---|---|---|
| [Rejections](#rejections) | `npm test` with `CTREQ_LOG_URL` and `CTREQ_ENVIRONMENT` set | the deployed snippet rejects requests exactly as the local one does | only requests that the snippet rejects | any |
| [Forwarding](#forwarding) | `npm run test:forwarding` | the snippet can forward a request at all | one request that the log itself rejects | production only |
| [Root check](#root-check) | `npm run test:roots` | the deployed snippet checks the log's accepted roots | one request that the snippet rejects | those with a list of accepted roots |
| [Resubmission](#resubmission) | `npm run test:resubmit` | the snippet forwards real submissions | up to 256 of the log's own entries, which it already has | any |

Cloudflare fails a request with error 1201 ("Snippet tried to continue to origin multiple times") if a snippet makes more than one request to the origin, which only the forwarding and resubmission checks can detect.  Before enabling a new version of the snippet in front of production logs, run the resubmission check against a test log with it enabled, then the forwarding and resubmission checks against a production log as soon as it is enabled there.  The root check confirms that a zone's current snippet is the one deployed, with its lists of accepted roots.

#### Rejections

Set `CTREQ_ENVIRONMENT` to the environment that the deployed snippet uses for the log (from `CONFIG.logEnvironments`, or else `CONFIG.environment`), e.g. `trillian` for Sectigo's Tiger:

```
CTREQ_LOG_URL=https://tiger2027h1.ct.sectigo.com CTREQ_ENVIRONMENT=trillian npm test
```

Each request that the local snippet rejects is then also sent to the log, which must answer with the same status and `X-CTreq-Reject` reason.  Requests that the snippet would forward to the origin are never sent, so nothing is submitted to the log; those cases are only checked locally, and each test reports which requests were sent.  Only the paths under the base URL ending in `/ct/v1/add-chain` and `/ct/v1/add-pre-chain` are used.

#### Forwarding

[`test/forwarding.mjs`](test/forwarding.mjs) checks that the snippet deployed in front of a production log can forward a request:

```
CTREQ_LOG_URL=https://tiger2027h1.ct.sectigo.com npm run test:forwarding
```

It sends the log one of Google's CT log monitoring certificates, with its intermediate and root, but with the certificate's signature corrupted: the snippet forwards it, and the log itself rejects it, so nothing is logged.  It passes only if the log answers with its own `400 Bad Request`.  Only production logs accept Google's monitoring root, so it first checks the log's `get-roots`, and fails without sending anything if the root isn't there.

#### Root check

[`test/roots.mjs`](test/roots.mjs) checks that the snippet deployed in front of a log checks the log's accepted roots, i.e. that it is a current snippet for the log's zone, with the log's list of accepted roots (see [Accepted roots](#accepted-roots)):

```
CTREQ_LOG_URL=https://tiger2027h1.ct.sectigo.com npm run test:roots
```

It sends the log one certificate whose issuer isn't a root, which the local snippet for the log's zone (in `dist/`) rejects with [`root-not-accepted`](#root-not-accepted), and passes only if the deployed snippet rejects it too.  Were the deployed snippet to forward it, the log would reject it itself (its signature is invalid too), so nothing is logged.  It is skipped if the local snippet has no list of accepted roots for the log, e.g. for a `CTREQ_LOG_URL` on `localhost`, as the log's zone is found from its hostname.

#### Resubmission

[`test/resubmit.mjs`](test/resubmit.mjs) checks that the deployed snippet forwards real submissions.  It fetches the log's last (up to) 256 entries, and resubmits each one to the same log, as the `add-chain` or `add-pre-chain` request that could have submitted it:

```
CTREQ_LOG_URL=https://tiger2027h1.ct.sectigo.com npm run test:resubmit
```

It fails if Cloudflare fails the snippet (e.g. with error 1201) for any of them, if any of them gets no response within 60 seconds or another server error, or if the snippet rejects any of them, as the log has already accepted them all; it also reports the log's responses.  It resubmits 32 at a time (or as many as `CTREQ_RESUBMIT_CONCURRENCY` sets), as a log may take several seconds to answer each one but answers many at a time about as fast, and reports its progress as it goes.  If the log rate-limits an entry (`429 Too Many Requests`), it retries it up to 6 times, after the delay that the log's `Retry-After` gives, or else after 1 s, doubling for each retry (with some random variation, so that concurrent retries are spread out); if an entry is rate-limited again, it halves the number resubmitted at a time.  It fails if an entry is still rate-limited after its retries, as it hasn't reached the log's handling of submissions.  Such failures may only affect some of the requests (e.g. only those handled by a fresh copy of the snippet), so resubmitting many entries is more likely to find them than sending one.  The log already has the entries, so it returns their existing SCTs rather than adding entries, although TesseraCT's deduplication is best-effort, so a static-ct-api log might occasionally record a duplicate (which CT allows).  A static-ct-api log is read from its monitoring URL in Google's log list; for one that isn't listed, set `CTREQ_LOG_MONITORING_URL` too:

```
CTREQ_LOG_URL=https://standee.sub.ctlabs.sectigo.com CTREQ_LOG_MONITORING_URL=https://standee.mon.ctlabs.sectigo.com npm run test:resubmit
```
