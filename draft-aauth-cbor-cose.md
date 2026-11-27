%%%
title = "AAuth over CBOR and COSE"
abbrev = "AAuth-CBOR"
ipr = "trust200902"
area = "Security"
workgroup = "TBD"
keyword = ["agent", "authorization", "cbor", "cose", "cwt"]
category = "std"

[seriesInfo]
status = "standard"
name = "Internet-Draft"
value = "draft-TBD-aauth-cbor-cose-latest"
stream = "IETF"


[[author]]
initials = "TBD"
surname = "TBD"
fullname = "TBD"
organization = "TBD"
  [author.address]
  email = "TBD"

%%%

<reference anchor="I-D.hardt-oauth-aauth-protocol" target="https://datatracker.ietf.org/doc/draft-hardt-oauth-aauth-protocol">
  <front>
    <title>AAuth Protocol</title>
    <author initials="D." surname="Hardt" fullname="Dick Hardt">
      <organization>Hellō</organization>
    </author>
    <date year="2026"/>
  </front>
</reference>

<reference anchor="I-D.hardt-httpbis-signature-key" target="https://datatracker.ietf.org/doc/draft-hardt-httpbis-signature-key">
  <front>
    <title>HTTP Signature Keys</title>
    <author initials="D." surname="Hardt" fullname="Dick Hardt">
      <organization>Hellō</organization>
    </author>
    <date year="2026"/>
  </front>
</reference>

<reference anchor="I-D.hardt-aauth-bootstrap" target="https://datatracker.ietf.org/doc/draft-hardt-aauth-bootstrap">
  <front>
    <title>AAuth Bootstrap Guidance</title>
    <author initials="D." surname="Hardt" fullname="Dick Hardt">
      <organization>Hellō</organization>
    </author>
    <date year="2026"/>
  </front>
</reference>


.# Abstract

The AAuth Protocol [@!I-D.hardt-oauth-aauth-protocol] encodes its tokens as JSON Web Tokens and binds requests to keys with HTTP Message Signatures. This document defines a CBOR Web Token (CWT) encoding of every AAuth token, conveying the same claims with the same meaning, and a COSE-based request binding that carries AAuth's proof-of-possession over transports that are not HTTP, such as local inter-process channels, standard-input/standard-output tool protocols, and constrained networks. Tokens in either encoding verify against the same published keys, carry interchangeable identifiers, and can be revoked by the same request.

.# Discussion Venues

*Note: This section is to be removed before publishing as an RFC.*

This document is a proposed companion to the AAuth specification family. Source for the AAuth drafts and an issue tracker can be found at https://github.com/dickhardt/AAuth.

{mainmatter}

# Introduction

AAuth gives every agent a cryptographic identity, presents that identity as a signed token, and proves possession of the token's key on every request ([@!I-D.hardt-oauth-aauth-protocol]). Both halves are defined for HTTP: tokens are JWTs carried in the `Signature-Key` header ([@!I-D.hardt-httpbis-signature-key]), and requests are signed with HTTP Message Signatures ([@!RFC9421]).

Agents increasingly run where HTTP is not the transport. An agent obtains its token from an agent provider running on the same machine. A tool server is spoken to over standard input and output. A device on a constrained network speaks CoAP or a bespoke CBOR protocol. In each case an implementer who wants AAuth today must either tunnel HTTP over the channel, or invent a binding of their own, and invented bindings do not interoperate and are rarely reviewed.

This document supplies the missing pieces:

- **A CWT encoding of AAuth tokens** (#cwt-encoding). Agent, person, resource, and auth tokens are each defined as a CWT ([@!RFC8392]) with the claim set of the corresponding JWT, a COSE `typ` ([@!RFC9596]) that names the token type, and a `cnf` COSE_Key ([@!RFC8747]).
- **Cross-encoding identifiers** (#cross-encoding). A CWT and a JWT that carry the same claims have the same `jti` and their keys the same thumbprint, so `presented_jti`, `agent_jkt`, revocation, and every other place AAuth compares identifiers work across encodings.
- **A COSE request binding** (#request-binding). A signed request is a COSE_Sign1 ([@!RFC9052]) whose protected header carries the presented token, the request's target, and its creation time, which are the components AAuth requires an HTTP signature to cover.
- **An HTTP presentation of CWTs** (#http-presentation), for completeness, as a `Signature-Key` scheme.

## What This Document Is Not

- **Not a size optimization for HTTP.** On HTTP/2 and HTTP/3 a token repeated on every request on a connection is carried by header compression at a cost of a few bytes after its first use (#header-compression). A CWT is roughly half the size of the equivalent JWT (#size-comparison), which matters on constrained links and in CBOR-native protocols, not on the HTTP paths AAuth already serves.
- **Not a change to AAuth semantics.** Every claim, verification step, lifetime bound, and error keeps the meaning the AAuth Protocol gives it. This document changes encodings and carriers only.
- **Not a bootstrap ceremony.** How an agent comes to hold its first token remains the agent provider's choice ([@?I-D.hardt-aauth-bootstrap]). This document gives an agent provider the tools to run such a ceremony over a non-HTTP channel (#possession-without-token) without defining one.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

CBOR examples use extended diagnostic notation ([@!RFC8610], Appendix G). Labels written `TBD` are requested from IANA in (#iana).

# Terminology

Terms defined in [@!I-D.hardt-oauth-aauth-protocol] are used with the same meaning. In addition:

- **JWT form / CWT form**: the JWS Compact Serialization of an AAuth token as the AAuth Protocol defines it, and the COSE_Sign1 encoding this document defines.
- **Equivalent tokens**: a JWT-form and a CWT-form token issued by the same issuer with the same claim values (#equivalent-tokens).
- **Bound request**: a COSE_Sign1 message constructed per (#request-binding).
- **Transport profile**: a specification, written for one transport, of how bound requests and their responses are framed and correlated on it (#transport-profiles).

# CWT Encoding of AAuth Tokens {#cwt-encoding}

## Structure

A CWT-form AAuth token is a COSE_Sign1 message ([@!RFC9052], Section 4.2), optionally wrapped in the CWT tag 61 ([@!RFC8392], Section 6). It MUST NOT be encrypted or MACed: AAuth tokens are verified by parties the issuer has never met, against its published keys.

The protected header MUST contain:

- `alg` (1): a fully-specified algorithm identifier, per (#algorithms).
- `typ` (16) ([@!RFC9596]): the token type, from (#token-types).
- `kid` (4): the `kid` of the issuer's signing key in its published JWKS, as a byte string containing the UTF-8 encoding of that `kid` string.

The unprotected header MUST be empty. `kid` is protected, unlike its usual placement, because the JWT form's `kid` is covered by the JWS signature; keeping the two forms' protected content aligned means no unauthenticated parameter influences key selection in either.

The payload is the CBOR encoding of the claims map defined in (#claims).

## Token Types {#token-types}

| AAuth token | JWT `typ` | CWT `typ` (COSE header 16) |
|---|---|---|
| Agent token | `aa-agent+jwt` | `application/aa-agent+cwt` |
| Person token | `aa-person+jwt` | `application/aa-person+cwt` |
| Resource token | `aa-resource+jwt` | `application/aa-resource+cwt` |
| Auth token | `aa-auth+jwt` | `application/aa-auth+cwt` |

The AAuth Protocol's rule that a recipient checks `typ` before acting on any token, and in particular rejects a person token where an auth token is required, applies to the CWT `typ` without change. A recipient MUST NOT infer a token's type from its claims.

## Claims {#claims}

Each claim of a CWT-form token has the name, meaning, and requirement level the AAuth Protocol gives the same claim in the JWT form. Two rules govern its encoding:

1. **Registered CWT claims** use their CWT label: `iss` (1), `sub` (2), `aud` (3), `exp` (4), `iat` (6), `cti` (7) in place of `jti`, `cnf` (8), and `scope` (9).
2. **AAuth claims** use the labels requested in (#iana-cwt-claims). Until those labels are assigned, an implementation MUST use the claim's JWT name as a text-string label, which [@!RFC8392] permits; a recipient MUST accept either label for a claim, and MUST reject a token that carries both.

Claim **values** keep their JSON types: a JSON string becomes a CBOR text string, a JSON number a CBOR integer, a JSON object a CBOR map with text-string keys. The exceptions are `cti` and `cnf`:

- `cti` is a byte string ([@!RFC8392]). Its relation to `jti` is fixed by (#jti-mapping).
- `cnf` holds a COSE_Key in member 1 ([@!RFC8747]), in place of the JWT form's `jwk` member. The COSE_Key MUST include `alg` (3) with a fully-specified identifier (#algorithms), mirroring the AAuth requirement that every conveyed JWK carry `alg`, and MUST NOT contain private key parameters.

Values are kept in their JSON types, rather than recoded to more compact CBOR types, because AAuth compares claims across tokens: a resource copies `sub`, `mission_s256`, and `tenant` from a person token into a resource token, and a PS compares them again. A single representation of each value makes those comparisons byte-for-byte across encodings (#cross-encoding). The size cost is small; see (#size-comparison).

Example agent token claims, with AAuth claims under text labels:

~~~ cbor-diag
{
  1: "https://ap.example",                  / iss /
  "dwk": "aauth-agent.json",
  2: "aauth:k7q3p9n2@ap.example",           / sub /
  "ps": "https://ps.example",
  8: {                                      / cnf /
    1: {                                    / COSE_Key /
      1: 1,                                 / kty: OKP /
      3: -19,                               / alg: Ed25519 /
      -1: 6,                                / crv: Ed25519 /
      -2: h'd75a980182b10ab7d54bfed3c964073a
            0ee172f3daa62325af021a68f707511a' / x /
    }
  },
  6: 1746316800,                            / iat /
  4: 1746320400,                            / exp /
  7: h'5c4f1d8e2a7b9c03e6f14a2d8b07c95e'    / cti /
}
~~~

## Algorithms {#algorithms}

The AAuth Signature Algorithms rules apply. `alg` values MUST be fully specified ([@!RFC9864]): Ed25519 is `-19`, and ES256 is expressed as ESP256, `-9`. The polymorphic `EdDSA` (`-8`) and the curve-unbound `ES256` (`-7`) MUST NOT be used in a token header or a conveyed COSE_Key, and a verifier MUST reject a COSE_Key whose `kty` or `crv` disagrees with its `alg`. Every party that accepts CWT-form tokens MUST support `-19`.

## Key Discovery and Verification

CWT-form tokens are verified against the issuer's published JWKS, discovered exactly as for the JWT form: `{iss}/.well-known/{dwk}`, then `jwks_uri` ([@!I-D.hardt-oauth-aauth-protocol], JWKS Discovery and Caching). An issuer does not publish a second key set. The verifier selects the JWK whose `kid` equals the UTF-8 decoding of the protected `kid`, converts it to a COSE key (an OKP JWK per [@!RFC8037] maps to the COSE OKP key type, an EC JWK to EC2), and verifies the COSE_Sign1.

Verification otherwise follows the AAuth Common JWT Verification and the token type's own section, reading `typ`, claims, and `cnf` from their CWT locations. Where a verification step compares the token's `cnf.jwk` to a key, the comparison is made on the key, not on its encoding: a COSE_Key and a JWK match when they denote the same public key and the same `alg`.

# Identifiers Across Encodings {#cross-encoding}

AAuth relates tokens to one another by identifiers: a resource token names the presented token's `jti` in `presented_jti` and the agent's key by `agent_jkt`; revocation is keyed by `(iss, jti)`; a PS records agent tokens by `jti`. These identifiers MUST have one value regardless of encoding, so that an agent may present a CWT-form token to a party that issues JWT-form tokens, and the reverse.

## `jti` and `cti` {#jti-mapping}

The `jti` of a CWT-form token is the base64url encoding without padding of its `cti` bytes. Wherever the AAuth Protocol uses a token's `jti` value (in `presented_jti`, in a revocation request's `jti`, and in any record keyed by `jti`), a CWT-form token contributes that string.

An issuer of a JWT-form token whose `jti` it may also need to express as a `cti` SHOULD generate `jti` as the base64url encoding of random bytes, so the mapping is invertible.

## Key Thumbprints

Wherever the AAuth Protocol uses a JWK Thumbprint ([@!RFC7638]), notably `agent_jkt`, the thumbprint of a COSE_Key is the JWK Thumbprint of the equivalent JWK. Implementations MUST NOT use the COSE Key Thumbprint ([@?RFC9679]) for these values: it is a different function of the same key, and a resource that computed it from a CWT-form token would bind a resource token to a value no PS computing from a JWT-form token could match.

## Equivalent Tokens {#equivalent-tokens}

An issuer MAY issue the same claims in both forms, for example an agent provider serving an agent that speaks to one party over HTTP and another over a CBOR transport. Equivalent tokens MUST carry the same `jti` (by the mapping above), so that one revocation reaches both and a PS's per-token records do not diverge. They are otherwise independent tokens, each verified on its own.

# COSE Request Binding {#request-binding}

On HTTP, AAuth proves possession by an HTTP Message Signature that covers `@method`, `@authority`, `@path`, `signature-key`, a `created` time, and, for requests with a body, `content-type` and `content-digest`. A bound request covers the same things with a COSE_Sign1:

| HTTP signature covers | Bound request carries |
|---|---|
| `signature-key` (the presented token) | protected `aauth-token` |
| `@authority`, `@path`, `@method` | protected `aauth-target` |
| `created` | protected `aauth-created` |
| `content-type`, `content-digest` | the payload itself, which is signed |
| (connection or channel context) | `external_aad`, per transport profile |

## Structure

A bound request is a COSE_Sign1 with an attached payload. Its protected header MUST contain:

- `alg` (1): the algorithm of the signing key, as given by the `alg` of the presented token's `cnf` key (#algorithms).
- `aauth-token` (TBD): the presented token: a CWT-form token as a byte string containing its COSE_Sign1 encoding, or a JWT-form token as a text string. Which token is presented to which party is as the AAuth Protocol's Keying Material section specifies.
- `aauth-target` (TBD): a map identifying where and what the request is for:
  - `"aud"`: the recipient's server identifier, as published in its metadata.
  - `"ep"`: the name of the metadata member that advertised the endpoint being called, for example `"person_token_endpoint"` or `"auth_token_endpoint"`; or, for a resource, an operation identifier the resource defines.
- `aauth-created` (TBD): the signature creation time as an integer (Unix time).

The unprotected header MUST be empty. The payload is the request's parameters: the JSON request body the AAuth Protocol defines for that endpoint, converted to CBOR as for token claims (#claims), with tokens appearing in request parameters (such as `resource_token`, `presented_token`, `subagent_token`) in either form. A request with no parameters has an empty map as its payload.

`external_aad` is supplied by the transport profile (#transport-profiles). It is empty unless the profile defines it.

## Verification

A recipient of a bound request MUST perform the following steps. Any failure is a signature failure, reported with the AAuth `Signature-Error` code given, in the manner the transport profile defines.

1. Decode the COSE_Sign1. If the protected header lacks `alg`, `aauth-token`, `aauth-target`, or `aauth-created`, or the unprotected header is not empty, fail with `invalid_input`.
2. Verify `aauth-target`: `"aud"` MUST equal the recipient's own server identifier and `"ep"` MUST name the endpoint or operation actually being invoked. Fail with `invalid_signature` otherwise. This step is what prevents a request made to one party or endpoint from being replayed at another.
3. Verify `aauth-created` is within the recipient's signature validity window (60 seconds by default), failing with `invalid_signature` if too old and `clock_skew` if too far ahead, as for HTTP.
4. Verify the presented token by its `typ`, per the AAuth Protocol and, for a CWT-form token, (#cwt-encoding). Fail with `invalid_jwt`, `expired_jwt`, `revoked_jwt`, `unknown_key`, `issuer_missing`, or `issuer_mismatch` as the AAuth Protocol specifies for the equivalent HTTP failure.
5. Take the public key from the presented token's `cnf`. If its `alg` is not one the recipient implements, or differs from the protected `alg`, fail with `unsupported_algorithm`.
6. Verify the COSE_Sign1 signature with that key over the Sig_structure ([@!RFC9052], Section 4.4), including the transport profile's `external_aad`. Fail with `invalid_signature`.

A recipient MAY maintain a replay cache keyed by the signing key's thumbprint, `aauth-created`, and `aauth-target`, for the duration of the validity window, as for HTTP. A transport profile that supplies a recipient-chosen challenge in `external_aad` makes such a cache unnecessary.

## Possession Without a Token {#possession-without-token}

Before an agent holds any token, an agent provider's enrollment step needs proof that the requester holds the key being enrolled, which on HTTP is the `hwk` scheme ([@!I-D.hardt-httpbis-signature-key]). In a bound request this is expressed by an `aauth-key` (TBD) protected header parameter carrying the COSE_Key in place of `aauth-token`; the request is signed with that key. Since the AAuth Protocol forbids the `hwk` scheme toward a PS, AS, or resource, a recipient other than an agent provider MUST reject a bound request carrying `aauth-key`.

Refresh under the two-key pattern ([@?I-D.hardt-aauth-bootstrap]) chains a new key to a durable one with a naming JWT under the `jkt-jwt` scheme. A bound request expresses it by carrying that naming token in `aauth-token`; the naming token MAY be a CWT whose `cnf` names the new key and which is signed by the durable key.

## Responses

This document does not define a response envelope. A response's content is what the AAuth Protocol defines for the endpoint, converted to CBOR, and its correlation with the request is the transport profile's. A transport profile MAY define signed responses; AAuth over HTTP does not sign them, and a profile that does not is no weaker than HTTP.

# Transport Profiles {#transport-profiles}

A bound request is transport-neutral. A transport profile adapts it to one transport and MUST specify:

- **Framing**: how one message is delimited. On a byte stream, a profile MAY carry a CBOR Sequence ([@!RFC8742]), since each CBOR data item is self-delimiting, or MAY prefix each message with its length. A profile SHOULD let a receiver bound a message's size before decoding it, which a length prefix does directly.
- **Endpoint addressing**: how the `"ep"` value of `aauth-target` relates to what the transport invokes.
- **`external_aad`**: whether the profile binds requests to a channel or a challenge, and with what bytes. A profile for a connection-oriented transport SHOULD supply a recipient-chosen, single-use challenge, which binds each request to that connection and that moment without depending on clock agreement.
- **Errors**: how a signature failure code, and the endpoint error codes of the AAuth Protocol, are returned.
- **Discovery**: how a client learns that a party accepts bound requests on this transport, and the party's server identifier.

## Local Channels

When an agent and an agent provider share a machine, the channel between them (a Unix domain socket, a named pipe, an inherited file descriptor) may convey operating-system peer credentials. Those credentials say which local account or process is at the other end; they do not say which key it holds. An agent provider MAY use them as policy input (for example, to decide which agent identifiers a local account may obtain) but MUST still verify a bound request's signature before issuing a token bound to a key. Without that proof, any process able to reach the channel could obtain a token for a key it does not hold, and a token for a key it does hold under an identity it should not have.

A local channel's access controls (file permissions, the directory it lives in) are the first line of defence and SHOULD restrict it to the accounts the agent provider serves. A challenge in `external_aad` is RECOMMENDED even locally: it prevents a bound request observed by one local process from being replayed by another.

# HTTP Presentation of CWT-Form Tokens {#http-presentation}

For completeness, a CWT-form token MAY be presented in the `Signature-Key` header under a `cwt` scheme whose parameter carries the COSE_Sign1 encoding as a Structured Field byte sequence ([@!RFC9651]):

~~~ http-message
Signature-Key: sig=cwt;cwt=:0oRYJaMBJgRYK2s3...:
~~~

Defining that scheme belongs in [@!I-D.hardt-httpbis-signature-key], to which this document proposes it. Everything else about the request (the HTTP Message Signature, covered components, and verification) is unchanged; the `signature-key` component covers the header as it does today. A recipient that does not implement the scheme answers `unsupported_scheme` with `Accept-Signature-Scheme`, and an agent falls back to the JWT form.

HTTP agents SHOULD continue to present JWT-form tokens, which every AAuth party accepts. The `cwt` scheme exists for deployments in which a CBOR-native party is also reached over HTTP and holds only a CWT-form token.

## Header Compression {#header-compression}

HPACK ([@?RFC7541]) and QPACK ([@?RFC9204]) let a sender add a header field to a connection's dynamic table and refer to it by index thereafter. An AAuth token is presented unchanged on every request to the same party until it is refreshed, so after its first use on a connection it costs a few bytes per request in either form.

HPACK's guidance that short, low-entropy credentials be sent as never-indexed literals exists because a compression oracle can recover an indexed value. An AAuth token is not a bearer credential: recovering one does not let an attacker use it without the private key it is bound to. A sender MAY therefore allow `Signature-Key` to be indexed. It should weigh that the token is not secret in another sense: an agent token's `sub` is a stable identifier ([@!I-D.hardt-oauth-aauth-protocol], Privacy Considerations), and a deployment that treats the agent's identity as confidential from on-path observers of compressed traffic should mark the field never-indexed.

# Security Considerations

## Two Encodings, One Meaning

The principal risk of a second encoding is divergence: a check performed on one form and forgotten on the other, or an identifier computed one way by one party and another way by the next. This document addresses the identifiers explicitly (#cross-encoding). Implementations SHOULD share one verification path for both forms after decoding, operating on a single internal representation of the claims, rather than maintaining two.

## Type Confusion

A CWT-form person token and auth token differ only in `typ`, as their JWT forms do. The AAuth requirement to reject a person token where an auth token is required applies unchanged; the CWT `typ` is protected, and a verifier that does not check it fails open exactly as with JWTs.

## Algorithm Confusion

Requiring fully-specified algorithms, taking the algorithm from the conveyed key rather than from the message, and requiring the protected `alg` of a bound request to equal the key's `alg`, together prevent a verifier from being steered to an algorithm the key was not meant for.

## Parsing

CBOR decoders are attack surface. A recipient SHOULD decode with limits on nesting depth, message size, and element counts; SHOULD reject indefinite-length items, duplicate map keys, and data after the top-level item; and MUST verify a signature over the bytes received rather than over a re-encoding. Deterministic encoding ([@!RFC8949], Section 4.2) is RECOMMENDED for senders, so that independent implementations produce identical bytes for identical content, but verification does not depend on it.

## Replay

A bound request without a challenge in `external_aad` is replayable, within the validity window, at the same target. That is the same exposure as an HTTP request signed per the AAuth Protocol, and the same mitigations apply.

# Privacy Considerations

This document changes no claim and introduces no identifier. A CWT-form token reveals what its JWT form reveals. The header compression guidance in (#header-compression) notes one place where encoding choices interact with the visibility of the agent identifier.

# IANA Considerations {#iana}

## CWT Claims {#iana-cwt-claims}

This document requests registration in the "CBOR Web Token (CWT) Claims" registry of the following claims, each with the JWT Claim Name and meaning given in [@!I-D.hardt-oauth-aauth-protocol]: `dwk`, `ps`, `parent_agent`, `agent_jkt`, `presented_jti`, `mission_s256`, `account`, `login_hint`, and `interaction`; and of `tenant`, with the meaning given by OpenID Connect Enterprise Extensions 1.0. Labels in the range 1 to 255 are requested for `dwk`, `ps`, `agent_jkt`, and `presented_jti`, which appear in most AAuth tokens.

## Media Types

This document requests registration of `application/aa-agent+cwt`, `application/aa-person+cwt`, `application/aa-resource+cwt`, and `application/aa-auth+cwt`, each with the structured syntax suffix `+cwt`, mirroring the JWT media types the AAuth Protocol registers.

## COSE Header Parameters

This document requests registration in the "COSE Header Parameters" registry of `aauth-token`, `aauth-target`, `aauth-created`, and `aauth-key`, as defined in (#request-binding).

## HTTP Signature Keys Scheme

The `cwt` scheme of (#http-presentation) is to be registered by [@!I-D.hardt-httpbis-signature-key].

# Design Rationale

## Why Not Recode Claim Values

Several AAuth claim values are base64url strings of binary data (`agent_jkt`, `mission_s256`), and a CBOR-first design would carry them as byte strings, saving about a quarter of their length. They remain text because AAuth compares them across tokens issued by different parties, and a party that issues one form and reads the other would otherwise convert on every comparison. The saving on a typical token is under 20 bytes.

## Why `kid` Stays a JWKS `kid`

A COSE-native design would publish a COSE key set and select keys by a binary `kid`. AAuth's trust model is that a verifier fetches one JWKS per issuer, and a second key-publication format would double that surface for no security benefit. Converting a JWK to a COSE key is mechanical.

## Why the Token Is Protected in a Bound Request

On HTTP the `signature-key` component, which carries the token, is covered by the signature. Placing `aauth-token` in the protected header gives a bound request the same property: an attacker cannot swap the presented token for another bound to the same key, for example to change which person token a resource sees.

# Implementation Status

*Note: This section is to be removed before publishing as an RFC.*

TBD

{backmatter}

# Size Comparison {#size-comparison}

Measured for the example agent token of (#claims), signed with Ed25519, with an issuer `kid` that is a 43-character JWK thumbprint:

| Form | Bytes |
|---|---|
| JWT (JWS Compact) | 592 |
| CWT, AAuth claims under text labels | 316 |
| CWT, AAuth claims under integer labels | 315 |
| CWT as a base64 Structured Field byte sequence (HTTP) | 420 |

Most of the difference is base64url overhead on the payload and the signature, and the JSON encoding of the key. Integer labels for AAuth claims save one byte per claim on this token, because `dwk` and `ps` are short; the saving is larger on resource and auth tokens.

# Example: A Person Token Request over a CBOR Transport

An agent holding a CWT-form agent token asks its PS for a person token for a resource. The request parameters are those of the AAuth person token endpoint. Values are illustrative and abbreviated.

~~~ cbor-diag
18([                                        / COSE_Sign1 /
  << {
    1: -19,                                 / alg: Ed25519 /
    TBD-aauth-token: h'd28458...',          / agent token, CWT form /
    TBD-aauth-target: {
      "aud": "https://ps.example",
      "ep": "person_token_endpoint"
    },
    TBD-aauth-created: 1746317000
  } >>,
  {},
  << {
    "resource": "https://resource.example",
    "capabilities": ["interaction"]
  } >>,
  h'8a1c...'                                / signature by the agent key /
])
~~~

The PS verifies the bound request per (#request-binding), then processes the parameters exactly as it would the JSON body of an HTTP request to its person token endpoint, and returns the person token in the form the transport profile and the agent's request call for.

# Acknowledgments

TBD
