---
v: 3

title: "CBOR Encoded Certificate Revocation Management"
docname: draft-liao-cose-c509-revocation-latest
abbrev: C509 Revocation

ipr: trust200902
area: Security
wg: COSE Working Group
kw: Internet-Draft
cat: std
submissiontype: IETF

coding: utf-8

pi:
  toc: yes
  sortrefs: yes
  symrefs: yes
  tocdepth: 4

venue:
  group: "CBOR Object Signing and Encryption (cose)"
  type: "Working Group"
  mail: "cose@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/cose/"
  github: "lijun-nio/idc509rev"

author:
  - name: Lijun Liao
    org: NIO Inc.
    email: lijun.liao@nio.io
    country: China
  - name: Marco Tiloca
    org: RISE AB
    email: marco.tiloca@ri.se
    country: Sweden
  - name: Joel Höglund
    org: RISE AB
    email: joel.hoglund@ri.se
    country: Sweden
  - name: Rikard Höglund
    org: RISE AB
    email: rikard.hoglund@ri.se
    country: Sweden
  - name: Shahid Raza
    org: University of Glasgow
    email: shahid.raza@glasgow.ac.uk
    country: United Kingdom

normative:
  RFC5280:
  RFC6066:
  RFC6960:
  RFC7468:
  RFC8226:
  RFC8610:
  RFC8742:
  RFC8949:
  RFC9147:
  RFC9054:
  RFC9360:
  RFC9682:
  RFC9277:
  RFC9846:
  I-D.ietf-cose-cbor-encoded-cert:
  STIR-OCSP: I-D.ietf-stir-certificates-ocsp
  IANA.cose:
  IANA.cbor-encoded-x509-c509:
  IANA.tls-extensiontype-values:

informative:
  I-D.liao-cose-c509-additions:
  RFC3280:
  RFC7228:
  RFC7252:
  RFC7925:
  RFC9654:
  RFC9861:
  FIPS180-4:
    title: Secure Hash Standard (SHS)
    author:
      org: National Institute of Standards and Technology
    date: August 2015
    seriesinfo:
      "FIPS PUB": "180-4"
      DOI: 10.6028/NIST.FIPS.180-4
    target: https://doi.org/10.6028/NIST.FIPS.180-4
  POSIX:
    title: IEEE Standard for Information Technology--Portable Operating System Interface (POSIX(TM)) Base Specifications, Issue 7
    target: https://pubs.opengroup.org/onlinepubs/9699919799/
    date: January 2018
  CborMe:
    target: https://cbor.me/
    title: CBOR Playground
    author:
      - ins: C. Bormann
    date: May 2018
  CRLSets:
    title: CRLSets - The Chromium Projects
    target: https://www.chromium.org/Home/chromium-security/crlsets/
  CRLite:
    title: mozilla/crlite
    target: https://github.com/mozilla/crlite
  X.690:
    title: "ASN.1 encoding rules: Specification of Basic Encoding Rules (BER), Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER)"
    target: https://www.itu.int/rec/T-REC-X.690
  TinyOCSP:
    title: "Lightweight certificate revocation for low-power IoT with end-to-end security"
    author:
      - ins: J. Höglund
      - ins: M. Furuhed
      - ins: S. Raza
    date: 2023
    seriesinfo:
      "Journal of Information Security and Applications": "73:103424"
      DOI: 10.1016/j.jisa.2023.103424
    target: https://doi.org/10.1016/j.jisa.2023.103424

entity:
  SELF: "[RFC-XXXX]"

--- abstract

This document specifies CBOR-encoded PKI structures for use with C509 certificates (draft-ietf-cose-cbor-encoded-cert), X.509 certificates (RFC 5280), and future certificate types. It defines C509 CRL and C509 OCSP, compact CBOR encodings of X.509 Certificate Revocation Lists (RFC 5280) and OCSP messages (RFC 6960), respectively. The structures defined in this document are certificate-type agnostic and can be used with C509 certificates, X.509 certificates, or future certificate types without modification. C509 OCSP improves on RFC 6960 by signing a wider set of fields to prevent algorithm-substitution and certificate-chain substitution attacks, replacing the two-hash issuer identity with a single certificate hash, and identifying all participants (requestor, responder, issuer) by a uniform certificate hash rather than type-specific fields. C509 CRL and C509 OCSP are not wire-format-compatible with their DER-encoded X.509 counterparts and cannot be converted to or from them without semantic interpretation. Additionally, this document specifies the PEM representation of the C509 structures following the framework of RFC 7468.


--- middle

# Introduction {#intro}

Public Key Infrastructure (PKI) for constrained environments {{RFC7228}} requires compact certificate representations and compact revocation information.  {{I-D.ietf-cose-cbor-encoded-cert}} defines C509 certificates, a CBOR encoding of X.509 certificates {{RFC5280}} that reduces certificate size by over 50% for typical constrained-device profiles. However, revocation mechanisms such as Certificate Revocation Lists (CRLs) and Online Certificate Status Protocol (OCSP) messages have not yet received the same treatment.

CRLs as defined in {{RFC5280}} can be large, especially when many certificates have been revoked or when CRL extensions add overhead.  In the complementary OCSP mechanism defined in {{RFC6960}}, OCSP responses carry per-certificate status information and may be exchanged during TLS {{RFC9846}} and DTLS {{RFC9147}} handshakes via OCSP stapling {{RFC6066}}, directly affecting handshake latency.

Note on terminology: The label "C509" is used for consistency with the C509 certificate encoding and to promote a cohesive C509 PKI ecosystem (C509 certificates, CRLs, OCSP, and related tooling). Although this document uses "C509" in its names, the encodings and protocols defined here are certificate-type agnostic and apply equally to X.509 certificates and other certificate types; see {{cert-type-interop}}.

This document specifies:

- **C509 CRL** -- a natively signed CBOR {{RFC8949}} encoding of X.509 CRLs ({{RFC5280, Section 5}}).  The signature is computed over the CBOR Sequence {{RFC8742}} `TBSCertList`; no ASN.1 encoding is involved. Three key improvements are made over {{RFC5280}}:

   - Reduce the search complexity for a given certificate serial number from O(n) to O(log(n)):

     - Replace the implicit `certificateIssuer` mechanism with explicit per-issuer grouping.

     - Use a dedicated list for the `removeFromCRL` revocation entries.

     - Use fixed-length entry encoding.

   - Define a new standalone `C509CRLInfo` structure to carry CRL information without the (large) revocation list itself.

   - Define dedicated fields for the common extensions to simplify the encoding: `crlNumber`, `authorityKeyIdentifier`, `deltaCRLIndicator`.

- **C509 OCSP** -- a CBOR encoding of OCSP requests and responses ({{RFC6960}}).  The encoding compresses common fields while preserving semantic equivalence, except for the meaning of the revocation time ({{revocation-date}}).  Three key improvements are made over {{RFC6960}}:

   - The signature in signed requests and responses is computed over a wider set of fields than in {{RFC6960}}, including the signature algorithm and the certificate chain, preventing algorithm-substitution and certificate-chain substitution attacks.

   - The issuer is identified by a single hash over the issuer certificate (`issuerCertHash`) rather than by the two-hash `CertID`, reducing per-issuer overhead.

   - All participants (requestor, responder, issuer) are identified by a hash over their certificate (`requestorCertHash`, `responderCertHash`, `issuerCertHash`) rather than by a plaintext Subject distinguished name or SubjectKeyIdentifier, avoiding structural `CHOICE` types such as the X.509 `ResponderID` (`byName` or `byKey`) and simplifying support for different certificate types (e.g., C509, X.509, or future types) because the same hash applies regardless of the certificate encoding.

The CRL and OCSP structures defined in this document are certificate-type agnostic: they can be used with C509 certificates, X.509 certificates, or any future certificate type without modification; see {{cert-type-interop}}.

C509 CRL and C509 OCSP apply the same compression techniques as C509 certificates: static fields are elided, OIDs are replaced with short integers, time values are compressed to POSIX timestamps, and redundant encoding is removed.  Implementers may use the CBOR playground {{CborMe}} to inspect encoded examples.

C509 CRL and C509 OCSP are not wire-format-compatible with their DER-encoded counterparts defined in {{RFC5280}} and {{RFC6960}}.  Systems that use C509 CRL or C509 OCSP must explicitly support these CBOR-encoded formats; they cannot be transparently substituted for or derived from the corresponding DER-encoded structures.

C509 CRL and C509 OCSP are designed to be compatible with certificate profiles for constrained deployments, such as {{RFC7925}}.

# Alternative Certificate Status Checking Mechanisms {#status-alternatives}

This section considers both widely deployed certificate-status mechanisms and closely related prior work for constrained environments.  Several such mechanisms can be used to check certificate status, but none of them replaces the work in this document.

- **X.509 CRLs and OCSP** ({{RFC5280}}, {{RFC6960}}) provide the baseline revocation mechanisms, but their DER encodings are not compact enough for constrained deployments and are not certificate-type agnostic.  This document keeps their semantics, except for the meaning of the revocation date ({{revocation-date}}), while defining CBOR encodings that are smaller and easier to process.

- **OCSP stapling** ({{RFC6066}}, {{RFC9846}}) reduces client latency by having the server provide a fresh OCSP response, but it does not define a revocation status format of its own.  It still depends on the underlying OCSP message structure, so it cannot replace a compact, standalone status representation.

- **Short-lived certificates** reduce reliance on revocation, but they do not provide revocation status when certificates must remain valid for longer periods or must be withdrawn immediately after compromise.  They also shift the problem to more frequent issuance and renewal rather than eliminating status checking.

- **CRLSets** {{CRLSets}} are a browser-distributed revocation blocklist rather than a general-purpose revocation protocol.  They cover only a limited subset of certificates and are tied to a specific browser ecosystem, so they cannot provide complete, interoperable status checking for arbitrary C509, X.509, or future certificate types.

- **CRLite** {{CRLite}} compresses revocation information into a browser-oriented filter-based representation, which is useful for client-side deployment at scale.  However, it is not a wire-format replacement for CRLs or OCSP, does not preserve the full per-certificate status structures defined here, and is not a certificate-type-agnostic status format that other implementations can exchange directly.

- **Compact CBOR revocation for IoT (TinyOCSP and CCRL)** {{TinyOCSP}} are prior research mechanisms that reduce OCSP and CRL overhead for low-power IoT, confirming the feasibility and benefits of CBOR-based revocation on constrained hardware.  They are a precursor to this work.  However, they were specified as point solutions rather than as interoperable, certificate-type-agnostic wire formats aligned with the C509 certificate encoding {{I-D.ietf-cose-cbor-encoded-cert}}; this document generalizes those mechanisms into complete C509 CRL and C509 OCSP structures usable with C509, X.509, and future certificate types.

The compactness benefit over the DER-encoded baselines is concrete and substantial.  For the representative profiles in the worked examples ({{examples}}), C509 CRLs are 38% to 49% smaller than the corresponding X.509 CRLs (for example, a CRL carrying revoked certificates is 263 bytes versus 496 bytes, a 47% reduction), and C509 OCSP messages are 40% to 69% smaller (for example, a Simple OCSP request is 72 bytes versus 164 bytes, and a Basic OCSP response without the responder's certificate is 273 bytes versus 839 bytes); see {{tab-examples-overview}}.

These alternatives are useful in specific deployments, but they do not provide the CBOR-based, certificate-type-agnostic revocation structures defined here for C509, X.509, and future certificate types.

# Terminology {#terminology}

{::boilerplate bcp14-tagged}

This document uses the terminology from {{RFC5280}}, {{RFC6960}}, {{RFC7228}}, {{RFC8610}}, {{RFC8742}}, {{RFC8949}}, and {{RFC9682}}.  Unless otherwise stated, "CBOR" refers to deterministically encoded CBOR as specified in {{RFC8949, Sections 4.2.1 and 4.2.2}}.

# Common Types {#common-types}

The following types are imported from {{I-D.ietf-cose-cbor-encoded-cert}}: `Name`, `Extension`, `Extensions`, `Defined`, `COSE_C509`, and `AlgorithmIdentifier`. Additionally, the following type is imported from {{RFC9360}}: `COSE_X509`.

This document further defines the following constrained aliases for use in all CDDL definitions:

~~~~~~~~~~~ cddl
uint8 = uint .le 255

uint32 = 0..4294967295             ; 2^32 - 1

uint63 = 0..9223372036854775807    ; 2^63 - 1

int16 = -32768..32767

IntAlgorithmIdentifier = int16

COSEHashAlgorithm = int16

IntExtension = ( extensionID: IntExtensionID,
                 extensionValue: Defined )

IntExtensionID = 1..9223372036854775807 / ;   2^63 - 1
                 -9223372036854775807..-1  ; -(2^63 - 1)

IntExtensions = [ * IntExtension ]
~~~~~~~~~~~
{: sourcecode-name="c509common.cddl"}

The CDDL definitions in this document are split into three files: `c509common.cddl` (the definitions above), `c509crl.cddl` ({{c509crl}}), and `c509ocsp.cddl` ({{c509ocsp}}).  Both `c509crl.cddl` and `c509ocsp.cddl` depend on `c509common.cddl` and on the types imported from {{I-D.ietf-cose-cbor-encoded-cert}} and {{RFC9360}}.

`IntAlgorithmIdentifier` is an integer algorithm identifier.  It is used in this document for signature algorithm identifiers, such as the `signatureAlgorithm` and `sigIdentifier` fields, and for public key algorithm identifiers in `pubKeyAlgIdentifiers`.  A signature algorithm identifier MUST be a value from the "C509 Signature Algorithms" registry {{IANA.cbor-encoded-x509-c509}} that identifies an actual signature algorithm producing a signature value.  In particular, `id-alg-unsigned` (5) and the static Diffie-Hellman proof-of-possession algorithms (14, 15, and 16) MUST NOT be used.  Public key algorithm identifiers are taken from the "C509 Public Key Algorithms" registry {{IANA.cbor-encoded-x509-c509}}.

`COSEHashAlgorithm` is an `int16` whose value is a hash algorithm identifier from the "COSE Algorithms" registry {{IANA.cose}}.  It is used for the `hashAlgorithm` field of C509 OCSP requests and responses; see {{hash-algs}}.

`IntExtension` is the instantiation of `Extension` from {{I-D.ietf-cose-cbor-encoded-cert}} with an integer `extensionID`.  As in C509 certificates ({{I-D.ietf-cose-cbor-encoded-cert, Section 3.1.10}}), the absolute value of `extensionID` identifies the extension in the namespace of the "C509 Extensions" registry, and its sign indicates whether the extension is critical: critical extensions are encoded with a negative sign and non-critical extensions with a positive sign.  It is used throughout this document wherever a single extension appears in the wire encoding.

`IntExtensions` is the instantiation of `Extensions` from {{I-D.ietf-cose-cbor-encoded-cert}} where all embedded `Extension` entries are `IntExtension` entries.  An `IntExtensions` field with no extensions is encoded as an empty array.

This document supports only the integer form of `extensionID`.  The unwrapped CBOR OID form of `extensionID` that C509 certificates permit ({{I-D.ietf-cose-cbor-encoded-cert, Section 3.1.10}}) is not supported for C509 CRLs or C509 OCSP messages.  An extension can be carried only if it has an integer identifier and a value encoding applicable to CRLs or OCSP.  The identifier is not limited to values registered at the time of writing; values in the Private Use range, and values that later specifications assign from the Future Use range of the "C509 Extensions" registry (e.g., the PEN-scoped identifiers defined in {{I-D.liao-cose-c509-additions}}), may also be used.

Within one `IntExtensions` value, the absolute value of each `extensionID` MUST be unique.  That is, the same extension MUST NOT appear more than once in one `IntExtensions` value, irrespective of its criticality.  A receiver MUST reject an `IntExtensions` value that violates this rule.

The same extension, identified by the absolute value of `extensionID`, MAY appear at multiple levels where its definition permits it.  For a given issuer or certificate, the receiver MUST use the occurrence at the lowest applicable level, including its value and criticality; that occurrence overrides occurrences at higher levels only within its scope.  In a C509 CRL, the per-issuer `PerIssuerRevokedCerts.extensions` takes precedence over `crlExtensions`.  In a Basic OCSP request, `SingleCertRequest.extensions` takes precedence over `PerIssuerOCSPRequest.extensions`, which takes precedence over the request-level `extensions`.  In a Basic OCSP response, `SingleCertResponse.extensions` takes precedence over `PerIssuerOCSPResponse.extensions`, which takes precedence over the response-level `extensions`.  The Simple OCSP request and response each have only one `extensions` field, so there is no precedence between levels in those messages.  This rule does not permit an extension to appear at a level where its definition prohibits it.  The critical-extension processing requirements below apply to every occurrence, including one overridden for a particular issuer or certificate.

A receiver MAY ignore an unrecognized non-critical extension.  If a critical extension at any level is unrecognized or cannot be processed, the receiver MUST NOT use the entire C509 CRL or OCSP response to determine the status of any certificate.  For a C509 OCSP request, the responder MUST reject the entire request and SHOULD return a `C509ErrorOCSPResponse` with `responseStatus` set to `malformedRequest` (1).  This CRL behavior follows {{RFC5280, Sections 5.2 and 5.3}}; the same treatment is applied to C509 OCSP messages.

# Encoding of Time Fields {#time-encoding}

Time fields are encoded as unwrapped CBOR epoch-based date/time (`~time`).  The value MUST be a non-negative integer.  In POSIX time {{POSIX}}, leap seconds are ignored; a leap second has the same POSIX time as the second before it.

# C509 CRL {#c509crl}

## Overview

A C509 CRL is a natively signed CBOR {{RFC8949}} encoding of an X.509 v2 CRL as defined in {{RFC5280, Section 5}}.  The signature is computed over the CBOR Sequence {{RFC8742}} `TBSCertList`; no ASN.1 encoding is involved.  A C509 CRL preserves the semantics of the corresponding DER-encoded X.509 CRL for the subset of RFC 5280 structures supported by this document, except that the revocation date has the meaning defined in {{revocation-date}}.

A C509 CRL is not wire-format-compatible with a DER-encoded X.509 CRL.  The two formats cannot be mechanically converted to or from each other without semantic interpretation of the contained data.

## C509 CRL CDDL {#crl-cddl}

The following CDDL defines the top-level `C509CertificateList` structure and the `TBSCertList` sequence:

~~~~~~~~~~~ cddl
C509CertificateList = [
  TBSCertList,
  signatureValue : any,
]

TBSCertList = (
  CRLInfoData,
  revokedCertsList       : [+ PerIssuerRevokedCerts] / null
)

C509CRLInfo = [ CRLInfoData ]

CRLInfoData = (
  crlType                : 0, ; int16
  signatureAlgorithm     : IntAlgorithmIdentifier,
  authoritySubject       : NameVariant,
  authorityKeyIdentifier : bytes,
  crlNumber              : CRLNumber,
  thisUpdate             : ~time,
  nextUpdate             : uint63 / null,
  baseCrlNumber          : CRLNumber / null,
  crlExtensions          : IntExtensions,
)

CRLNumber = 1..9223372036854775807

PerIssuerRevokedCerts = (
  issuer                 : NameVariant / null,
  revokedCertsControl    : RevokedCertsControl / null,
  extensions             : IntExtensions,
  revokedCerts           : bytes .size (1..2147483647) / null,
  removedFromCRLCerts    : bytes .size (1..2147483647) / null,
)

NameVariant = [
  type                   : uint .le 255,
  name                   : any,
]

RevokedCertsControl = [
  flags               : uint32,
  serialNumberLength  : 1..20,
  dateLength          : uint .le 8,
  baseDate            : ~time,
]
~~~~~~~~~~~
{: sourcecode-name="c509crl.cddl"}
{: #fig-CRLcddl title="CDDL for C509CertificateList"}

## Field Encodings {#crl-fields}

### CRLInfoData and C509CRLInfo {#crlinfo}

`CRLInfoData` is a CDDL group that carries all CRL fields except `revokedCertsList`.  `C509CRLInfo` is the standalone CBOR array form of `CRLInfoData`; it can be used to convey CRL information (crlType, signature algorithm, issuer identity, CRL number, validity window, base CRL number, extensions) without the potentially large revocation list.  `TBSCertList` embeds `CRLInfoData` and adds `revokedCertsList`.

### crlType

The `crlType` field identifies the format of `C509CertificateList` and `C509CRLInfo`:

| Value | Type | Description |
|:-----:|:-----|:------------|
| 0 | Basic | The format defined in this document |
{: #tab-crl-types title="CRL types"}

Future specifications may define additional types by assigning new integer values.

### signatureAlgorithm

The `signatureAlgorithm` field is an integer identifying the algorithm used to compute `signatureValue`.  It MUST identify an actual signature algorithm in the "C509 Signature Algorithms" registry, as specified in {{common-types}}.

Unlike in {{RFC5280}}, where the signature algorithm appears outside the `TBSCertList` and is therefore not covered by the CRL signature, `signatureAlgorithm` is part of `CRLInfoData` within `TBSCertList` and is therefore covered by the signature.  This prevents algorithm-substitution attacks on the CRL.

### NameVariant {#name-variant}

A `NameVariant` carries the name of a CA, together with the type of the certificate from which the name is taken.  This allows a C509 CRL to identify CAs that hold C509 certificates, X.509 certificates, or certificates of other types.

- The `type` field identifies the certificate type.  Its value is taken from the "TLS Certificate Types" registry {{IANA.tls-extensiontype-values}}.
- The `name` field contains the name, encoded as determined by `type`.

This document defines the encoding of `name` for the following certificate types:

- `type` = 0 (X509): `name` is a byte string containing the DER-encoded ({{X.690}}) X.501 `Name` ({{RFC5280, Section 4.1.2.4}}).
- `type` = 4 (C509): `name` is a `Name` as defined in {{I-D.ietf-cose-cbor-encoded-cert}}.

A CBOR re-encoded X.509 certificate (`c509CertificateType` = 3) is treated as an X.509 certificate: its `NameVariant` uses `type` = 0 and the DER-encoded X.501 name of the corresponding X.509 certificate.  A natively signed C509 certificate (`c509CertificateType` = 2) uses `type` = 4.

For any other certificate type that defines names, the name is encoded as follows, unless the specification of that certificate type defines otherwise: if the certificate type is CBOR-encoded, `name` is the CBOR data item that represents the name in the certificate; otherwise, `name` is a byte string containing the name in the original encoding of the certificate type.

A receiver that does not support the certificate type indicated by `type` cannot interpret `name`.  It MUST NOT match such a `NameVariant` with any certificate.

### authoritySubject and authorityKeyIdentifier

The `authoritySubject` and `authorityKeyIdentifier` fields identify the CRL authority.

The `authoritySubject` field identifies the subject of the CRL issuer as a `NameVariant` ({{name-variant}}).  Its `type` identifies the type of the CRL issuer's certificate, and its `name` is the subject name of that certificate.  For example, when the CRL is issued by a CA with a natively signed C509 certificate, `authoritySubject` is `[4, subject]`, where `subject` is identical to the `subject` field of the authority certificate.  When the CRL is issued by an X.509 CA (e.g., in a hybrid deployment where a legacy CA issues a C509-format CRL), `authoritySubject` is `[0, subject]`, where `subject` is a byte string containing the DER-encoded `subject` field of the issuing X.509 CA certificate.  A CBOR re-encoded X.509 certificate uses the subject name of the corresponding DER-encoded X.509 certificate.

The `authorityKeyIdentifier` field is identical to the value of the authority's `subjectKeyIdentifier` extension.  This field corresponds to the X.509 CRL extension `authorityKeyIdentifier` ({{RFC5280, Section 5.2.1}}).  It is promoted to a dedicated field because it MUST be present in conforming X.509 CRLs and because making it explicit simplifies the structure and reduces encoded size compared to representing it as a generic extension.

### crlNumber

The `crlNumber` field is encoded as a positive integer (`CRLNumber`, from 1 to 2^63 - 1).  It corresponds to the `cRLNumber` extension in {{RFC5280, Section 5.2.3}}, which this document replaces with a dedicated field.  The value is monotonically increasing for both full and delta CRLs.

### thisUpdate and nextUpdate

The `thisUpdate` field is encoded as described in {{time-encoding}}.  The `nextUpdate` field is encoded as a `uint63` representing the number of seconds from `thisUpdate` until the next CRL is expected to be issued.  It is encoded as `null` when no next update time is known.

### baseCrlNumber

The `baseCrlNumber` field is encoded as `null` for a full CRL.  For a delta CRL, it contains the CRL number of the corresponding base full CRL.  It corresponds to the `deltaCRLIndicator` extension in {{RFC5280, Section 5.2.4}}, which this document replaces with a dedicated field.

### reasonCode Encoding {#reasoncode-encoding}

The `reasonCode` ENUMERATED value is encoded as one unsigned byte.  The byte values are aligned with the ENUMERATED values of the `CRLReason` type defined in {{RFC5280, Section 5.3.1}}; a C509 `revocationReason` byte value equals the corresponding ASN.1 ENUMERATED integer value for the same reason code.

| Byte | reasonCode             |
|:----:|:-----------------------|
| 0x00 | unspecified            |
| 0x01 | keyCompromise          |
| 0x02 | cACompromise           |
| 0x03 | affiliationChanged     |
| 0x04 | superseded             |
| 0x05 | cessationOfOperation   |
| 0x06 | certificateHold        |
|   -  | removeFromCRL          |
| 0x09 | privilegeWithdrawn     |
| 0x0A | aACompromise           |
{: #tab-reasoncode title="reasonCode encoding"}

`removeFromCRL` (enumeration value 0x08) is not a revocation reason in this encoding and MUST NOT be used in `revokedCerts` or `RevokedInfo.revocationReason`.  Certificates removed from a CRL are instead indicated in the `removedFromCRLCerts` field of `PerIssuerRevokedCerts`.

Other reason code values not listed in {{tab-reasoncode}} may be defined in the future.  A receiver MUST NOT reject a CRL or OCSP response solely because it does not recognize a reason code.  It MUST treat a certificate listed in `revokedCerts` or represented by `RevokedInfo` as revoked even if its reason code is unrecognized.

### revokedCertsList and PerIssuerRevokedCerts {#revoked-certs-list}

#### Design Considerations

In X.509 CRLs ({{RFC5280, Section 5.3.3}}), an indirect CRL uses the `certificateIssuer` CRL entry extension to indicate that a revocation entry -- and all subsequent entries -- belongs to a different issuer.  This mechanism has two significant drawbacks:

- It is implicit and positional, making it difficult to parse correctly and error-prone to implement.
- It is impossible to represent an issuer that has no currently revoked certificates (e.g., to carry per-issuer extensions or to explicitly indicate that the issuer is known but has an empty revocation list), because there is no entry to attach the `certificateIssuer` extension to.

`PerIssuerRevokedCerts` solves both problems by introducing an explicit intermediate structure that groups all revocation information for one issuer.  The issuer is identified directly in the `issuer` field of the structure rather than being inferred from the position of a CRL entry extension.  This makes the grouping unambiguous and easy to parse, and it allows an issuer to appear in the list even when it has no revoked certificates.

A second design problem in X.509 CRLs is that each revocation entry has variable length because:

- the serial number length differs between certificates,

- the revocation date uses different encodings depending on whether the date falls before or after 2050,

- optional per-entry extensions (e.g., reason code) may or may not be present.

This variable-length layout makes it impossible to determine whether a given serial number is present in the list without scanning every entry sequentially, resulting in O(n) lookup time.

In this document, the `revokedCertsControl` structure introduces fixed parameters (`serialNumberLength`, `dateLength`) that make every entry within `revokedCerts` exactly the same size.  The `flags` field can additionally indicate that entries are sorted in ascending order by serial number, enabling binary search and reducing lookup time to O(log(n)).  Using a compact byte-string concatenation rather than a CBOR array of structured items further reduces encoded size and accelerates parsing.  Furthermore, certificates removed from the CRL (delta CRL `removeFromCRL` entries in X.509) are kept in a dedicated `removedFromCRLCerts` field rather than mixed into `revokedCerts`.  This keeps `revokedCerts` free of removal noise, reducing its size and allowing implementations to process currently revoked and removed entries independently.

#### Fields

The `revokedCertsList` field is either a CBOR array of one or more `PerIssuerRevokedCerts` entries, each describing the revocation state for certificates issued by one issuer, or CBOR `null`.  Since `PerIssuerRevokedCerts` is a CDDL group, the fields of each entry are inlined in the array rather than wrapped in a nested array; an array with n entries therefore contains 5n elements.  `revokedCertsList` MUST be encoded as CBOR `null` when all of the following conditions hold: no certificates are currently revoked, no certificates have been removed from the CRL, the only issuer that would appear is the CRL's own `authoritySubject` (i.e., the `issuer` field is `null`), and there are no non-empty per-issuer extensions.

Since each `PerIssuerRevokedCerts` entry identifies its issuer by a `NameVariant` ({{name-variant}}), a single C509 CRL may contain entries for certificates of different types.  For example, a CRL may contain one `PerIssuerRevokedCerts` entry for C509 certificates and one for X.509 certificates.  All certificates covered by one `PerIssuerRevokedCerts` entry are of the type indicated by the `type` of its `issuer`, or of `authoritySubject` if `issuer` is `null`; certificates of different types are listed in separate entries.

A given issuer, identified by the effective `NameVariant` (`authoritySubject` when `issuer` is `null`, otherwise `issuer`), MUST NOT appear in more than one `PerIssuerRevokedCerts` entry.  Within an entry, a serial number MUST NOT appear more than once in `revokedCerts` or `removedFromCRLCerts`, or appear in both fields.  A receiver is not required to verify these requirements.  When looking up a certificate, a receiver uses the first `PerIssuerRevokedCerts` entry whose effective issuer matches the certificate's issuer.  If a serial number appears more than once in `revokedCerts` or `removedFromCRLCerts`, or in both, after the first occurrence of a serial number, the consumer MUST ignore any additional occurrence.

Each `PerIssuerRevokedCerts` entry describes revoked certificates for one issuer using the following fields:

- The `issuer` field identifies the issuer of the certificates covered by this `PerIssuerRevokedCerts` entry as a `NameVariant` ({{name-variant}}).  Its `type` identifies the type of the covered certificates, and its `name` is their issuer name.  For a C509 certificate whose `issuer` field is `null`, the issuer name is its `subject` field.  For example, when the covered certificates are natively signed C509 certificates, `issuer` is `[4, name]`, where `name` is their C509 issuer name; when they are X.509 certificates, `issuer` is `[0, name]`, where `name` is a byte string containing their DER-encoded X.501 issuer name.  A CBOR re-encoded X.509 certificate uses the issuer name of the corresponding DER-encoded X.509 certificate.  If the issuer is identical to the CRL's `authoritySubject` field, it MUST be encoded as CBOR `null`.

- The `revokedCertsControl` field defines the controls for interpreting `removedFromCRLCerts` and `revokedCerts`.  If either `removedFromCRLCerts` or `revokedCerts` is non-`null`, `revokedCertsControl` MUST NOT be `null`.  If both `removedFromCRLCerts` and `revokedCerts` are `null`, `revokedCertsControl` MUST be `null` to reduce CRL size.

  - The `flags` field is an unsigned integer encoding boolean control bits for `crlType = 0`: bit 0 indicates whether entries in both `revokedCerts` and `removedFromCRLCerts` are sorted in strictly ascending order by the integer value of the certificate serial number; bit 1 indicates whether each revoked entry contains a reason code.  Bits 2 and higher are reserved for `crlType = 0` and MUST be zero and MUST be ignored by receivers.  Future `crlType` values defined in successor documents may assign additional bit meanings.

  - The `serialNumberLength` field defines the length, in bytes, of each certificate serial number.  It MUST be the smallest positive number of bytes that can encode the largest serial number across both `revokedCerts` and `removedFromCRLCerts`.

    Each certificate serial number is encoded as a fixed-length big-endian integer of length `serialNumberLength`.  If the encoded value is shorter than `serialNumberLength`, it is left-padded with zeros.

  - The `dateLength` field defines the length, in bytes, of each big-endian revocation-date or removal-date offset relative to `baseDate`.  A value of 0 means that no dates are included in either list.  This is permitted in C509-native deployments where the dates are not required -- for example, when minimizing revocation data is more important than recording the time.  Implementations that need to convert a C509 CRL to an RFC 5280 DER-encoded CRL MUST set `dateLength` to a non-zero value, since {{RFC5280, Section 5.1}} requires a `revocationDate` in every CRL entry.  When `dateLength` is non-zero, it MUST be the smallest positive number of bytes that can encode the largest offset across both lists; if all offsets are zero, it MUST be 1.  Each offset is left-padded with zero bytes as needed to reach `dateLength`.

  - The `baseDate` field is a reference time used to compute revocation and removal dates, encoded as described in {{time-encoding}}.  When `dateLength` is non-zero, `baseDate` MUST NOT be later than the earliest revocation or removal date in the two lists of this `PerIssuerRevokedCerts` entry.  It is RECOMMENDED to set it to that earliest date, as this minimizes the magnitude of stored offsets and reduces encoding size.  The dates are stored as non-negative offsets, in seconds, from `baseDate`.  When `dateLength` is 0, `baseDate` MUST be 0 and receivers MUST ignore it.

- The `extensions` field contains per-issuer extensions.

- The `revokedCerts` field is a CBOR byte string containing the concatenated byte sequence of revoked-certificate entries.  Each entry is the concatenation of:
  - a big-endian encoded certificate serial number of length `serialNumberLength`;
  - a big-endian encoded revocation-date offset from `baseDate`, in seconds, of length `dateLength` (absent when `dateLength` is 0); and
  - an optional reason code (1 byte if bit 1 of `flags` is set, absent otherwise).

  If there are no entries, this field MUST be encoded as CBOR `null` instead of a zero-length byte string.

  The revocation date for a given entry is recovered by adding the stored offset to `baseDate`.  When `dateLength` is 0, no revocation date is stored and no date recovery is possible.

  Revoked-certificate entries have a fixed length.  If bit 0 of `flags` is set, entries MUST be sorted in strictly ascending order by serial number, enabling binary search for a given serial number in O(log(n)) time.

- The `removedFromCRLCerts` field contains a concatenated byte sequence of entries for certificates removed from the CRL since publication of the CRL with `crlNumber = baseCrlNumber`.  Each entry is the concatenation of:
  - a big-endian encoded certificate serial number of length `serialNumberLength`; and
  - a big-endian encoded removal-date offset from `baseDate`, in seconds, of length `dateLength` (absent when `dateLength` is 0).

  If there are no entries, this field MUST be encoded as CBOR `null` instead of a zero-length byte string.  This field MUST be `null` in a full CRL (when `baseCrlNumber` is `null`); removals are only permitted in delta CRLs.

  The removal date for a given entry is recovered by adding the stored offset to `baseDate`.  When `dateLength` is 0, no removal date is stored and no date recovery is possible.

  Removed-certificate entries have a fixed length.  If bit 0 of `flags` is set, entries MUST be sorted in strictly ascending order by serial number, enabling binary search for a given serial number in O(log(n)) time.

### CRL Extensions

The `crlExtensions` field contains extensions for the CRL.  This document defines no new CRL-level extension; among the extensions defined in {{RFC5280}}, it carries only `freshestCRL` ({{ext-freshest-crl}}) and `issuingDistributionPoint` ({{ext-issuing-dp}}) in this field and replaces several others with dedicated fields.

{{tab-crlExt}} lists X.509 CRL extensions and their equivalents.  A registry value in the Code column identifies the extension by its value in the "C509 Extensions" registry; such an extension MAY appear in `crlExtensions` with that value, subject to the rules below.  A dash indicates that the extension is represented by a dedicated field or is not supported.  Extensions represented by dedicated fields or marked as not supported in this table MUST NOT be carried in either `crlExtensions` or `PerIssuerRevokedCerts.extensions`.

| Code | Extension                | Reference         | Equivalent |
|:-----|:-------------------------|:------------------| :------------------|
| -    | authorityKeyIdentifier   | {{RFC5280, Section 5.2.1}}  | field `authorityKeyIdentifier` (registry value 7) |
| -    | issuerAltName            | {{RFC5280, Section 5.2.2}}  | Not supported (registry value 25) |
| -    | cRLNumber                | {{RFC5280, Section 5.2.3}}  | field `crlNumber` |
| -    | deltaCRLIndicator        | {{RFC5280, Section 5.2.4}}  | field `baseCrlNumber` |
| TBD14 (132) | issuingDistributionPoint | {{RFC5280, Section 5.2.5}}  | extension `issuingDistributionPoint` in `crlExtensions` ({{ext-issuing-dp}}); an indirect CRL is represented by `authoritySubject` and the per-issuer `issuer` field (see below) |
| 29   | freshestCRL              | {{RFC5280, Section 5.2.6}}  | extension `freshestCRL` in `crlExtensions` ({{ext-freshest-crl}}) |
| -    | authorityInfoAccess      | {{RFC5280, Section 5.2.7}}  | Not supported (registry value 9) |
| -    | orderedList              | OID 2.5.29.47 (ITU-T X.509, Section 9.5.2.5) | bit 0 of `flags` (ascSerialNum); - (ascRevDate) |
| -    | toBeRevoked              | OID 2.5.29.58 (ITU-T X.509, Section 9.5.2.6) | Not supported |
| -    | revokedGroups            | OID 2.5.29.59 (ITU-T X.509, Section 9.5.2.7) | Not supported |
{: #tab-crlExt title="CRL extensions and their equivalents"}

The `authorityKeyIdentifier`, `cRLNumber`, and `deltaCRLIndicator` extensions are replaced by the `authorityKeyIdentifier`, `crlNumber`, and `baseCrlNumber` fields, respectively, and MUST NOT also be carried in `crlExtensions` or `PerIssuerRevokedCerts.extensions`.

The `issuingDistributionPoint` extension is carried in `crlExtensions` ({{ext-issuing-dp}}), without its `indirectCRL` and `onlyContainsAttributeCerts` fields.  The `indirectCRL` function is represented structurally: `authoritySubject` identifies the CRL issuer, and each `PerIssuerRevokedCerts` entry identifies the issuer of the certificates it covers ({{revoked-certs-list}}); a per-issuer `issuer` different from the CRL's `authoritySubject` indicates an indirect CRL.  Restricting a CRL to attribute certificates (`onlyContainsAttributeCerts`, {{RFC5280, Section 5.2.5}}) has no equivalent, and a C509 CRL MUST NOT be used to represent such a CRL.

The `issuerAltName` and `authorityInfoAccess` CRL extensions are not supported and MUST NOT be carried in `crlExtensions` or `PerIssuerRevokedCerts.extensions`; the corresponding "C509 Extensions" registry values 25 and 9 are not used in CRLs.

#### freshestCRL {#ext-freshest-crl}

The `freshestCRL` extension identifies how delta CRL information for this full CRL is obtained.  Among the extensions defined in {{RFC5280}}, it and `issuingDistributionPoint` ({{ext-issuing-dp}}) are the only CRL-level extensions that this document carries in `crlExtensions`; the others are replaced by dedicated fields or are not supported ({{tab-crlExt}}).  The extension identifier is the "C509 Extensions" registry value 29.

The extension MUST be encoded as a non-critical extension, i.e., `extensionID` MUST be 29 and MUST NOT be -29, and it MUST NOT appear in a delta CRL ({{RFC5280, Section 5.2.6}}).  The extension value is the `FreshestCRL` value defined for C509 certificates ({{I-D.ietf-cose-cbor-encoded-cert, Section 3.3}}), with the following restriction: in each `DistributionPointName`, the `reasons` and `cRLIssuer` fields MUST be `null`, because only the `fullName` field is meaningful in a CRL ({{RFC5280, Section 5.2.6}}).  The text-string shorthand for a single full name MAY also be used.  Each distribution point name identifies a location at which a delta CRL with the same scope as this CRL can be obtained.

#### issuingDistributionPoint {#ext-issuing-dp}

The `issuingDistributionPoint` extension identifies the CRL distribution point and scope for this CRL ({{RFC5280, Section 5.2.5}}).  The extension identifier is the "C509 Extensions" registry value TBD14 (132).  As required by {{RFC5280, Section 5.2.5}}, the extension MUST be encoded as a critical extension.  It is a CRL-level extension and MUST NOT appear in `PerIssuerRevokedCerts.extensions`.  The fields have the meaning defined in {{RFC5280, Section 5.2.5}}; the `indirectCRL` and `onlyContainsAttributeCerts` fields of {{RFC5280}} are not carried (see {{crl-extensions}}).  `distributionPoint` is `null` when no distribution point name is given.  `onlySomeReasons` is `null` when the CRL covers all reasons.  The extension MUST NOT be included if `distributionPoint` and `onlySomeReasons` are both `null` and `onlyContainsUserCerts` and `onlyContainsCACerts` are both false.  A relying party processes this extension as specified in {{RFC5280, Section 6.3.3}}.

The extension value MUST be encoded as follows.

~~~~~~~~~~~ cddl
IssuingDistributionPoint = [
  distributionPoint     : tstr / null,
  ; at most one of onlyContainsUserCerts and onlyContainsCACerts
  ; is true
  onlyContainsUserCerts : bool,
  onlyContainsCACerts   : bool,
  onlySomeReasons       : ReasonFlags / null,
]

; ReasonFlags is encoded in the same way as KeyUsage in C509
; certificates
ReasonFlags = int
~~~~~~~~~~~
{: sourcecode-name="c509crl.cddl"}

### Per-Issuer Extensions

The `extensions` field of `PerIssuerRevokedCerts` contains per-issuer extensions. This document defines one per-issuer extension (`expiredCertsOnCRL`, see {{ext-expired-certs}}).

{{tab-perIssuerExt}} lists per-issuer extensions defined in this document.

| Code | Extension                | Reference         | Equivalent |
|:-----|:-------------------------|:------------------| :------------------|
| TBD1 (128) | expiredCertsOnCRL        | OID 2.5.29.60 (ITU-T X.509, Section 9.5.2.8)  | - |
{: #tab-perIssuerExt title="Per-issuer extensions and their equivalents"}

#### expiredCertsOnCRL {#ext-expired-certs}

The `expiredCertsOnCRL` extension indicates that this CRL includes revocation information for certificates that have already expired.  The extension value is a time value indicating the earliest expiration date of certificates included on the CRL; certificates that expired on or after this date are listed even if they are expired when the CRL is generated.

The extension value MUST be encoded as follows.

~~~~~~~~~~~ cddl
ExpiredCertsOnCRL = ~time
~~~~~~~~~~~
{: sourcecode-name="c509crl.cddl"}

The value is encoded as described in {{time-encoding}}.  When this extension is present, a relying party processing expired certificates (for example, for audit or archiving purposes) SHOULD use the indicated date to determine the extent of historical revocation coverage.

### CRL Entry Extensions

{{tab-crlEntryExt}} lists X.509 CRL entry extensions.  No corresponding extension is defined in this document; the information they carry is either represented by fields or not supported.

| Code | Extension           | Reference         | Equivalent |
|:-----|:--------------------|:------------------| :------------------|
| -    | reasonCode          | {{RFC5280, Section 5.3.1}} / ITU-T X.509, Section 9.6.2.1  | fields `removedFromCRLCerts` and `revokedCerts` |
| -    | holdInstructionCode | {{RFC3280, Section 5.3.2}} / ITU-T X.509, Section 9.6.2.2  | Not supported |
| -    | invalidityDate      | {{RFC5280, Section 5.3.2}} / ITU-T X.509, Section 9.6.2.3  | Not supported; reflected in the revocation date ({{revocation-date}}) |
| -    | certificateIssuer   | {{RFC5280, Section 5.3.3}} / ITU-T X.509, Section 9.6.2.4  | field `issuer` within `PerIssuerRevokedCerts` |
{: #tab-crlEntryExt title="CRL entry extensions defined for X.509 CRLs"}

The `reasonCode` extension is represented by the optional reason byte in the `revokedCerts` entries and by the `removedFromCRLCerts` field ({{reasoncode-encoding}}); the `certificateIssuer` extension is represented by the per-issuer grouping ({{revoked-certs-list}}).  The `holdInstructionCode` extension is not supported.  The `invalidityDate` extension is not carried separately because a `revokedCerts` entry carries a single date; its information is reflected in the revocation date ({{revocation-date}}).

#### Revocation Date {#revocation-date}

In a C509 CRL, the revocation date of a `revokedCerts` entry is the time from which the certificate is to be considered revoked. The `revocationTime` of a C509 OCSP `RevokedInfo` ({{SingleCertResponse}}) has the same meaning. The issuer sets it as follows:

* If the issuer knows the invalidity date, i.e., the date on which it is known or suspected that the private key was compromised or that the certificate otherwise became invalid ({{RFC5280, Section 5.3.2}}), and that date is earlier than the processing date, the revocation date MUST be the invalidity date.

* Otherwise, the revocation date MUST be the processing date.

The processing date is the date on which the issuer revoked the certificate, e.g., the date on which it acted on a revocation request. It is not the date on which a CRL or OCSP response is produced: the revocation date of a certificate does not change from one CRL or OCSP response to the next.

C509 CRLs and C509 OCSP responses do not carry the invalidity date and the processing date separately. By comparison, in X.509 CRLs {{RFC5280}} and OCSP responses {{RFC6960}}, `revocationDate` and `revocationTime` are always the processing date, and a known invalidity date is carried separately in the `invalidityDate` extension. The C509 revocation date therefore departs from {{RFC5280, Section 5.3.2}} in two ways: it can be earlier than the processing date, and it can precede the date of issue of earlier CRLs, which {{RFC5280}} says it SHOULD NOT.

When an X.509 CRL entry is translated into a C509 CRL entry, and its `invalidityDate` precedes its `revocationDate`, the `invalidityDate` MUST be used as the revocation date. Likewise, when an OCSP revoked status is translated, and its `invalidityDate` precedes its `revocationTime`, the `invalidityDate` MUST be used as `revocationTime`. As the processing date is not retained, this translation is not reversible: a revocation date obtained from a C509 CRL or C509 OCSP response may be earlier than the `revocationDate` or `revocationTime` of the original X.509 structure.

Consequently, a certificate first listed in a C509 CRL can have a revocation date that precedes the `thisUpdate` of earlier C509 CRLs and OCSP responses, which reported the certificate as not revoked at that time. A relying party that re-evaluates an earlier decision, e.g., whether a signature created before the revocation was published is valid, needs to use the revocation date from current revocation information rather than the status reported earlier.

##### Examples {#revocation-date-examples}

In the following examples, the issuer publishes a CRL on 2026-03-05 and the next one on 2026-03-12. The issuer revokes the certificate on 2026-03-10, so the certificate is not listed in the CRL of 2026-03-05.

| Case | Invalidity date | X.509 CRL of 2026-03-12 | C509 CRL of 2026-03-12 |
|---|---|---|---|
| A: invalidity date not known | (none) | `revocationDate` 2026-03-10 | revocation date 2026-03-10 |
| B: key compromised on 2026-03-01 | 2026-03-01 | `revocationDate` 2026-03-10, `invalidityDate` 2026-03-01 | revocation date 2026-03-01 |
| C: invalidity date not earlier than the processing date | 2026-03-10 | `revocationDate` 2026-03-10, `invalidityDate` 2026-03-10 | revocation date 2026-03-10 |
{: #tab-revocation-date title="Revocation Date in X.509 and C509 CRLs"}

In case B, the C509 revocation date (2026-03-01) precedes the `thisUpdate` of the CRL of 2026-03-05, which listed the certificate as not revoked. A signature created on 2026-03-03 was accepted using the CRL of 2026-03-05, but is to be considered invalid using the CRL of 2026-03-12.

### signatureValue

Encoded identically to `signatureValue` in C509 certificates (see {{I-D.ietf-cose-cbor-encoded-cert, Section 3.1.12}}).

## PEM Representation

The CBOR-encoded C509CertificateList is first Base64-encoded and then wrapped between "-----BEGIN C509 CRL-----" and "-----END C509 CRL-----", following the framework of {{RFC7468}}.

~~~
-----BEGIN C509 CRL-----
(base64-encoded CBOR C509CertificateList)
-----END C509 CRL-----
~~~
{: #fig-pem-c509-crl title="C509 CRL PEM Encoding"}

# C509 OCSP {#c509ocsp}

## Overview

C509 OCSP defines CBOR encodings for OCSP requests and OCSP responses as defined in {{RFC6960}}.  The encoding follows the same compression principles as C509 CRL and C509 certificates.

C509 OCSP requests and responses are not wire-format-compatible with DER-encoded OCSP messages as defined in {{RFC6960}}.  The two formats cannot be mechanically converted to or from each other without semantic interpretation of the contained data.

`C509OCSPRequest` and `C509OCSPResponse` are designed to be extensible.  The first field of every message is `ocspRequestType` or `ocspResponseType`, an integer that identifies the structure type. Future specifications may define additional types by assigning new integer values, enabling new request or response structures to be introduced without modifying the existing types.

## Conformance Requirements {#ocsp-conformance}

To ensure interoperability, implementations of C509 OCSP MUST support the following message types:

- An OCSP client MUST support `C509SimpleOCSPRequest` ({{C509SimpleOCSPRequest}}) and `C509SimpleOCSPResponse` ({{C509SimpleOCSPResponse}}).  An OCSP client MAY support `C509BasicOCSPRequest`.  If an OCSP client supports `C509BasicOCSPRequest`, it MUST support `C509BasicOCSPResponse`.

- An OCSP responder MUST support `C509SimpleOCSPRequest`, `C509SimpleOCSPResponse`, `C509BasicOCSPRequest`, and `C509BasicOCSPResponse`.

- Both OCSP clients and OCSP responders MUST support `C509ErrorOCSPResponse`.

## Hash Algorithms {#hash-algs}

The `hashAlgorithm` field of C509 OCSP requests and responses, of type `COSEHashAlgorithm` ({{common-types}}), identifies the hash algorithm used to compute the certificate hashes (`issuerCertHash`, `requestorCertHash`, and `responderCertHash`) within the enclosing structure.  Its value is the integer identifier of a hash algorithm from the "COSE Algorithms" registry {{IANA.cose}}, e.g., -16 for SHA-256, -43 for SHA-384, and -44 for SHA-512 {{RFC9054}}.  Any hash algorithm in that registry can be used, subject to the restrictions below; for example, SHA3-256 or SM3 can be used once they are registered.

The hash algorithm MUST produce an output whose length is at least that of the `HashedId` values derived from it (see {{cert-identification}}).  SHA-256/64 (-15) MUST NOT be used.  Other truncated hash algorithms, such as SHA-512/256 (-17), SHOULD NOT be used: this document already defines the truncated identifier `HashedId`, so using a truncated hash algorithm provides no benefit.  SHA-1 (-14) MUST NOT be used either, since it is not collision resistant.  For SHAKE128 (-18) and SHAKE256 (-45), the output length is as specified in {{RFC9054}}, i.e., 256 and 512 bits, respectively.  For an extendable-output function whose output length is not fixed by its registration, such as TurboSHAKE128 (-261) and TurboSHAKE256 (-262) {{RFC9861}}, the output length is the length of the `HashedId` being computed.

## Identification of Certificates {#cert-identification}

To reduce OCSP message size, this document defines a truncated-hash identifier type used to refer to certificates compactly:

- `HashedId`: the leading bytes, i.e., the leftmost bytes, of the hash value computed using the enclosing `hashAlgorithm`.  A `HashedId` is 8 to 64 bytes long.  This is aligned with the truncation of hash values in SHA-512/256 {{FIPS180-4}} and SHA-256/64 {{RFC9054}}, which also keep the leftmost bits.  `HashedId` is used to identify issuer certificates and the certificates of OCSP requestors and responders in request and response structures.

~~~~~~~~~~~ cddl
HashedId = bytes .size (8..64)
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}

The sender chooses the length of a `HashedId`; it MUST NOT be longer than the output of the hash algorithm.  The length is a trade-off between message size and collision resistance; see {{sec-truncated-hash}}.  A receiver compares a received `HashedId` with a certificate by computing the hash value of the certificate using `hashAlgorithm` and comparing its leading bytes, as many as the received `HashedId` has, with the received `HashedId`.  When responding to a request, an OCSP responder MUST use the same `hashAlgorithm` value and the same `issuerCertHash` value as in the request.  In particular, the responder MUST compute `responderCertHash` using the request's `hashAlgorithm`.  A client receiving a response to a request MUST reject it if its `hashAlgorithm` or the relevant `issuerCertHash` does not match the request.

## Certificate Chains {#cert-chain-variant}

The `requestorCerts` and `responderCerts` fields carry the ordered certificate chain of the signer as a `CertChainVariant`, together with the type of the certificates in the chain.  This follows the same pattern as `NameVariant` ({{name-variant}}).

~~~~~~~~~~~ cddl
CertChainVariant = [
  type  : uint .le 255,
  chain : any,
]
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}

- The `type` field identifies the certificate type.  Its value is taken from the "TLS Certificate Types" registry {{IANA.tls-extensiontype-values}}.
- The `chain` field contains the ordered certificate chain, starting with the signer's certificate, encoded as determined by `type`.

When a `CertChainVariant` is carried in `requestorCerts` or `responderCerts`, the first certificate in `chain` MUST be the certificate identified by `requestorCertHash` or `responderCertHash`, respectively, computed using the enclosing `hashAlgorithm`.

This document defines the encoding of `chain` for the following certificate types:

- `type` = 0 (X509): `chain` is a `COSE_X509` ({{RFC9360}}) containing an ordered chain of X.509 certificates.
- `type` = 4 (C509): `chain` is a `COSE_C509` ({{I-D.ietf-cose-cbor-encoded-cert}}) containing an ordered chain of C509 certificates.

For any other certificate type, the ordered certificate chain is encoded as follows, unless the specification of that certificate type defines otherwise: if the certificate type is CBOR-encoded, `chain` is a CBOR array of the CBOR data items representing the certificates; otherwise, `chain` is a CBOR array of byte strings, each containing a certificate in the original encoding of the certificate type.

A receiver that does not support the certificate type indicated by `type` cannot interpret `chain`.  It MUST NOT use such a `CertChainVariant` to verify the signature.

## Certificate Serial Numbers {#cert-serial-number}

The certificate whose status is requested or reported is identified by `issuerCertHash` together with its serial number, carried in the `serialNumber` field.

~~~~~~~~~~~ cddl
SerialNumber = bytes .size (1..20)  ; no leading zero byte
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}

The `serialNumber` field contains the serial number of the target certificate, encoded as a byte string.  Its value depends on the certificate type.

For a C509 certificate, `serialNumber` is the `certificateSerialNumber` of the certificate ({{I-D.ietf-cose-cbor-encoded-cert}}) as is.

For an X.509 certificate, the serial number is an ASN.1 INTEGER ({{RFC5280, Section 4.1.2.2}}).  Its DER encoding is two's complement and therefore contains a leading zero byte when the most-significant bit of the value is set.  This leading zero byte is not part of `serialNumber`: the value is the contents octets of the DER-encoded INTEGER with a leading zero byte removed (if present).  For example, the DER-encoded serial number `02 03 00 8F 01` gives `serialNumber` `h'8F01'`, and the DER-encoded serial number `02 02 0F 01` gives `serialNumber` `h'0F01'`.

{{RFC5280, Section 4.1.2.2}} requires serial numbers to be positive.  A non-conforming X.509 certificate with serial number zero (DER-encoded `02 01 00`) would result in an empty `serialNumber`, which is not a valid `SerialNumber`.  A `serialNumber` MUST NOT be empty and MUST NOT contain a leading zero byte.  An OCSP responder MUST reject a request with an invalid `serialNumber`, including an empty `serialNumber` or one with a leading zero byte, by returning a `C509ErrorOCSPResponse` with `responseStatus` set to `malformedRequest` (1).

As in the `CertID` of {{RFC6960}}, the serial number is carried in plain form and is not hashed.  Serial numbers are not secret, and an unsalted hash would not prevent an observer with a set of candidate serial numbers from identifying the queried certificate (see {{sec-privacy}}).  The plain serial number is at most 20 bytes long, lets an OCSP responder look up the certificate directly, and cannot collide.

## C509 OCSP Request {#ocsp-request}

### CDDL {#ocsp-req-cddl}

~~~~~~~~~~~ cddl
C509OCSPRequest = C509BasicOCSPRequest /
                  C509SimpleOCSPRequest

C509BasicOCSPRequest = [
  ocspRequestType    : 1, ; int16
  signatureAlgorithm : IntAlgorithmIdentifier / null, ; null=unsigned
  hashAlgorithm      : COSEHashAlgorithm,
  nonce              : bytes .size (16..128) / null,
  extensions         : IntExtensions,
  requests           : PerIssuerOCSPRequests,
  ? (                  ; present if and only if signed
    requestorCertHash  : HashedId,
    requestorCerts     : CertChainVariant / null,
    signatureValue     : any,
  )
]

C509SimpleOCSPRequest = [
  ocspRequestType    : 2, ; int16
  hashAlgorithm      : COSEHashAlgorithm,
  nonce              : bytes .size (16..128) / null,
  issuerCertHash     : HashedId,
  serialNumber       : SerialNumber,
  extensions         : IntExtensions
]

PerIssuerOCSPRequests = [ + PerIssuerOCSPRequest ]

PerIssuerOCSPRequest = (
  issuerCertHash   : HashedId,
  extensions       : IntExtensions,
  singleRequests   : SingleCertRequests,
)

SingleCertRequests  = [ + SingleCertRequest ]

SingleCertRequest = (
  serialNumber     : SerialNumber,
  extensions       : IntExtensions,
)
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}
{: #fig-OCSPReqCDDL title="CDDL for C509OCSPRequest"}

### Field Encodings

#### ocspRequestType

The `ocspRequestType` field serves as the discriminator for `C509OCSPRequest`:

| Value | Type |
|:-----:|:-----|
| 0 | Reserved |
| 1 | `C509BasicOCSPRequest`  |
| 2 | `C509SimpleOCSPRequest` |
{: #tab-ocspreq-types title="OCSP request types"}

#### issuerCertHash {#issuer-hash-id}

The `issuerCertHash` field appears in `PerIssuerOCSPRequest`, `PerIssuerOCSPResponse`, `C509SimpleOCSPRequest`, and `TBSSimpleOCSPResponse`.  It contains a hash of the issuer certificate:

- `issuerCertHash`: hash computed over the deterministically encoded certificate, i.e., the CBOR-encoded C509Certificate or the DER-encoded ({{X.690}}) X.509 certificate.  For a CBOR re-encoded X.509 certificate (`c509CertificateType` = 3, see {{I-D.ietf-cose-cbor-encoded-cert, Section 3.1.1}}), the hash MUST be computed over the DER-encoded X.509 certificate, not over its C509 encoding, since such a certificate may have more than one conformant CBOR encoding (see {{I-D.ietf-cose-cbor-encoded-cert, Section 3.4}}).  The hash algorithm is specified by the `hashAlgorithm` field of the enclosing request or response structure.

In X.509 OCSP ({{RFC6960, Section 4.1.1}}), the `CertID` structure identifies the issuer using two separate hashes: `issuerNameHash` (a hash of the DER-encoded issuer name) and `issuerKeyHash` (a hash of the issuer's public key bit string).  This two-hash approach was designed for interoperability with DER-encoded X.509 structures, but it doubles the per-issuer overhead in the message.  In C509 OCSP, the issuer is identified by a single hash of the issuer certificate (`issuerCertHash`), which is simpler, smaller, and unambiguous.  Implementations that need to cross-reference a C509 `issuerCertHash` with an RFC 6960 DER-encoded `CertID` must recompute the respective hash inputs; the values are not directly comparable.

#### PerIssuerOCSPRequests, PerIssuerOCSPRequest, SingleCertRequests and SingleCertRequest {#per-issuer-requests}

`PerIssuerOCSPRequests` is a list of `PerIssuerOCSPRequest` entries.  In X.509 OCSP ({{RFC6960, Section 4.1.1}}), every `Request` entry embeds a full `CertID` containing the issuer identity fields (`hashAlgorithm`, `issuerNameHash`, `issuerKeyHash`) alongside the `serialNumber`.  When multiple certificates from the same issuer are queried in a single request, these issuer fields are repeated verbatim for every entry, wasting space.  `PerIssuerOCSPRequest` solves this by grouping all single-certificate requests for the same issuer under one entry: the `issuerCertHash` field is encoded once and shared across all `SingleCertRequest` entries in the `singleRequests` list, eliminating the per-entry duplication.  Since `PerIssuerOCSPRequest` and `SingleCertRequest` are CDDL groups, the fields of each entry are inlined in the enclosing array rather than wrapped in a nested array.

- The `extensions` field contains per-issuer extensions that apply to all single-certificate requests in this `PerIssuerOCSPRequest` entry; see {{ocsp-per-issuer-extensions}}.
- The `singleRequests` field is a list of `SingleCertRequest` entries for certificates from this issuer.

Each `SingleCertRequest` contains:

- The `serialNumber` field is the certificate serial number of the target certificate; see {{cert-serial-number}}.
- The `extensions` field contains extensions for the single request; see {{ocsp-extensions}}.

#### C509BasicOCSPRequest {#C509BasicOCSPRequest}

`C509BasicOCSPRequest` is used for both unsigned and signed requests.  A request is signed if and only if `signatureAlgorithm` is not `null`.  An unsigned request ends with the `requests` field; a signed request additionally contains the fields `requestorCertHash`, `requestorCerts`, and `signatureValue`.  An OCSP responder MUST reject a request in which `signatureAlgorithm` is `null` and these fields are present, or in which `signatureAlgorithm` is not `null` and these fields are absent, by returning a `C509ErrorOCSPResponse` with `responseStatus` set to `malformedRequest` (1).

- The `ocspRequestType` field MUST be 1.
- The `signatureAlgorithm` field specifies the signature algorithm from the "C509 Signature Algorithms" registry, subject to the requirements in {{common-types}}, or MUST be `null` if the request is unsigned.  It is placed before the other fields, and not in the group of fields present only in a signed request, so that a receiver knows the signature algorithm before processing the signed data, which allows one-pass signature verification.
- The `hashAlgorithm` field specifies the hash algorithm used to compute `issuerCertHash` and, in a signed request, `requestorCertHash`.  The algorithm is encoded as specified in {{hash-algs}}.
- The `nonce` field contains the request nonce, or MUST be `null` when no nonce is present.  The nonce MUST be generated by a cryptographically strong pseudorandom number generator and MUST be between 16 and 128 bytes long.  An OCSP responder MUST reject a request whose nonce is shorter than 16 bytes or longer than 128 bytes by returning a `C509ErrorOCSPResponse` with `responseStatus` set to `malformedRequest` (1).
- The `extensions` field contains request-level extensions; see {{ocsp-extensions}}.
- The `requests` field is a list of `PerIssuerOCSPRequest` entries, each grouping target certificates by issuer; see {{per-issuer-requests}}.
- The `requestorCertHash` field, present only in a signed request, is a hash of the signer's certificate, computed using `hashAlgorithm`.
- The `requestorCerts` field, present only in a signed request, contains the ordered certificate chain of the signer as a `CertChainVariant` ({{cert-chain-variant}}), so that the receiver can verify the identity of the requestor, or MUST be `null` if no certificates are transported.  The first certificate in `requestorCerts`, when present, MUST be the certificate identified by `requestorCertHash`.  An OCSP responder MUST reject a request in which the hash of that certificate, computed using `hashAlgorithm`, does not match `requestorCertHash`, by returning a `C509ErrorOCSPResponse` with `responseStatus` set to `malformedRequest` (1).
- The `signatureValue` field, present only in a signed request, is the signature computed over the CBOR Sequence of all elements of the `C509BasicOCSPRequest` array except `signatureValue`, i.e., from `ocspRequestType` to `requestorCerts`.

#### C509SimpleOCSPRequest {#C509SimpleOCSPRequest}

`C509SimpleOCSPRequest` is a compact request format for querying the status of a single certificate.  Unlike `C509BasicOCSPRequest`, which uses a two-level `PerIssuerOCSPRequests` / `SingleCertRequest` grouping to batch multiple serial numbers across one or more issuers, `C509SimpleOCSPRequest` flattens the structure into a single CBOR array for the common case of a one-certificate query.

- The `ocspRequestType` field MUST be 2.
- The `hashAlgorithm` field specifies the hash algorithm used to compute `issuerCertHash`.  The algorithm is encoded as specified in {{hash-algs}}.
- The `nonce` field is as defined for `C509BasicOCSPRequest` ({{C509BasicOCSPRequest}}).
- The `issuerCertHash` field identifies the issuer of the target certificate; see {{issuer-hash-id}}.
- The `serialNumber` field is the certificate serial number of the target certificate; see {{cert-serial-number}}.
- The `extensions` field carries both request-level and single-request extensions, because the request targets exactly one certificate; see {{ocsp-extensions}}.

### PEM Representation

The CBOR-encoded C509 OCSP request is first Base64-encoded and then wrapped between "-----BEGIN C509 OCSP REQUEST-----" and "-----END C509 OCSP REQUEST-----", following the framework of {{RFC7468}}.

~~~
-----BEGIN C509 OCSP REQUEST-----
(base64-encoded CBOR C509 OCSP Request)
-----END C509 OCSP REQUEST-----
~~~
{: #fig-pem-c509-ocsp-req title="C509 OCSP Request PEM Encoding"}


## C509 OCSP Response {#ocsp-response}

### CDDL {#ocsp-resp-cddl}

~~~~~~~~~~~ cddl
C509OCSPResponse = C509ErrorOCSPResponse /
                   C509BasicOCSPResponse /
                   C509SimpleOCSPResponse

C509ErrorOCSPResponse = [
  ocspResponseType  : 0,  ; int16
  responseStatus    : -128..127
]

TBSBasicOCSPResponse = (
  ocspResponseType   : 1, ; int16
  signatureAlgorithm : IntAlgorithmIdentifier,
  hashAlgorithm      : COSEHashAlgorithm,
  nonce              : bytes .size (16..128) / null,
  responderCertHash  : HashedId,
  producedAt         : ~time,
  extensions         : IntExtensions,
  responses          : PerIssuerOCSPResponses,
  responderCerts     : CertChainVariant / null,
)

C509BasicOCSPResponse = [
  TBSBasicOCSPResponse,
  signatureValue     : any
]

TBSSimpleOCSPResponse = (
  ocspResponseType   : 2, ; int16
  signatureAlgorithm : IntAlgorithmIdentifier,
  hashAlgorithm      : COSEHashAlgorithm,
  nonce              : bytes .size (16..128) / null,
  responderCertHash  : HashedId,
  issuerCertHash     : HashedId,
  serialNumber       : SerialNumber,
  certStatus         : CertStatus,
  producedAt         : ~time,
  thisUpdate         : nint / 0,
  nextUpdate         : uint63 / null,
  extensions         : IntExtensions,
  responderCerts     : CertChainVariant / null,
)

C509SimpleOCSPResponse = [
  TBSSimpleOCSPResponse,
  signatureValue     : any
]

PerIssuerOCSPResponses = [ + PerIssuerOCSPResponse ]

PerIssuerOCSPResponse = (
  issuerCertHash   : HashedId,
  extensions       : IntExtensions,
  singleResponses  : SingleCertResponses,
)

SingleCertResponses = [ + SingleCertResponse ]

SingleCertResponse = (
  serialNumber     : SerialNumber,
  certStatus       : CertStatus,
  thisUpdate       : nint / 0,
  nextUpdate       : uint63 / null,
  extensions       : IntExtensions,
)

CertStatus = 0        ; good
           / 1        ; not-issued (issuer recognized,
                      ;   serial number not issued)
           / 2        ; unknown (issuer not recognized)
           / RevokedInfo

RevokedInfo = [
  revocationTime   : ~time,
  revocationReason : uint8,
]
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}
{: #fig-OCSPRespCDDL title="CDDL for C509OCSPResponse"}

### Field Encodings {#ocsp-resp-fields}

#### C509ErrorOCSPResponse

If the OCSP responder cannot process the OCSP query, it returns a `C509ErrorOCSPResponse`.  The `ocspResponseType` value MUST be 0, and `responseStatus` has the following enumerated values, as in {{RFC6960, Section 4.2.1}}:

| int | responseStatus     |
|:---:|:-------------------|
| -   | successful         |
| 1   | malformedRequest   |
| 2   | internalError      |
| 3   | tryLater           |
| 5   | sigRequired        |
| 6   | unauthorized       |
{: #tab-respstatus title="responseStatus values"}

`successful` is not represented by a `responseStatus` value: a successful response is a `C509BasicOCSPResponse` or a `C509SimpleOCSPResponse`.  In particular, a sender MUST NOT use `responseStatus` 0 in a `C509ErrorOCSPResponse`.  The values in {{tab-respstatus}} are the only values defined for `responseStatus` in this document; other error values may be defined in the future.  A receiver MUST treat an unrecognized `responseStatus` as an error and MUST NOT derive certificate status from it.  A `C509ErrorOCSPResponse`, including one with `responseStatus` 0, MUST NOT be interpreted as a successful response.

#### C509BasicOCSPResponse

The `ocspResponseType` field of `C509BasicOCSPResponse` is 1, distinguishing it from `C509ErrorOCSPResponse` and `C509SimpleOCSPResponse`.  It corresponds to `BasicOCSPResponse` in {{RFC6960}}.  When responding to a request, the `hashAlgorithm` field MUST have the same value as in that request.

`TBSBasicOCSPResponse` is the group of fields to be signed. The `signatureValue` field is the only field outside the signed group.  Covering `signatureAlgorithm` and `responderCerts` within the signed content prevents algorithm-substitution and certificate-chain substitution attacks; this design goes beyond the protections offered by the DER-encoded `BasicOCSPResponse` defined in {{RFC6960}}.

#### C509SimpleOCSPResponse {#C509SimpleOCSPResponse}

`C509SimpleOCSPResponse` is a compact signed response for a single-certificate status query.  It is the response counterpart to `C509SimpleOCSPRequest` (see {{C509SimpleOCSPRequest}}).  Unlike `C509BasicOCSPResponse`, which uses a two-level `PerIssuerOCSPResponses` / `SingleCertResponse` grouping to carry status for multiple certificates across one or more issuers, `C509SimpleOCSPResponse` flattens the structure into a single signed CBOR array for the common case of a one-certificate response.

`TBSSimpleOCSPResponse` is the group of fields to be signed.  The `signatureValue` field is the only field outside the signed group.  Covering `signatureAlgorithm`, `responderCertHash`, and `responderCerts` within the signed content prevents algorithm-substitution and certificate-chain substitution attacks.

- The `ocspResponseType` field MUST be 2, which discriminates `C509SimpleOCSPResponse` from `C509ErrorOCSPResponse` and `C509BasicOCSPResponse`.
- The `signatureAlgorithm` field specifies the signature algorithm from the "C509 Signature Algorithms" registry, subject to the requirements in {{common-types}}.  It is part of `TBSSimpleOCSPResponse` and is therefore covered by the signature.
- The `hashAlgorithm` field specifies the hash algorithm used to compute `responderCertHash` and `issuerCertHash`.  When responding to a request, it MUST have the same value as in that request.  The algorithm is encoded as specified in {{hash-algs}}.
- The `nonce` field contains the request nonce, or MUST be `null` when no nonce is present.  If present, it MUST have the same value as the `nonce` in the corresponding `C509SimpleOCSPRequest`.
- The `responderCertHash` field identifies the OCSP responder; see {{responderCertHash}}.
- The `issuerCertHash` field identifies the issuer of the queried certificate; see {{issuer-hash-id}}.
- The `serialNumber` field is the certificate serial number of the target certificate; see {{cert-serial-number}}.
- The `certStatus` field encodes the revocation status; see {{SingleCertResponse}}.
- The `producedAt` field is the time at which this response was produced, encoded as described in {{time-encoding}}.
- The `thisUpdate` field is encoded as a non-positive integer (`nint / 0`) representing the number of seconds from `producedAt` at which the indicated status is known to be correct.  It MUST be 0 or negative, since the status cannot be known at a time in the future relative to the time the response was produced.
- The `nextUpdate` field is encoded as a `uint63` representing the number of seconds from `producedAt` until the next response update is expected, or `null` if the update time is unknown.
- The `extensions` field contains response-level extensions; see {{ocsp-extensions}}.
- The `responderCerts` field carries the certificate chain starting with the responder certificate identified by `responderCertHash`; see {{responderCerts}}.
- The `signatureValue` field is the signature computed over the CBOR Sequence of the `TBSSimpleOCSPResponse` group.

#### nonce

If present, this field MUST have the same value as the `nonce` in the corresponding request.

#### responderCertHash {#responderCertHash}

`responderCertHash` is a truncated hash over the responder's certificate, computed using the same `hashAlgorithm` as `issuerCertHash`.  In X.509 OCSP ({{RFC6960}}), the responder is identified by a `ResponderID` CHOICE that carries either a distinguished name or a public-key hash.  C509 OCSP replaces this with a single hash over the entire responder certificate, which is consistent with the `issuerCertHash` design for issuer identification.

#### responderCerts {#responderCerts}

When present, the `responderCerts` field carries the certificate chain starting with the responder certificate identified by `responderCertHash`, as a `CertChainVariant` ({{cert-chain-variant}}).  The first certificate in `responderCerts` MUST be the certificate identified by `responderCertHash`; a receiver MUST reject a response in which the hash of that certificate, computed using `hashAlgorithm`, does not match `responderCertHash`.  The field is part of `TBSBasicOCSPResponse` or `TBSSimpleOCSPResponse` and is therefore covered by the signature, which prevents certificate-chain substitution attacks.

#### signatureAlgorithm and signatureValue

- `signatureAlgorithm`: the signature algorithm used to compute `signatureValue`, identified by a value from the "C509 Signature Algorithms" registry and subject to the requirements in {{common-types}}.  It is part of the `TBSBasicOCSPResponse` or `TBSSimpleOCSPResponse` group and is therefore covered by the signature.
- `signatureValue`: the signature computed over the CBOR Sequence of the `TBSBasicOCSPResponse` or `TBSSimpleOCSPResponse` group.

#### producedAt, thisUpdate, nextUpdate

The `producedAt` field is encoded as described in {{time-encoding}}.  The `thisUpdate` field is encoded as a non-positive integer (`nint / 0`) representing the number of seconds from `producedAt` at which the indicated status is known to be correct; it MUST be 0 or negative, since the status cannot be known at a time in the future relative to when the response was produced.  The `nextUpdate` field is encoded as a `uint63` representing the number of seconds from `producedAt` until the next update is expected to be available.  `nextUpdate` may be `null`, which indicates an unknown update time.

#### extensions

See {{ocsp-extensions}}.

#### PerIssuerOCSPResponses and PerIssuerOCSPResponse

`PerIssuerOCSPResponses` is a list of `PerIssuerOCSPResponse` entries.  For the same reason as on the request side (see {{per-issuer-requests}}), the `issuerCertHash` field is encoded once per issuer and shared across all `SingleCertResponse` entries in the `singleResponses` list, avoiding the per-entry repetition that would occur if the issuer identity were embedded in every individual response entry.  `PerIssuerOCSPResponse` groups single responses for certificates issued by the same issuer; the issuer is identified by `issuerCertHash` (see {{issuer-hash-id}}).  As on the request side, `PerIssuerOCSPResponse` and `SingleCertResponse` are CDDL groups whose fields are inlined in the enclosing array.

- The `extensions` field contains per-issuer extensions that apply to all single-certificate responses in this `PerIssuerOCSPResponse` entry; see {{ocsp-per-issuer-extensions}}.
- The `singleResponses` field contains one `SingleCertResponse` for each queried certificate issued by that issuer.

#### SingleCertResponse {#SingleCertResponse}

##### serialNumber {#serialNumber-section}

This field contains the serial number of the certificate being queried; see {{cert-serial-number}}.

##### extensions

See {{ocsp-extensions}}.

##### certStatus

`CertStatus` is encoded either as an integer (for `good`, `not-issued`, and `unknown`) or as a `RevokedInfo` array:

- 0: `good` -- the certificate is not revoked.
- 1: `not-issued` -- the issuer is recognized but the serial number is unknown.
- 2: `unknown` -- the responder does not recognize the issuer identified by `issuerCertHash`.
- `RevokedInfo`: `revoked` -- an array carrying `revocationTime` and `revocationReason`.  The `revocationTime` field has the meaning defined in {{revocation-date}}.  The `revocationReason` field is encoded as specified in {{reasoncode-encoding}}.  When the revocation reason is not known, `revocationReason` MUST be set to 0 (unspecified).

The integer values are chosen to align with the ASN.1 IMPLICIT tag numbers of `CertStatus` in {{RFC6960}}: `good` uses ASN.1 tag 0 and `unknown` uses ASN.1 tag 2.  The ASN.1 `revoked` alternative uses ASN.1 tag 1; since C509 represents the revoked status as the explicit `RevokedInfo` array, the integer value 1 becomes available.  It is assigned to the `not-issued` status, which was introduced in {{RFC6960, Section 4.4.8}} to distinguish unrecognized serial numbers from unrecognized issuers, thereby maintaining a contiguous integer range for the non-revoked statuses.

#### Per-Issuer OCSP Extensions {#ocsp-per-issuer-extensions}

`PerIssuerOCSPRequest.extensions` and `PerIssuerOCSPResponse.extensions` carry per-issuer extensions.

{{tab-perIssuerOCSPExt}} lists the per-issuer extensions defined in this document.

| Code | Extension | Applied in | Comments |
|:----:|:----------|:-----------|:---------|
| (none defined) | | | |
{: #tab-perIssuerOCSPExt title="Per-issuer OCSP extensions"}

#### OCSP Extensions {#ocsp-extensions}

{{tab-ocspext}} describes the OCSP extensions defined in {{RFC6960}} and {{STIR-OCSP}} and their mapping in this document.

| Code | Extension             | Reference         | Applied in | Replaced in this document |
|:----:|:----------------------|:------------------| :----------|:--------------|
|  -   | nonce                 | {{RFC6960, Section 4.4.1}}  | Request Extension, Response Extension | field `nonce` |
|  -   | CRL References        | {{RFC6960, Section 4.4.2}}  | Single Response Extension | - |
| TBD2 (129) | Acceptable Response Types | {{RFC6960, Section 4.4.3}}  | Request Extension | - |
|  -   | Archive Cutoff        | {{RFC6960, Section 4.4.4}}  | Response Extension | - |
|  -   | CRL Entry Extensions  | {{RFC6960, Section 4.4.5}}  | Single Response Extension | field `revocationReason` (reasonCode); invalidityDate and the other CRL entry extensions are not supported |
|  -   | Service Locator       | {{RFC6960, Section 4.4.6}}  | Request Extension | - |
| TBD3 (130) | Preferred Signature Algorithms | {{RFC6960, Section 4.4.7}} | Request Extension | - |
|  -   | Extended Revoked Definition | {{RFC6960, Section 4.4.8}}  | Response Extension | cert status `not-issued` (for serial numbers not issued by a recognized issuer) and `unknown` (for unrecognized issuers) |
| TBD4 (131) | TN Query | {{STIR-OCSP}} | Single Request Extension, `C509SimpleOCSPRequest` Extension | - |
{: #tab-ocspext title="OCSP extensions and their mapping"}

{{RFC6960, Section 4.4.5}} permits the CRL entry extensions to be carried as single response extensions.  This document supports only `reasonCode`, which corresponds to the `revocationReason` field of `RevokedInfo` ({{SingleCertResponse}}).  The `invalidityDate` and the other CRL entry extensions are not supported as single response extensions, and a responder MUST NOT include them; the invalidity date is reflected in `revocationTime` ({{revocation-date}}).

This document defines the following extension values:

* Acceptable Response Types: The extension value MUST be encoded as follows.

~~~~~~~~~~~ cddl
AcceptableResponseTypes = [ + int ]
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}

The integers in `AcceptableResponseTypes` form a sorted list of preferred `C509OCSPResponse` types, in descending order of preference, that the requestor is willing to accept.  This document defines types 0 (`C509ErrorOCSPResponse`), 1 (`C509BasicOCSPResponse`), and 2 (`C509SimpleOCSPResponse`).  Type 0 (`C509ErrorOCSPResponse`) is always implicitly supported and does not need to be listed.  When this extension is absent, an OCSP responder responding to a `C509BasicOCSPRequest` MUST reply with a `C509BasicOCSPResponse` (type 1); an OCSP responder responding to a `C509SimpleOCSPRequest` MUST reply with a `C509SimpleOCSPResponse` (type 2).  If `AcceptableResponseTypes` contains type 2 but not type 1, and the corresponding request contains entries for two or more certificates, the server SHALL return a `C509ErrorOCSPResponse` with `responseStatus` set to `malformedRequest` (1), since `C509SimpleOCSPResponse` can only carry status for a single certificate.

* Preferred Signature Algorithms: The extension value MUST be encoded as follows.

~~~~~~~~~~~ cddl
PreferredSignatureAlgorithm = (
  sigIdentifier        : IntAlgorithmIdentifier,
  pubKeyAlgIdentifiers : [ 2* IntAlgorithmIdentifier ]
                         / IntAlgorithmIdentifier
                         / null,
)

PreferredSignatureAlgorithms = [ + PreferredSignatureAlgorithm ]
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}

The `sigIdentifier` field carries the signature algorithm identifier and MUST identify a signature algorithm, as specified in {{common-types}}.  The `pubKeyAlgIdentifiers` field carries the public key algorithm identifier and MUST be one of:

- a CBOR array of two or more `IntAlgorithmIdentifier` values, sorted in descending order of preference, when the requestor is willing to accept any of the listed public key algorithms as a match for this signature algorithm preference (e.g., to express hybrid or multi-algorithm key policies); the first entry in the array represents the most preferred public key algorithm,
- a single `IntAlgorithmIdentifier` value, when exactly one public key algorithm is acceptable, or
- `null`, when the public key algorithm is unconstrained or implied by `sigIdentifier`.

`PreferredSignatureAlgorithms` MUST be sorted in descending order of preference; the first entry represents the most preferred algorithm combination.  Since `PreferredSignatureAlgorithm` is a CDDL group, the fields of each entry are inlined in the array rather than wrapped in a nested array.

* TN Query: The extension value MUST be encoded as follows.

~~~~~~~~~~~ cddl
TNQuery = text .size (1..15)
~~~~~~~~~~~
{: sourcecode-name="c509ocsp.cddl"}

The `TNQuery` extension carries a telephone number string conforming to the TelephoneNumber ASN.1 type ({{RFC8226, Section 3}}).  When included in the single-request extensions of a `C509BasicOCSPRequest`, or in the `extensions` field of a `C509SimpleOCSPRequest`, it specifies the telephone number for which the OCSP query is being performed (typically the number from the "orig" field of a PASSporT being validated).

In a `C509BasicOCSPRequest`, this extension is allowed only in the single-request extensions per {{STIR-OCSP}}.  In a `C509SimpleOCSPRequest`, the `extensions` field carries both request-level and single-request extensions (see {{C509SimpleOCSPRequest}}), so the extension MAY be included there for the single queried certificate.

### PEM Representation

The CBOR-encoded C509 OCSP response is first Base64-encoded and then wrapped between "-----BEGIN C509 OCSP RESPONSE-----" and "-----END C509 OCSP RESPONSE-----", following the framework of {{RFC7468}}.

~~~
-----BEGIN C509 OCSP RESPONSE-----
(base64-encoded CBOR C509 OCSP Response)
-----END C509 OCSP RESPONSE-----
~~~
{: #fig-pem-c509-ocsp-resp title="C509 OCSP Response PEM Encoding"}

## Certificate Type Interoperability {#cert-type-interop}

C509 OCSP uses a single set of request and response structures that handles C509 certificates and X.509 certificates without modification.  All participants (requestor, responder, issuer) are identified by a hash over their certificate rather than by type-specific fields such as a Subject distinguished name, SubjectKeyIdentifier, or the X.509 `ResponderID` CHOICE (`byName` or `byKey`).  Because a hash applies uniformly regardless of the certificate encoding, the same OCSP structures accommodate C509 certificates (CBOR-encoded), X.509 certificates (DER-encoded), and any future certificate types.

The only per-type differences are in how identity hashes and serial numbers are computed and how certificate chains are carried:

| Field | C509 certificate | X.509 certificate |
|:------|:-----------------|:------------------|
| `issuerCertHash` / `requestorCertHash` / `responderCertHash` | Hash of CBOR-encoded `C509Certificate` | Hash of DER-encoded X.509 certificate |
| `serialNumber`      | Serial number as is | Serial number without leading zero byte |
| `requestorCerts` / `responderCerts` | `[4, COSE_C509]` | `[0, COSE_X509]` |
{: #tab-certtypeinterop title="Per-type differences in C509 OCSP identity fields"}

In this table, "C509 certificate" refers to a natively signed C509 certificate (`c509CertificateType` = 2).  A CBOR re-encoded X.509 certificate (`c509CertificateType` = 3) is treated as an X.509 certificate: its identity hash MUST be computed over the DER-encoded X.509 certificate.

In a hybrid deployment where the responder holds an X.509 certificate, `responderCertHash` contains the hash of the DER-encoded X.509 certificate and `responderCerts` carries `[0, COSE_X509]`.  In a deployment using C509 certificates throughout, all identity hashes are computed over CBOR-encoded certificates and certificate chains are carried as `[4, COSE_C509]`.  The `hashAlgorithm` field at the top level of each request or response structure governs all certificate hashes within that structure.

## OCSP Stapling in TLS {#ocsp-stapling}

In standard TLS certificate status stapling (see the `status_request` extension, {{RFC9846}}), the stapled OCSP response is a DER-encoded `OCSPResponse`.  To allow C509 OCSP stapling, this document defines a new TLS `CertificateStatusType` value (see {{RFC6066, Section 8}}):

| Value | Name              | Reference     |
|:-----:|:------------------|:--------------|
| TBD5  | c509_ocsp         | This document |
{: #tab-tlsstaple title="TLS CertificateStatusType for C509 OCSP"}

When `CertificateStatusType` is `c509_ocsp`, the `status` field contains a CBOR-encoded `C509SimpleOCSPResponse` ({{C509SimpleOCSPResponse}}) instead of a DER-encoded `OCSPResponse`.  Other C509 OCSP response types MUST NOT be used.  A TLS client that receives a different response type MUST treat the stapled response as absent.

The `issuerCertHash` and `serialNumber` of the stapled response MUST match the certificate the response is stapled to.

# Implementation Status # {#sec-implementation-status}
{:removeinrfc}

Note to RFC Editor: Please remove this section before publication.  When deleting this section, please also delete RFC 7942 from the references of this document.

{::boilerplate rfc7942info}

## Implementation \#1 # {#sec-implementation-1}

- Organization: RISE AB

- Implementation: c509rev, available in the `c509rev` directory of the GitHub repository of this document (https://github.com/lijun-nio/idc509rev)

- Description: A reference implementation of the C509 CRL and C509 OCSP structures specified in this document, written in Rust.

- Implementation's level of maturity: Prototype.  Intended for testing and reference purposes, not for production use.

- Coverage:
  - C509 CRL, including the compact `revokedCertsList` encoding with fixed-length revoked-certificate and removed-from-CRL entries.
  - C509 OCSP requests of all defined types (simple and basic, the latter both unsigned and signed).  The signed requests carrying the requestor's certificate or certificate chain are supported only as an opaque pass-through.
  - C509 OCSP responses of all defined types (error, basic, and simple).
  - The hash algorithms SHA-256, SHA-384, and SHA-512, including truncated identity hashes.
  - Time encoding, including the delta encodings used in OCSP.
  - Signing and signature verification with Ed25519 and ECDSA with secp256r1 and SHA-256.
  - PEM textual representation of C509 CRLs and C509 OCSP messages, as specified in this document.
  - Names are supported only in the single common-name text form.

- Version compatibility: draft-liao-cose-c509-revocation-02

- Interoperability: The encoder output matches the examples in this document byte for byte (for signed objects, the to-be-signed part), and all examples successfully round-trip through decoding and re-encoding.  No interoperability testing with independent implementations has been performed yet.

- Licensing: See the repository of this document.

- Contact: Joel Höglund (joel.hoglund@ri.se)

## Implementation \#2 # {#sec-implementation-2}

- Organization: NIO Inc.

- Implementation: Internal project, not publicly available

- Description: An implementation of the C509 CRL and C509 OCSP structures specified in this document, written in Java.

- Implementation's level of maturity: Prototype.

- Coverage: All structures and features specified in this document.

- Version compatibility: draft-liao-cose-c509-revocation-02

- Interoperability: This implementation was used to produce the examples in the appendices of this document.

- Licensing: Internal use only.

- Contact: Lijun Liao (lijun.liao@nio.io)

# Security Considerations {#security}

The security considerations of {{RFC5280}}, {{RFC6960}}, {{I-D.ietf-cose-cbor-encoded-cert}}, and {{RFC8949, Section 10}} apply.  This section covers the considerations specific to this document.

## Signature Verification {#sec-signature}

The signatures of C509 CRLs and of signed C509 OCSP messages cover all fields except `signatureValue`, including `signatureAlgorithm` and `requestorCerts` or `responderCerts`.  This prevents algorithm and certificate-chain substitution, but does not replace the validation of {{RFC5280}} and {{RFC6960}}: the verifier MUST check that `signatureAlgorithm` matches the signer's public key, MUST validate the signer's certificate chain (a transported chain is only a hint for path construction), and MUST verify that the signer is authorized, as specified in {{RFC6960, Section 4.2.2.2}} for OCSP responses and in {{RFC5280, Section 6.3}} for CRLs.  The signature SHOULD be verified over the bytes as received rather than over a re-encoding.

`C509ErrorOCSPResponse` and `C509CRLInfo` ({{crlinfo}}) are not signed.  An error response MUST NOT be interpreted as status information about any certificate.  A `C509CRLInfo` MUST NOT be used for revocation or freshness decisions unless it was obtained over a channel that authenticates the CRL issuer.

## Truncated Hash Identifiers {#sec-truncated-hash}

`HashedId` ({{cert-identification}}) only selects a certificate and does not authenticate it; security relies on the signature verification in {{sec-signature}}.  A relying party MUST match a response to its request using hash values it has computed itself from the certificates it holds.  A receiver that finds several certificates matching a `HashedId` MUST NOT assume that a particular one is intended.  An OCSP responder for which an `issuerCertHash` matches more than one of its issuers MUST NOT return the status `good` for that entry.

`HashedId` identifies only the certificates of CAs, OCSP requestors, and OCSP responders; the certificate whose status is queried is identified by its serial number, not by a hash.  The number of certificates among which a `HashedId` must be unique is therefore small, typically the CA and responder certificates known to a relying party or the CA certificates served by an OCSP responder.  For a `HashedId` of L bytes, the probability that any two of n distinct certificates have the same `HashedId` is about n^2 / 2^(8L+1).  For n = 10^6 such certificates, this is about 2^-25 for L = 8, about 2^-89 (below 10^-26) for L = 16, and about 2^-121 (below 10^-36) for L = 20.

Finding a certificate whose `HashedId` equals that of a given certificate, e.g., to make a response for one certificate apply to another, requires about 2^(8L) operations for a secure hash algorithm, i.e., 2^64 for L = 8 and 2^128 for L = 16.  An attacker can find two certificates with the same `HashedId` with about 2^(4L) operations, but both certificates are then under the attacker's control; since `HashedId` only selects a certificate and trust is established by the signature verification and the authorization checks in {{sec-signature}}, such a collision gives the attacker no advantage.  Since the serial number is carried in plain form, the pair of `issuerCertHash` and `serialNumber` is as unambiguous as `issuerCertHash` alone.

A `HashedId` of 8 bytes is sufficient in closed deployments with a small number of CA, requestor, and responder certificates.  Where an attacker may be able to obtain certificates with chosen content from a CA that the relying party trusts, a `HashedId` of at least 16 bytes SHOULD be used.

The serial number MUST be normalized as specified in {{cert-serial-number}}; otherwise, a revoked certificate is not found.

## Privacy {#sec-privacy}

As in {{RFC6960}}, the serial number in a request or response is not protected: an observer can identify the queried certificate and link repeated queries, and `issuerCertHash` reveals the issuer.  Where this matters, requests and responses SHOULD be protected, e.g., by DTLS or OSCORE, or OCSP stapling ({{ocsp-stapling}}) SHOULD be used.

## Freshness and Replay {#sec-freshness}

A relying party MUST check the validity interval of an OCSP response ({{RFC6960, Section 4.2.2.1}}) and, if it sent a nonce, that the response carries the same nonce.  Without a nonce, a response can be replayed until it expires; relying parties without a reliable clock SHOULD use nonces.

The nonce is 16 to 128 bytes long ({{C509BasicOCSPRequest}}), whereas {{RFC9654}} requires OCSP requesters to use at least 32 octets in the Nonce extension of {{RFC6960}}; the maximum of 128 bytes is the same as in {{RFC9654}}.  A replay succeeds only if the attacker has obtained, from the OCSP responder, a response for the nonce that the relying party later chooses.  With N such responses and M requests, the probability is about N * M / 2^128 for a 16-byte nonce, i.e., about 2^-48 even for N = M = 2^40, and the attack can be neither performed offline nor accelerated by a quantum computer.  A 32-byte nonce adds no practical security but 16 bytes to each request and response, which is significant on constrained links.

A relying party MUST NOT use a CRL after `thisUpdate + nextUpdate`, SHOULD reject a CRL whose `crlNumber` is lower than that of a CRL previously accepted for the same scope, and MUST combine a delta CRL only with a full CRL whose `crlNumber` is at least `baseCrlNumber` ({{RFC5280, Section 5.2.4}}).

## Completeness of CRLs {#sec-completeness}

- Certificates whose serial number is not a positive integer of at most 20 bytes, as required by {{RFC5280, Section 4.1.2.2}}, are not supported by this document; C509 CRLs cannot list some of them, and relying parties MUST reject them.
- When `dateLength` is 0, no revocation date is available, and a listed certificate MUST be treated as revoked at all times.
- When bit 1 of `flags` is not set, no reason code is available, and the reason MUST be treated as `unspecified`.
- The issuer MUST be compared in the representation that matches the certificate type, as indicated by the `type` of the `NameVariant` ({{name-variant}}).

Implementations MUST reject a CRL in which the length of `revokedCerts` or `removedFromCRLCerts` is not a multiple of the entry length.  A receiver is not required to verify that the entries are sorted when bit 0 of `flags` is set; if they are not, a binary search can miss a listed certificate.  The CRL issuer MUST ensure the ordering and uniqueness requirements of {{revoked-certs-list}}.

## Parsing and Denial of Service {#sec-parsing}

Messages are parsed before their signature is verified, and unsigned requests are never authenticated.  Implementations MUST reject input that does not conform to the CDDL, SHOULD limit message sizes and the number of entries, and MUST reject input for which computing an absolute time from a base time and an offset overflows.

Answering a request may require a signature, and responses are larger than requests, which exposes OCSP responders to resource exhaustion and to abuse for traffic amplification over UDP ({{RFC7252, Section 11.3}}).  OCSP responders SHOULD rate-limit requests and MAY require signed requests.

A stapled `C509SimpleOCSPResponse` ({{ocsp-stapling}}) MUST be validated as if obtained directly from the OCSP responder.

# IANA Considerations {#iana}

This document has the following actions for IANA.

Note to RFC Editor: Please replace all occurrences of "{{&SELF}}" with the RFC number of this specification and delete this paragraph.

## C509 CRL Types Registry {#crltypes}

IANA is requested to create a new registry titled "C509 CRL Types" under the registry group "CBOR Encoded X.509 (C509)". The fields of the registry are Value, Description, and Reference, where Value is an integer from -32768 to 32767, and the other columns are text strings. It is mandatory to specify content in all columns. For values from -24 to 23, the registration procedure is "IETF Review with Expert Review", and for all other values, the registration procedure is "Expert Review". The initial contents of the registry are:

~~~~~~~~~~~
+-------+-------------------------------+-------------------+
| Value | Description                   | Reference         |
+=======+===============================+===================+
|     0 | Basic                         | [[this document]] |
+-------+-------------------------------+-------------------+
~~~~~~~~~~~
{: #fig-crltypes title="C509 CRL Types"}
{: artwork-align="center"}

## C509 OCSP Request Types Registry {#ocspreqtypes}

IANA is requested to create a new registry titled "C509 OCSP Request Types" under the registry group "CBOR Encoded X.509 (C509)". The fields of the registry are Value, Description, and Reference, where Value is an integer from -32768 to 32767, and the other columns are text strings. It is mandatory to specify content in all columns. For values from -24 to 23, the registration procedure is "IETF Review with Expert Review", and for all other values, the registration procedure is "Expert Review". The initial contents of the registry are:

~~~~~~~~~~~
+-------+-------------------------------+-------------------+
| Value | Description                   | Reference         |
+=======+===============================+===================+
|     0 | Reserved                      | [[this document]] |
+-------+-------------------------------+-------------------+
|     1 | C509 Basic OCSP Request       | [[this document]] |
+-------+-------------------------------+-------------------+
|     2 | C509 Simple OCSP Request      | [[this document]] |
+-------+-------------------------------+-------------------+
~~~~~~~~~~~
{: #fig-ocspreqtypes title="C509 OCSP Request Types"}
{: artwork-align="center"}


## C509 OCSP Response Types Registry {#ocspresptypes}

IANA is requested to create a new registry titled "C509 OCSP Response Types" under the registry group "CBOR Encoded X.509 (C509)". The fields of the registry are Value, Description, and Reference, where Value is an integer from -32768 to 32767, and the other columns are text strings. It is mandatory to specify content in all columns. For values from -24 to 23, the registration procedure is "IETF Review with Expert Review", and for all other values, the registration procedure is "Expert Review". The initial contents of the registry are:

~~~~~~~~~~~
+-------+-------------------------------+-------------------+
| Value | Description                   | Reference         |
+=======+===============================+===================+
|     0 | C509 Error OCSP Response      | [[this document]] |
+-------+-------------------------------+-------------------+
|     1 | C509 Basic OCSP Response      | [[this document]] |
+-------+-------------------------------+-------------------+
|     2 | C509 Simple OCSP Response     | [[this document]] |
+-------+-------------------------------+-------------------+
~~~~~~~~~~~
{: #fig-ocspresptypes title="C509 OCSP Response Types"}
{: artwork-align="center"}

## Extension Identifiers Registry

IANA is requested to assign the new values shown in {{tab-extensions-iana}} in the "C509 Extensions" registry under the new registry group "CBOR Encoded X.509 (C509)" defined in {{I-D.ietf-cose-cbor-encoded-cert}}.  The values in parentheses are suggested values; they are used by the implementation in {{sec-implementation-2}}.

~~~
+-------+----------------------------------------------------------+
| Value | Extension                                                |
+=======+==========================================================+
| TBD1  | Name:            Expired Certificates on CRL             |
| (128) | Identifiers:     id-ce-expiredCertsOnCRL                 |
|       | OID:             2.5.29.60                               |
|       | DER:             06 03 55 1D 3C                          |
|       | Comments:        ITU-T X.509, Section 9.5.2.8            |
|       | extensionValue:  ExpiredCertsOnCRL                       |
|       | Reference:       [[this document]]                       |
+-------+----------------------------------------------------------+
| TBD2  | Name:            Acceptable Response Types               |
| (129) | Identifiers:     id-pkix-ocsp-response                   |
|       | OID:             1.3.6.1.5.5.7.48.1.4                    |
|       | DER:             06 09 2B 06 01 05 05 07 30 01 04        |
|       | Comments:        RFC 6960                                |
|       | extensionValue:  AcceptableResponseTypes                 |
|       | Reference:       [[this document]]                       |
+-------+----------------------------------------------------------+
| TBD3  | Name:            Preferred Signature Algorithms          |
| (130) | Identifiers:     id-pkix-ocsp-pref-sig-algs              |
|       | OID:             1.3.6.1.5.5.7.48.1.8                    |
|       | DER:             06 09 2B 06 01 05 05 07 30 01 08        |
|       | Comments:        RFC 6960                                |
|       | extensionValue:  PreferredSignatureAlgorithms            |
|       | Reference:       [[this document]]                       |
+-------+----------------------------------------------------------+
| TBD4  | Name:            TN Query                                |
| (131) | Identifiers:     id-pkix-ocsp-stir-tn                    |
|       | OID:             1.3.6.1.5.5.7.48.1.10                   |
|       | DER:             06 09 2B 06 01 05 05 07 30 01 0A        |
|       | Comments:        draft-ietf-stir-certificates-ocsp       |
|       | extensionValue:  TNQuery                                 |
|       | Reference:       [[this document]]                       |
+-------+----------------------------------------------------------+
| TBD14 | Name:            Issuing Distribution Point              |
| (132) | Identifiers:     id-ce-issuingDistributionPoint          |
|       | OID:             2.5.29.28                               |
|       | DER:             06 03 55 1D 1C                          |
|       | Comments:        RFC 5280                                |
|       | extensionValue:  IssuingDistributionPoint                |
|       | Reference:       [[this document]]                       |
+-------+----------------------------------------------------------+
~~~
{: #tab-extensions-iana title="C509 extension identifier allocation requests"}

## TLS CertificateStatusType Registry

IANA is requested to assign the value shown in {{tab-tls-certstatus-iana}} in the "TLS Certificate Status Types" registry under "Transport Layer Security (TLS) Extensions":

| Value | Description | Reference     | Comment |
|:-----:|:------------|:--------------|:--------------|
| TBD5  | c509_ocsp   | {{&SELF}}     | N/A |
{: #tab-tls-certstatus-iana title="TLS CertificateStatusType allocation request"}

## Media Type Application Registry

IANA is requested to assign the following entries in the "application" registry in the registry group "Media Types" with this document as reference.

### Media Type application/c509-crl+cbor

When the application/c509-crl+cbor media type is used, the data is a C509CertificateList structure.  A stored file format is defined with "magic number" TBD6 using the reserved CBOR tag 55799 and the Content-Format TBD7, enveloped as described in {{RFC9277, Section 2.2}}.

Subtype name: c509-crl+cbor

Required parameters: N/A

Optional parameters: N/A

Encoding considerations: binary

Security considerations: See {{security}} of {{&SELF}}.

Interoperability considerations: N/A

Published specification: {{&SELF}}

Applications that use this media type: Any MIME-compliant transport

Fragment identifier considerations: N/A

Additional information:

* Deprecated alias names for this type: N/A
* Magic number(s): TBD6
* File extension(s): .c509
* Macintosh file type code(s): N/A

Person & email address to contact for further information: iesg@ietf.org

Intended usage: COMMON

Restrictions on usage: N/A

Author: COSE WG

Change controller: IETF

### Media Type application/c509-crlinfo+cbor

When the application/c509-crlinfo+cbor media type is used, the data is a C509CRLInfo structure.  A stored file format is defined with "magic number" TBD8 using the reserved CBOR tag 55799 and the Content-Format TBD9, enveloped as described in {{RFC9277, Section 2.2}}.

Subtype name: c509-crlinfo+cbor

Required parameters: N/A

Optional parameters: N/A

Encoding considerations: binary

Security considerations: See {{security}} of {{&SELF}}.

Interoperability considerations: N/A

Published specification: {{&SELF}}

Applications that use this media type: Any MIME-compliant transport

Fragment identifier considerations: N/A

Additional information:

* Deprecated alias names for this type: N/A
* Magic number(s): TBD8
* File extension(s): .c509
* Macintosh file type code(s): N/A

Person & email address to contact for further information: iesg@ietf.org

Intended usage: COMMON

Restrictions on usage: N/A

Author: COSE WG

Change controller: IETF

### Media Type application/c509-ocspreq+cbor

When the application/c509-ocspreq+cbor media type is used, the data is a C509OCSPRequest structure.  A stored file format is defined with "magic number" TBD10 using the reserved CBOR tag 55799 and the Content-Format TBD11, enveloped as described in {{RFC9277, Section 2.2}}.

Subtype name: c509-ocspreq+cbor

Required parameters: N/A

Optional parameters: N/A

Encoding considerations: binary

Security considerations: See {{security}} of {{&SELF}}.

Interoperability considerations: N/A

Published specification: {{&SELF}}

Applications that use this media type: OCSP clients

Fragment identifier considerations: N/A

Additional information:

* Deprecated alias names for this type: N/A
* Magic number(s): TBD10
* File extension(s): .c509
* Macintosh file type code(s): N/A

Person & email address to contact for further information: iesg@ietf.org

Intended usage: COMMON

Restrictions on usage: N/A

Author: COSE WG

Change controller: IETF

### Media Type application/c509-ocspresp+cbor

When the application/c509-ocspresp+cbor media type is used, the data is a C509OCSPResponse structure.  A stored file format is defined with "magic number" TBD12 using the reserved CBOR tag 55799 and the Content-Format TBD13, enveloped as described in {{RFC9277, Section 2.2}}.

Subtype name: c509-ocspresp+cbor

Required parameters: N/A

Optional parameters: N/A

Encoding considerations: binary

Security considerations: See {{security}} of {{&SELF}}.

Interoperability considerations: N/A

Published specification: {{&SELF}}

Applications that use this media type: OCSP responders

Fragment identifier considerations: N/A

Additional information:

* Deprecated alias names for this type: N/A
* Magic number(s): TBD12
* File extension(s): .c509
* Macintosh file type code(s): N/A

Person & email address to contact for further information: iesg@ietf.org

Intended usage: COMMON

Restrictions on usage: N/A

Author: COSE WG

Change controller: IETF

## CoAP Content-Formats Registry {#content-format}

IANA is requested to add entries for "application/c509-crl+cbor", "application/c509-crlinfo+cbor", "application/c509-ocspreq+cbor", and "application/c509-ocspresp+cbor" to the "CoAP Content-Formats" registry in the registry group "Constrained RESTful Environments (CoRE) Parameters".

~~~
+-------------------------+---------+-------+------------+
| Content                 | Content | ID    | Reference  |
| Type                    | Coding  |       |            |
+=========================+=========+=======+============+
| application/            | -       | TBD7  | [[this     |
| c509-crl+cbor           |         |       | document]] |
+-------------------------+---------+-------+------------+
| application/            | -       | TBD9  | [[this     |
| c509-crlinfo+cbor       |         |       | document]] |
+-------------------------+---------+-------+------------+
| application/            | -       | TBD11 | [[this     |
| c509-ocspreq+cbor       |         |       | document]] |
+-------------------------+---------+-------+------------+
| application/            | -       | TBD13 | [[this     |
| c509-ocspresp+cbor      |         |       | document]] |
+-------------------------+---------+-------+------------+
~~~

## Expert Review Guidelines {#expert-review-guidelines}

TODO

--- back


# Examples {#examples}

## Overview

| Section       | Description           | size(X509) | size(C509) | Size Reduction |
|:--------------|:----------------------|:-----------|:-----------|:----------------------|
| {{exam-crl-no-revoked}} | CRL Example Without Revoked Certificates | 196 | 122 | 38% |
| {{exam-crl-revoked}} | CRL Example With Revoked Certificates | 496 | 263 | 47% |
| {{exam-delta-crl-revoked}} | Delta CRL Example With Revoked Certificates | 485 | 248 | 49% |
| {{exam-indirect-crl-revoked}} | Indirect CRL Example With Revoked Certificates | 565 | 294 | 48% |
| {{exam-simple-ocsp-req}} | Simple OCSP Request Example | 164 | 72 | 56% |
| {{exam-unsigned-ocsp-req}} | Unsigned Basic OCSP Request Example | 477 | 150 | 69% |
| {{exam-signed-ocsp-req}} | Signed Basic OCSP Request Example Without Requestor's Certificate | 586 | 234 | 60% |
| {{exam-signed-ocsp-req-withcert}} | Signed Basic OCSP Request Example With Requestor's Certificate | 1037 | 446 | 57% |
| {{exam-signed-ocsp-req-withcertchain}} | Signed Basic OCSP Request Example With Requestor's Certificate Chain | 1373 | 651 | 53% |
| {{exam-error-ocsp-resp}} | Error OCSP Response Example | 5 | 3 | 40% |
| {{exam-simple-ocsp-resp}} | Simple OCSP Response Example | 350 | 169 | 52% |
| {{exam-basic-ocsp-resp}} | Basic OCSP Response Example Without Responder's Certificate | 839 | 273 | 67% |
| {{exam-basic-ocsp-resp-withcert}} | Basic OCSP Response Example With Responder's Certificate | 1183 | 473 | 60% |
| {{exam-basic-ocsp-resp-withcertchain}} | Basic OCSP Response Example With Responder's Certificate Chain | 1519 | 678 | 55% |
{: #tab-examples-overview title="Size comparison in examples"}

### Location of Test Vectors

> **Note to RFC Editor:** Please remove this section prior to publication of the final version of this document.

The examples below can also be found at <https://github.com/lijun-nio/idc509rev/examples-version-02>.

## Helper Keys and Certificates

### CA Private Key and Certificate

#### CA Private Key

[comment]: <> (replace-data:key/crlocsp-ca/prikey.pem)
~~~~~
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIDP+AdMbqXudBAN3YNAwoR0i3nl4IuoSSA6Hazy2oAKc
-----END PRIVATE KEY-----
~~~~~

#### CA Certificate {#ca-cert}

##### Plain Hex

[comment]: <> (replace-data:cert/crlocsp-ca/c509cert-t2.hex)
~~~~~
8B0241010C73746573742063726C6F6373702D726F6F7463611A677485801A6B36EC
7F6F746573742063726C6F6373702D63610C58205EF8A355A001A7C50D2349470120
8131A4BB2AB920D40BFB0EE1F6AB28FF74008801540AC586DCD9A3D33D0544FF821D
C1556BA7E7E35D21186023010754751723545622D4FC0C86E1F53578993F99653578
58404DD5D4AD3B4BF601D737AEE348A428999A8FF59DFDE5838323E94FFEF40846D7
0C0D93A6A8883E8CF48B8F71CEF874985D2BEBBA073F3D66409EBC3EC36BB809
~~~~~

##### Textual Representation

[comment]: <> (replace-data:cert/crlocsp-ca/c509cert-t2.txt)
~~~~~
Certificate
  TBSCertificate
    Certificate Type: 2
    Serial Number
      01
    Signature Algorithm: Ed25519 (12)
    Issuer : CN=test crlocsp-rootca
    Subject: CN=test crlocsp-ca
    Validity
      Not Before: 2025-01-01T00:00:00Z
      Not After : 2026-12-31T23:59:59Z
    Subject Public Key Info:
      algorithm: Ed25519 (12)
      Raw public key
        5e:f8:a3:55:a0:01:a7:c5:0d:23:49:47:01:20:81:31:
        a4:bb:2a:b9:20:d4:0b:fb:0e:e1:f6:ab:28:ff:74:00
    Extensions
      SubjectKeyIdentifier (1)
        0a:c5:86:dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:
        a7:e7:e3:5d
      KeyUsage (2), critical
        0x60: [keyCertSign, cRLSign]
      BasicConstraints (4), critical
        CA: true, pathLenConstraint: 1
      AuthorityKeyIdentifier (7)
        Key Identifier
          75:17:23:54:56:22:d4:fc:0c:86:e1:f5:35:78:99:3f:
          99:65:35:78
  Signature Value
    4d:d5:d4:ad:3b:4b:f6:01:d7:37:ae:e3:48:a4:28:99:
    9a:8f:f5:9d:fd:e5:83:83:23:e9:4f:fe:f4:08:46:d7:
    0c:0d:93:a6:a8:88:3e:8c:f4:8b:8f:71:ce:f8:74:98:
    5d:2b:eb:ba:07:3f:3d:66:40:9e:bc:3e:c3:6b:b8:09
~~~~~

### CRL Signer Private Key and Certificate

#### CRL Signer Private Key

[comment]: <> (replace-data:key/crl-signer/prikey.pem)
~~~~~
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIOJ3HnsrBJ5g5Pb5oy7qlvijr3Wfx3ywAUvnmRV4354s
-----END PRIVATE KEY-----
~~~~~

#### CRL Signer Certificate {#crl-signer-cert}

##### Plain Hex

[comment]: <> (replace-data:cert/crl-signer/c509cert-t2.hex)
~~~~~
8B024212340C6F746573742063726C6F6373702D63611A6775D7001A69570A806A63
726C2D7369676E65720C5820C9BA1EC496DACB97AED087ADE390F398FBD477871EE9
203817EC0E31902789FF860154DBF2ACEDE5682FFFC885FB02679115214FA8E66121
184007540AC586DCD9A3D33D0544FF821DC1556BA7E7E35D584072C79A101DC88420
784937931D9D5FDFAB589206A8288B25D6675825CEB7A9F3A34776EEB3F583E7FB9A
33BEC2423BC7901C5DDC4B601F7EEB74D79B75925703
~~~~~

##### Textual Representation

[comment]: <> (replace-data:cert/crl-signer/c509cert-t2.txt)
~~~~~
Certificate
  TBSCertificate
    Certificate Type: 2
    Serial Number
      12:34
    Signature Algorithm: Ed25519 (12)
    Issuer : CN=test crlocsp-ca
    Subject: CN=crl-signer
    Validity
      Not Before: 2025-01-02T00:00:00Z
      Not After : 2026-01-02T00:00:00Z
    Subject Public Key Info:
      algorithm: Ed25519 (12)
      Raw public key
        c9:ba:1e:c4:96:da:cb:97:ae:d0:87:ad:e3:90:f3:98:
        fb:d4:77:87:1e:e9:20:38:17:ec:0e:31:90:27:89:ff
    Extensions
      SubjectKeyIdentifier (1)
        db:f2:ac:ed:e5:68:2f:ff:c8:85:fb:02:67:91:15:21:
        4f:a8:e6:61
      KeyUsage (2), critical
        0x40: [cRLSign]
      AuthorityKeyIdentifier (7)
        Key Identifier
          0a:c5:86:dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:
          a7:e7:e3:5d
  Signature Value
    72:c7:9a:10:1d:c8:84:20:78:49:37:93:1d:9d:5f:df:
    ab:58:92:06:a8:28:8b:25:d6:67:58:25:ce:b7:a9:f3:
    a3:47:76:ee:b3:f5:83:e7:fb:9a:33:be:c2:42:3b:c7:
    90:1c:5d:dc:4b:60:1f:7e:eb:74:d7:9b:75:92:57:03
~~~~~

### OCSP Requestor Private Key and Certificate

#### OCSP Requestor Private Key

[comment]: <> (replace-data:key/ocsp-requestor/prikey.pem)
~~~~~
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIDoXZF67Rh+ENmXzefN4vLk/o2fK5q/otI2G1xQYtThH
-----END PRIVATE KEY-----
~~~~~

#### OCSP Requestor Certificate {#ocsp-requestor-cert}

##### Plain Hex

[comment]: <> (replace-data:cert/ocsp-requestor/c509cert-t2.hex)
~~~~~
8B024212360C6F746573742063726C6F6373702D63611A6775D7001A69570A806E6F
6373702D726571756573746F720C582004530B1764EDD4B4E33AB44AF0F838961C00
7176D74B6A3546ECB7FD57320DD3860154C5CBA591EB10331085FD1CA6CB35B48A8C
A26EB2210107540AC586DCD9A3D33D0544FF821DC1556BA7E7E35D58401F44EB7AC9
446DB316D2B60EA149C7CABDDA924112E2D12FB9A0345197186375AAF0CD4A1F0522
13DAC15121B57AC81925A5994ECBA62B3C8841ECA82669DD0D
~~~~~

##### Textual Representation

[comment]: <> (replace-data:cert/ocsp-requestor/c509cert-t2.txt)
~~~~~
Certificate
  TBSCertificate
    Certificate Type: 2
    Serial Number
      12:36
    Signature Algorithm: Ed25519 (12)
    Issuer : CN=test crlocsp-ca
    Subject: CN=ocsp-requestor
    Validity
      Not Before: 2025-01-02T00:00:00Z
      Not After : 2026-01-02T00:00:00Z
    Subject Public Key Info:
      algorithm: Ed25519 (12)
      Raw public key
        04:53:0b:17:64:ed:d4:b4:e3:3a:b4:4a:f0:f8:38:96:
        1c:00:71:76:d7:4b:6a:35:46:ec:b7:fd:57:32:0d:d3
    Extensions
      SubjectKeyIdentifier (1)
        c5:cb:a5:91:eb:10:33:10:85:fd:1c:a6:cb:35:b4:8a:
        8c:a2:6e:b2
      KeyUsage (2), critical
        0x1: [digitalSignature]
      AuthorityKeyIdentifier (7)
        Key Identifier
          0a:c5:86:dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:
          a7:e7:e3:5d
  Signature Value
    1f:44:eb:7a:c9:44:6d:b3:16:d2:b6:0e:a1:49:c7:ca:
    bd:da:92:41:12:e2:d1:2f:b9:a0:34:51:97:18:63:75:
    aa:f0:cd:4a:1f:05:22:13:da:c1:51:21:b5:7a:c8:19:
    25:a5:99:4e:cb:a6:2b:3c:88:41:ec:a8:26:69:dd:0d
~~~~~

### OCSP Responder Private Key and Certificate

#### OCSP Responder Private Key

[comment]: <> (replace-data:key/ocsp-responder/prikey.pem)
~~~~~
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEII5swSxWTjlZinUj+5kie//qjgBbzupdc0lmaHF9NkXl
-----END PRIVATE KEY-----
~~~~~

#### OCSP Responder Certificate {#ocsp-responder-cert}

##### Plain Hex

[comment]: <> (replace-data:cert/ocsp-responder/c509cert-t2.hex)
~~~~~
8B024212350C6F746573742063726C6F6373702D63611A6775D7001A69570A806E6F
6373702D726573706F6E6465720C582081947BBC248AAC79738211A8D75BF92CB777
D994073DF23AE06380EF2C573976880154A50FFCF44AF6195ACBE3B639C47B93183F
D7372E210107540AC586DCD9A3D33D0544FF821DC1556BA7E7E35D270958409B7407
F5733D741DF65297A5D42ADE6D84A25CA32D1B2126D427E68ABC9D8BC7E49C3F99D2
D40EE5EFFA3B82C2035194E927E9D175A3763E78BDCF173FAAE00B
~~~~~

##### Textual Representation

[comment]: <> (replace-data:cert/ocsp-responder/c509cert-t2.txt)
~~~~~
Certificate
  TBSCertificate
    Certificate Type: 2
    Serial Number
      12:35
    Signature Algorithm: Ed25519 (12)
    Issuer : CN=test crlocsp-ca
    Subject: CN=ocsp-responder
    Validity
      Not Before: 2025-01-02T00:00:00Z
      Not After : 2026-01-02T00:00:00Z
    Subject Public Key Info:
      algorithm: Ed25519 (12)
      Raw public key
        81:94:7b:bc:24:8a:ac:79:73:82:11:a8:d7:5b:f9:2c:
        b7:77:d9:94:07:3d:f2:3a:e0:63:80:ef:2c:57:39:76
    Extensions
      SubjectKeyIdentifier (1)
        a5:0f:fc:f4:4a:f6:19:5a:cb:e3:b6:39:c4:7b:93:18:
        3f:d7:37:2e
      KeyUsage (2), critical
        0x1: [digitalSignature]
      AuthorityKeyIdentifier (7)
        Key Identifier
          0a:c5:86:dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:
          a7:e7:e3:5d
      ExtendedKeyUsage (8), critical
        OCSPSigning (9)
  Signature Value
    9b:74:07:f5:73:3d:74:1d:f6:52:97:a5:d4:2a:de:6d:
    84:a2:5c:a3:2d:1b:21:26:d4:27:e6:8a:bc:9d:8b:c7:
    e4:9c:3f:99:d2:d4:0e:e5:ef:fa:3b:82:c2:03:51:94:
    e9:27:e9:d1:75:a3:76:3e:78:bd:cf:17:3f:aa:e0:0b
~~~~~

## CRL Examples

### CRL Example Without Revoked Certificates {#exam-crl-no-revoked}

[comment]: <> (replace-reduction:crl/full-direct-no-revocation-crl/crl.hex % crl/full-direct-no-revocation-crl/x509crl.pem)
- Size reduction: 38%
- Verifiable with certificate in {{ca-cert}}
- Direct CRL
- Full CRL
- No revoked certificates
- Note that the X.509 CRL and the C509 CRL are not convertible.

#### X.509 CRL

[comment]: <> (replace-size:crl/full-direct-no-revocation-crl/x509crl.pem)
PEM content (196 bytes):

[comment]: <> (replace-data:crl/full-direct-no-revocation-crl/x509crl.pem)
~~~~~
-----BEGIN X509 CRL-----
MIHBMHUCAQEwBQYDK2VwMBoxGDAWBgNVBAMMD3Rlc3QgY3Jsb2NzcC1jYRcNMjUw
MTAyMDAwMDAwWhcNMjUwMTA5MDAwMDAwWqAvMC0wHwYDVR0jBBgwFoAUCsWG3Nmj
0z0FRP+CHcFVa6fn410wCgYDVR0UBAMCAQEwBQYDK2VwA0EAybSr5DqmyGAUFPdB
IxGJhwAOXwchTBkLr5m5A2JJ25Ur+XHgNWU2cOAoq80DoWiWEQ+SCFcnlQhT1Fx8
IubwBA==
-----END X509 CRL-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:crl/full-direct-no-revocation-crl/x509crl.txt)
~~~~~
CRL:
  Version: v2 (1)
  Issuer: CN=test crlocsp-ca
  This Update: 2025-01-02T00:00:00Z
  Next Update: 2025-01-09T00:00:00Z
  Revoked Certificates: <none>
  CRL extensions:
    X509v3 authorityKeyIdentifier:
      0a:c5:86:dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:5d
    X509v3 cRLNumber:
      1
  Signature Algorithm: ED25519
  Signature Value:
    c9:b4:ab:e4:3a:a6:c8:60:14:14:f7:41:23:11:89:87:00:0e:
    5f:07:21:4c:19:0b:af:99:b9:03:62:49:db:95:2b:f9:71:e0:
    35:65:36:70:e0:28:ab:cd:03:a1:68:96:11:0f:92:08:57:27:
    95:08:53:d4:5c:7c:22:e6:f0:04
~~~~~

#### C509 CRL

[comment]: <> (replace-size:crl/full-direct-no-revocation-crl/crl.hex)
Plain Hex (122 bytes):

[comment]: <> (replace-data:crl/full-direct-no-revocation-crl/crl.hex)
~~~~~
8B000C82046F746573742063726C6F6373702D6361540AC586DCD9A3D33D0544FF82
1DC1556BA7E7E35D011A6775D7001A00093A80F680F658407D4476AAD96673695590
EB2302FF19B5720DD7B2633122699847351D6054A8026DD4B81B768452B6D9052B0B
BFC2275290EBE6EAAC5456E2EB85FCC545BFE70A
~~~~~

Textual Representation

[comment]: <> (replace-data:crl/full-direct-no-revocation-crl/crl.txt)
~~~~~
C509CRL
  TBSCertList
    CRL Type: C509CRL (0)
    Signature Algorithm: Ed25519 (12)
    Authority Subject
      Type: C509
      Name: CN=test crlocsp-ca
    Authority Key Identifier:
      0A:C5:86:DC:D9:A3:D3:3D:05:44:FF:82:1D:C1:55:6B:
      A7:E7:E3:5D
    CRL Number: 1
    This Update: 2025-01-02T00:00:00Z
    Next Update: 2025-01-09T00:00:00Z
    Base CRL Number: <null>
    Extensions: <empty>
  revokedCertsList: <null>
  Signature Value
    7d:44:76:aa:d9:66:73:69:55:90:eb:23:02:ff:19:b5:
    72:0d:d7:b2:63:31:22:69:98:47:35:1d:60:54:a8:02:
    6d:d4:b8:1b:76:84:52:b6:d9:05:2b:0b:bf:c2:27:52:
    90:eb:e6:ea:ac:54:56:e2:eb:85:fc:c5:45:bf:e7:0a
~~~~~

Annotated hex

[comment]: <> (replace-data:crl/full-direct-no-revocation-crl/crl.diag)
~~~~~
  0: 8B             # C509CertificateList=array[11]
  1:   00             # [0]. crlType=0
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   82             # [2]. authoritySubject=array[2]
  4:     04             # Type=C509 (4)
  5:     6F             # Name=char[15]
  6:       746573742063726C6F6373702D6361 # "test crlocsp-ca"
 21:   54             # [3]. authorityKeyIdentifier=byte[20]
 22:     0AC586DCD9A3D33D0544FF821DC1556BA7E7E35D
 42:   01             # [4]. crlNumber=1
 43:   1A 6775D700    # [5]. thisUpdate=1735776000:
                      #      2025-01-02T00:00:00Z
 48:   1A 00093A80    # [6]. nextUpdate=604800: 2025-01-09T00:00:00Z
 53:   F6             # [7]. baseCrlNumber=<null>
 54:   80             # [8]. crlExtensions=array[0]
 55:   F6             # [9]. revokedCertsList: <null>
 56:   58 40          # [10]. signature value=byte[64]
 58:     7D4476AAD96673695590EB2302FF19B5720DD7B2633122699847351D60
 87:     54A8026DD4B81B768452B6D9052B0BBFC2275290EBE6EAAC5456E2EB85
116:     FCC545BFE70A
~~~~~

### CRL Example With Revoked Certificates {#exam-crl-revoked}

[comment]: <> (replace-reduction:crl/full-direct-with-revocation-crl/crl.hex % crl/full-direct-with-revocation-crl/x509crl.pem)
- Size reduction: 47%
- Verifiable with certificate in {{ca-cert}}
- Direct CRL
- Full CRL
- With revoked certificates
- With Per-Issuer Extension ExpiredCertsOnCRL
- Note that the X.509 CRL and the C509 CRL are not convertible.

#### X.509 CRL

[comment]: <> (replace-size:crl/full-direct-with-revocation-crl/x509crl.pem)
PEM content (496 bytes):

[comment]: <> (replace-data:crl/full-direct-with-revocation-crl/x509crl.pem)
~~~~~
-----BEGIN X509 CRL-----
MIIB7DCCAZ4CAQEwBQYDK2VwMBoxGDAWBgNVBAMMD3Rlc3QgY3Jsb2NzcC1jYRcN
MjUwMTA3MDAxMjM0WhcNMjUwMTE0MDAxMjM0WjCCAQswLwIQESIRIhEiESIRIhEi
ESIRIhcNMjUwMTA2MDAxMjM0WjAMMAoGA1UdFQQDCgEGMC8CEBI0EjQSNBI0EjQS
NBI0EjQXDTI1MDEwMTAwMTIzNFowDDAKBgNVHRUEAwoBATAvAhAzRDNEM0QzRDNE
M0QzRDNEFw0yNTAxMDQwMDEyMzRaMAwwCgYDVR0VBAMKAQYwLwIQVWZVZlVmVWZV
ZlVmVWZVZhcNMjUwMTAyMDAxMjM0WjAMMAoGA1UdFQQDCgEGMCECEFZ4VnhWeFZ4
VnhWeFZ4VngXDTI1MDEwNTAwMTIzNFowIgIRAJq8mryavJq8mryavJq8mrwXDTI1
MDEwMzAwMTIzNFqgSTBHMB8GA1UdIwQYMBaAFArFhtzZo9M9BUT/gh3BVWun5+Nd
MAoGA1UdFAQDAgECMBgGA1UdPAQRGA8yMDI1MDEwMTAwMDAwMFowBQYDK2VwA0EA
522Ey1wkMmKarEnC40AfAl235qDd5uqzbtih8nh5ePXbyd9GSbJZkYrHmxzSULH6
vZvkeWtVkRxUdPFG+k2zDA==
-----END X509 CRL-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:crl/full-direct-with-revocation-crl/x509crl.txt)
~~~~~
CRL:
  Version: v2 (1)
  Issuer: CN=test crlocsp-ca
  This Update: 2025-01-07T00:12:34Z
  Next Update: 2025-01-14T00:12:34Z
  Revoked Certificates:
    Serial Number:
      11:22:11:22:11:22:11:22:11:22:11:22:11:22:11:22
      Revocation Date: 2025-01-06T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          certificateHold (6)
    Serial Number:
      12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
      Revocation Date: 2025-01-01T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          keyCompromise (1)
    Serial Number:
      33:44:33:44:33:44:33:44:33:44:33:44:33:44:33:44
      Revocation Date: 2025-01-04T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          certificateHold (6)
    Serial Number:
      55:66:55:66:55:66:55:66:55:66:55:66:55:66:55:66
      Revocation Date: 2025-01-02T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          certificateHold (6)
    Serial Number:
      56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
      Revocation Date: 2025-01-05T00:12:34Z
    Serial Number:
      9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc
      Revocation Date: 2025-01-03T00:12:34Z
  CRL extensions:
    X509v3 authorityKeyIdentifier:
      0a:c5:86:dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:5d
    X509v3 cRLNumber:
      2
    X509v3 expiredCertsOnCRL:
      2025-01-01T00:00:00Z
  Signature Algorithm: ED25519
  Signature Value:
    e7:6d:84:cb:5c:24:32:62:9a:ac:49:c2:e3:40:1f:02:5d:b7:
    e6:a0:dd:e6:ea:b3:6e:d8:a1:f2:78:79:78:f5:db:c9:df:46:
    49:b2:59:91:8a:c7:9b:1c:d2:50:b1:fa:bd:9b:e4:79:6b:55:
    91:1c:54:74:f1:46:fa:4d:b3:0c
~~~~~

#### C509 CRL

[comment]: <> (replace-size:crl/full-direct-with-revocation-crl/crl.hex)
Plain Hex (263 bytes):

[comment]: <> (replace-data:crl/full-direct-with-revocation-crl/crl.hex)
~~~~~
8B000C82046F746573742063726C6F6373702D6361540AC586DCD9A3D33D0544FF82
1DC1556BA7E7E35D021A677C71721A00093A80F68085F6840310031A677488728218
801A6774858058781122112211221122112211221122112206978006123412341234
12341234123412341234000000013344334433443344334433443344334403F48006
55665566556655665566556655665566015180065678567856785678567856785678
5678054600009ABC9ABC9ABC9ABC9ABC9ABC9ABC9ABC02A30000F658402AA3FBF6A5
44916002D399627D3E892FD4910844DC6E97952026451345A8371810812671B30FAF
0F17A60FD3F6389A805428F38E6932900CF1C7AA94BA0D400F
~~~~~

Textual Representation

[comment]: <> (replace-data:crl/full-direct-with-revocation-crl/crl.txt)
~~~~~
C509CRL
  TBSCertList
    CRL Type: C509CRL (0)
    Signature Algorithm: Ed25519 (12)
    Authority Subject
      Type: C509
      Name: CN=test crlocsp-ca
    Authority Key Identifier:
      0A:C5:86:DC:D9:A3:D3:3D:05:44:FF:82:1D:C1:55:6B:
      A7:E7:E3:5D
    CRL Number: 2
    This Update: 2025-01-07T00:12:34Z
    Next Update: 2025-01-14T00:12:34Z
    Base CRL Number: <null>
    Extensions: <empty>
  revokedCertsList:
    PerIssuerRevokedCerts[0]
      Issuer: <null>
      RevokedCertsControl
        Flags: sorted, with reason (0x3)
        Serial number length: 16
        Date length: 3
        Base date: 2025-01-01T00:12:34Z
      Extensions
        ExpiredCertsOnCRL (128)
          2025-01-01T00:00:00Z
      RevokedCerts:
        0x11221122112211221122112211221122
            2025-01-06T00:12:34Z, certificateHold
        0x12341234123412341234123412341234
            2025-01-01T00:12:34Z, keyCompromise
        0x33443344334433443344334433443344
            2025-01-04T00:12:34Z, certificateHold
        0x55665566556655665566556655665566
            2025-01-02T00:12:34Z, certificateHold
        0x56785678567856785678567856785678
            2025-01-05T00:12:34Z, unspecified
        0x9ABC9ABC9ABC9ABC9ABC9ABC9ABC9ABC
            2025-01-03T00:12:34Z, unspecified
      RemovedFromCRLCerts: <null>
  Signature Value
    2a:a3:fb:f6:a5:44:91:60:02:d3:99:62:7d:3e:89:2f:
    d4:91:08:44:dc:6e:97:95:20:26:45:13:45:a8:37:18:
    10:81:26:71:b3:0f:af:0f:17:a6:0f:d3:f6:38:9a:80:
    54:28:f3:8e:69:32:90:0c:f1:c7:aa:94:ba:0d:40:0f
~~~~~

Annotated hex

[comment]: <> (replace-data:crl/full-direct-with-revocation-crl/crl.diag)
~~~~~
  0: 8B             # C509CertificateList=array[11]
  1:   00             # [0]. crlType=0
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   82             # [2]. authoritySubject=array[2]
  4:     04             # Type=C509 (4)
  5:     6F             # Name=char[15]
  6:       746573742063726C6F6373702D6361 # "test crlocsp-ca"
 21:   54             # [3]. authorityKeyIdentifier=byte[20]
 22:     0AC586DCD9A3D33D0544FF821DC1556BA7E7E35D
 42:   02             # [4]. crlNumber=2
 43:   1A 677C7172    # [5]. thisUpdate=1736208754:
                      #      2025-01-07T00:12:34Z
 48:   1A 00093A80    # [6]. nextUpdate=604800: 2025-01-14T00:12:34Z
 53:   F6             # [7]. baseCrlNumber=<null>
 54:   80             # [8]. crlExtensions=array[0]
 55:   85             # [9]. revokedCertsList=array[5]
                        #---PerIssuerRevokedCerts[0]---
 56:     F6             # [0]. issuer=<null>
 57:     84             # [1]. revokedCertsControl=array[4]
 58:       03             # [0]. flags: sorted, with reason (0x3)
 59:       10             # [1]. serialNumberLength=16
 60:       03             # [2]. dateLength=3
 61:       1A 67748872    # [3]. baseDate=1735690354:
                          #      2025-01-01T00:12:34Z
 66:     82             # [2]. extensions=array[2]
                          #---extension[0]---
 67:       18 80          # [0]. type=ExpiredCertsOnCRL (128)
 69:       1A 67748580    # [1]. value=1735689600:
                          #      2025-01-01T00:00:00Z
 74:     58 78          # [3]. revokedCerts=byte[120], 6 entries
                          #---entries[0]---
 76:       11221122112211221122112211221122 # CSN=112211221122112211
                                            # 22112211221122
 92:       069780         # date=069780: 2025-01-06T00:12:34Z
 95:       06             # reason=6: certificateHold
                          #---entries[1]---
 96:       12341234123412341234123412341234 # CSN=123412341234123412
                                            # 34123412341234
112:       000000         # date=000000: 2025-01-01T00:12:34Z
115:       01             # reason=1: keyCompromise
                          #---entries[2]---
116:       33443344334433443344334433443344 # CSN=334433443344334433
                                            # 44334433443344
132:       03F480         # date=03F480: 2025-01-04T00:12:34Z
135:       06             # reason=6: certificateHold
                          #---entries[3]---
136:       55665566556655665566556655665566 # CSN=556655665566556655
                                            # 66556655665566
152:       015180         # date=015180: 2025-01-02T00:12:34Z
155:       06             # reason=6: certificateHold
                          #---entries[4]---
156:       56785678567856785678567856785678 # CSN=567856785678567856
                                            # 78567856785678
172:       054600         # date=054600: 2025-01-05T00:12:34Z
175:       00             # reason=0: unspecified
                          #---entries[5]---
176:       9ABC9ABC9ABC9ABC9ABC9ABC9ABC9ABC # CSN=9ABC9ABC9ABC9ABC9A
                                            # BC9ABC9ABC9ABC
192:       02A300         # date=02A300: 2025-01-03T00:12:34Z
195:       00             # reason=0: unspecified
196:     F6             # [4]. removedFromCRLCerts=<null>
197:   58 40          # [10]. signature value=byte[64]
199:     2AA3FBF6A544916002D399627D3E892FD4910844DC6E97952026451345
228:     A8371810812671B30FAF0F17A60FD3F6389A805428F38E6932900CF1C7
257:     AA94BA0D400F
~~~~~

### Delta CRL Example With Revoked Certificates {#exam-delta-crl-revoked}

[comment]: <> (replace-reduction:crl/delta-with-revocation-crl/crl.hex % crl/delta-with-revocation-crl/x509crl.pem)
- Size reduction: 49%
- Verifiable with certificate in {{ca-cert}}
- Direct CRL
- Delta CRL
- With revoked certificates
- With entries removed from the CRL since the last full CRL
- Note that the X.509 CRL and the C509 CRL are not convertible.

#### X.509 CRL

[comment]: <> (replace-size:crl/delta-with-revocation-crl/x509crl.pem)
PEM content (485 bytes):

[comment]: <> (replace-data:crl/delta-with-revocation-crl/x509crl.pem)
~~~~~
-----BEGIN X509 CRL-----
MIIB4TCCAZMCAQEwBQYDK2VwMBoxGDAWBgNVBAMMD3Rlc3QgY3Jsb2NzcC1jYRcN
MjUwMTA4MDAxMjM0WhcNMjUwMTEwMDAxMjM0WjCCAQswLwIQNBI0EjQSNBI0EjQS
NBI0EhcNMjUwMTA3MTIxMjM0WjAMMAoGA1UdFQQDCgEBMCECEHhWeFZ4VnhWeFZ4
VnhWeFYXDTI1MDEwODAwMTAzNFowIgIRALyavJq8mryavJq8mryavJoXDTI1MDEw
ODAwMDgzNFowLwIQESIRIhEiESIRIhEiESIRIhcNMjUwMTA3MTMxMjM0WjAMMAoG
A1UdFQQDCgEIMC8CEDNEM0QzRDNEM0QzRDNEM0QXDTI1MDEwNzE0MTIzNFowDDAK
BgNVHRUEAwoBCDAvAhBVZlVmVWZVZlVmVWZVZlVmFw0yNTAxMDcxNTEyMzRaMAww
CgYDVR0VBAMKAQigPjA8MB8GA1UdIwQYMBaAFArFhtzZo9M9BUT/gh3BVWun5+Nd
MAoGA1UdFAQDAgEDMA0GA1UdGwEB/wQDAgECMAUGAytlcANBAPpIJMn3tHtyPKoc
CKIq4RzyDjvPfRN3CAvs/ivE9t/OSjC4EwuV5T97JNunuNNnWgmthEeGAJwFGk7E
1tfKLAY=
-----END X509 CRL-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:crl/delta-with-revocation-crl/x509crl.txt)
~~~~~
CRL:
  Version: v2 (1)
  Issuer: CN=test crlocsp-ca
  This Update: 2025-01-08T00:12:34Z
  Next Update: 2025-01-10T00:12:34Z
  Revoked Certificates:
    Serial Number:
      34:12:34:12:34:12:34:12:34:12:34:12:34:12:34:12
      Revocation Date: 2025-01-07T12:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          keyCompromise (1)
    Serial Number:
      78:56:78:56:78:56:78:56:78:56:78:56:78:56:78:56
      Revocation Date: 2025-01-08T00:10:34Z
    Serial Number:
      bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a
      Revocation Date: 2025-01-08T00:08:34Z
    Serial Number:
      11:22:11:22:11:22:11:22:11:22:11:22:11:22:11:22
      Revocation Date: 2025-01-07T13:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          removeFromCRL (8)
    Serial Number:
      33:44:33:44:33:44:33:44:33:44:33:44:33:44:33:44
      Revocation Date: 2025-01-07T14:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          removeFromCRL (8)
    Serial Number:
      55:66:55:66:55:66:55:66:55:66:55:66:55:66:55:66
      Revocation Date: 2025-01-07T15:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          removeFromCRL (8)
  CRL extensions:
    X509v3 authorityKeyIdentifier:
      0a:c5:86:dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:5d
    X509v3 cRLNumber:
      3
    X509v3 deltaCRLIndicator: critical
      2
  Signature Algorithm: ED25519
  Signature Value:
    fa:48:24:c9:f7:b4:7b:72:3c:aa:1c:08:a2:2a:e1:1c:f2:0e:
    3b:cf:7d:13:77:08:0b:ec:fe:2b:c4:f6:df:ce:4a:30:b8:13:
    0b:95:e5:3f:7b:24:db:a7:b8:d3:67:5a:09:ad:84:47:86:00:
    9c:05:1a:4e:c4:d6:d7:ca:2c:06
~~~~~

#### C509 CRL

[comment]: <> (replace-size:crl/delta-with-revocation-crl/crl.hex)
Plain Hex (248 bytes):

[comment]: <> (replace-data:crl/delta-with-revocation-crl/crl.hex)
~~~~~
8B000C82046F746573742063726C6F6373702D6361540AC586DCD9A3D33D0544FF82
1DC1556BA7E7E35D031A677DC2F21A0002A300028085F6840310021A677D1A328058
39341234123412341234123412341234120000017856785678567856785678567856
7856A84800BC9ABC9ABC9ABC9ABC9ABC9ABC9ABC9AA7D00058361122112211221122
11221122112211220E10334433443344334433443344334433441C20556655665566
556655665566556655662A305840F72B08977C2EB4EBF7D98E334BD2A59762FBC798
038219C37C6745DDCAEA3235EE31501B482FBCE29331CFA827DED907310B0EF1477E
E2A0828B15574626F80D
~~~~~

Textual Representation

[comment]: <> (replace-data:crl/delta-with-revocation-crl/crl.txt)
~~~~~
C509CRL
  TBSCertList
    CRL Type: C509CRL (0)
    Signature Algorithm: Ed25519 (12)
    Authority Subject
      Type: C509
      Name: CN=test crlocsp-ca
    Authority Key Identifier:
      0A:C5:86:DC:D9:A3:D3:3D:05:44:FF:82:1D:C1:55:6B:
      A7:E7:E3:5D
    CRL Number: 3
    This Update: 2025-01-08T00:12:34Z
    Next Update: 2025-01-10T00:12:34Z
    Base CRL Number: 2
    Extensions: <empty>
  revokedCertsList:
    PerIssuerRevokedCerts[0]
      Issuer: <null>
      RevokedCertsControl
        Flags: sorted, with reason (0x3)
        Serial number length: 16
        Date length: 2
        Base date: 2025-01-07T12:12:34Z
      Extensions: <empty>
      RevokedCerts:
        0x34123412341234123412341234123412
            2025-01-07T12:12:34Z, keyCompromise
        0x78567856785678567856785678567856
            2025-01-08T00:10:34Z, unspecified
        0xBC9ABC9ABC9ABC9ABC9ABC9ABC9ABC9A
            2025-01-08T00:08:34Z, unspecified
      RemovedFromCRLCerts:
        0x11221122112211221122112211221122, 2025-01-07T13:12:34Z
        0x33443344334433443344334433443344, 2025-01-07T14:12:34Z
        0x55665566556655665566556655665566, 2025-01-07T15:12:34Z
  Signature Value
    f7:2b:08:97:7c:2e:b4:eb:f7:d9:8e:33:4b:d2:a5:97:
    62:fb:c7:98:03:82:19:c3:7c:67:45:dd:ca:ea:32:35:
    ee:31:50:1b:48:2f:bc:e2:93:31:cf:a8:27:de:d9:07:
    31:0b:0e:f1:47:7e:e2:a0:82:8b:15:57:46:26:f8:0d
~~~~~

Annotated hex

[comment]: <> (replace-data:crl/delta-with-revocation-crl/crl.diag)
~~~~~
  0: 8B             # C509CertificateList=array[11]
  1:   00             # [0]. crlType=0
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   82             # [2]. authoritySubject=array[2]
  4:     04             # Type=C509 (4)
  5:     6F             # Name=char[15]
  6:       746573742063726C6F6373702D6361 # "test crlocsp-ca"
 21:   54             # [3]. authorityKeyIdentifier=byte[20]
 22:     0AC586DCD9A3D33D0544FF821DC1556BA7E7E35D
 42:   03             # [4]. crlNumber=3
 43:   1A 677DC2F2    # [5]. thisUpdate=1736295154:
                      #      2025-01-08T00:12:34Z
 48:   1A 0002A300    # [6]. nextUpdate=172800: 2025-01-10T00:12:34Z
 53:   02             # [7]. baseCrlNumber=2
 54:   80             # [8]. crlExtensions=array[0]
 55:   85             # [9]. revokedCertsList=array[5]
                        #---PerIssuerRevokedCerts[0]---
 56:     F6             # [0]. issuer=<null>
 57:     84             # [1]. revokedCertsControl=array[4]
 58:       03             # [0]. flags: sorted, with reason (0x3)
 59:       10             # [1]. serialNumberLength=16
 60:       02             # [2]. dateLength=2
 61:       1A 677D1A32    # [3]. baseDate=1736251954:
                          #      2025-01-07T12:12:34Z
 66:     80             # [2]. extensions=array[0]
 67:     58 39          # [3]. revokedCerts=byte[57], 3 entries
                          #---entries[0]---
 69:       34123412341234123412341234123412 # CSN=341234123412341234
                                            # 12341234123412
 85:       0000           # date=0000: 2025-01-07T12:12:34Z
 87:       01             # reason=1: keyCompromise
                          #---entries[1]---
 88:       78567856785678567856785678567856 # CSN=785678567856785678
                                            # 56785678567856
104:       A848           # date=A848: 2025-01-08T00:10:34Z
106:       00             # reason=0: unspecified
                          #---entries[2]---
107:       BC9ABC9ABC9ABC9ABC9ABC9ABC9ABC9A # CSN=BC9ABC9ABC9ABC9ABC
                                            # 9ABC9ABC9ABC9A
123:       A7D0           # date=A7D0: 2025-01-08T00:08:34Z
125:       00             # reason=0: unspecified
126:     58 36          # [4]. removedFromCRLCerts=byte[54], 3
                        #      entries
                          #---entries[0]---
128:       11221122112211221122112211221122 # CSN=112211221122112211
                                            # 22112211221122
144:       0E10           # date=0E10: 2025-01-07T13:12:34Z
                          #---entries[1]---
146:       33443344334433443344334433443344 # CSN=334433443344334433
                                            # 44334433443344
162:       1C20           # date=1C20: 2025-01-07T14:12:34Z
                          #---entries[2]---
164:       55665566556655665566556655665566 # CSN=556655665566556655
                                            # 66556655665566
180:       2A30           # date=2A30: 2025-01-07T15:12:34Z
182:   58 40          # [10]. signature value=byte[64]
184:     F72B08977C2EB4EBF7D98E334BD2A59762FBC798038219C37C6745DDCA
213:     EA3235EE31501B482FBCE29331CFA827DED907310B0EF1477EE2A0828B
242:     15574626F80D
~~~~~

### Indirect CRL Example With Revoked Certificates {#exam-indirect-crl-revoked}

[comment]: <> (replace-reduction:crl/full-indirect-with-revocation-crl/crl.hex % crl/full-indirect-with-revocation-crl/x509crl.pem)
- Size reduction: 48%
- Verifiable with certificate in {{crl-signer-cert}}
- Indirect CRL
- Full CRL
- With revoked certificates
- With two issuers
- Note that the X.509 CRL and the C509 CRL are not convertible.

#### X.509 CRL

[comment]: <> (replace-size:crl/full-indirect-with-revocation-crl/x509crl.pem)
PEM content (565 bytes):

[comment]: <> (replace-data:crl/full-indirect-with-revocation-crl/x509crl.pem)
~~~~~
-----BEGIN X509 CRL-----
MIICMTCCAeMCAQEwBQYDK2VwMBUxEzARBgNVBAMMCmNybC1zaWduZXIXDTI1MDEw
NzAwMTIzNFoXDTI1MDExNDAwMTIzNFowggFeMFsCEBI0EjQSNBI0EjQSNBI0EjQX
DTI1MDEwMTAwMTIzNFowODAKBgNVHRUEAwoBATAqBgNVHR0BAf8EIDAepBwwGjEY
MBYGA1UEAwwPdGVzdCBjcmxvY3NwLWNhMCECEFZ4VnhWeFZ4VnhWeFZ4VngXDTI1
MDEwNTAwMTIzNFowIgIRAJq8mryavJq8mryavJq8mrwXDTI1MDEwMzAwMTIzNFow
VgIQESIRIhEiESIRIhEiESIRIhcNMjUwMTA2MDAxMjM0WjAzMAoGA1UdFQQDCgEG
MCUGA1UdHQEB/wQbMBmkFzAVMRMwEQYDVQQDDApleGFtcGxlIENBMC8CEDNEM0Qz
RDNEM0QzRDNEM0QXDTI1MDEwNDAwMTIzNFowDDAKBgNVHRUEAwoBBjAvAhBVZlVm
VWZVZlVmVWZVZlVmFw0yNTAxMDIwMDEyMzRaMAwwCgYDVR0VBAMKAQagQDA+MB8G
A1UdIwQYMBaAFNvyrO3laC//yIX7AmeRFSFPqOZhMAoGA1UdFAQDAgEEMA8GA1Ud
HAEB/wQFMAOEAf8wBQYDK2VwA0EALCTHwFCOBb8FvwnjK4lp6WRjcRJYYZQp/Fdw
L9bGrHzsOsLIMXHQ5LrU25DCUY1SpYlS7L94d3HufQjRZPOtDw==
-----END X509 CRL-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:crl/full-indirect-with-revocation-crl/x509crl.txt)
~~~~~
CRL:
  Version: v2 (1)
  Issuer: CN=crl-signer
  This Update: 2025-01-07T00:12:34Z
  Next Update: 2025-01-14T00:12:34Z
  Revoked Certificates:
    Serial Number:
      12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
      Revocation Date: 2025-01-01T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          keyCompromise (1)
        X509v3 certificateIssuer: critical
          Directory Name: CN=test crlocsp-ca
    Serial Number:
      56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
      Revocation Date: 2025-01-05T00:12:34Z
    Serial Number:
      9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc:9a:bc
      Revocation Date: 2025-01-03T00:12:34Z
    Serial Number:
      11:22:11:22:11:22:11:22:11:22:11:22:11:22:11:22
      Revocation Date: 2025-01-06T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          certificateHold (6)
        X509v3 certificateIssuer: critical
          Directory Name: CN=example CA
    Serial Number:
      33:44:33:44:33:44:33:44:33:44:33:44:33:44:33:44
      Revocation Date: 2025-01-04T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          certificateHold (6)
    Serial Number:
      55:66:55:66:55:66:55:66:55:66:55:66:55:66:55:66
      Revocation Date: 2025-01-02T00:12:34Z
      CRL entry extensions:
        X509v3 reasonCode:
          certificateHold (6)
  CRL extensions:
    X509v3 authorityKeyIdentifier:
      db:f2:ac:ed:e5:68:2f:ff:c8:85:fb:02:67:91:15:21:4f:a8:e6:61
    X509v3 cRLNumber:
      4
    X509v3 issuingDistributionPoint: critical
      Indirect CRL
  Signature Algorithm: ED25519
  Signature Value:
    2c:24:c7:c0:50:8e:05:bf:05:bf:09:e3:2b:89:69:e9:64:63:
    71:12:58:61:94:29:fc:57:70:2f:d6:c6:ac:7c:ec:3a:c2:c8:
    31:71:d0:e4:ba:d4:db:90:c2:51:8d:52:a5:89:52:ec:bf:78:
    77:71:ee:7d:08:d1:64:f3:ad:0f
~~~~~

#### C509 CRL

[comment]: <> (replace-size:crl/full-indirect-with-revocation-crl/crl.hex)
Plain Hex (294 bytes):

[comment]: <> (replace-data:crl/full-indirect-with-revocation-crl/crl.hex)
~~~~~
8B000C82046A63726C2D7369676E657254DBF2ACEDE5682FFFC885FB02679115214F
A8E661041A677C71721A00093A80F6808A82046F746573742063726C6F6373702D63
61840310031A6774887280583C123412341234123412341234123412340000000156
785678567856785678567856785678054600009ABC9ABC9ABC9ABC9ABC9ABC9ABC9A
BC02A30000F682046A6578616D706C65204341840310031A6775D9F280583C112211
22112211221122112211221122054600063344334433443344334433443344334402
A300065566556655665566556655665566556600000006F658406CEC9D8216965AF9
A23521A3F8D68684E56B7AA1ED7F3C153D2FD9B8A1E0F0825D22A61C8ACC8929CE7F
2409E668A61F7A56C04F37C509A2A01E646C3E2D9C09
~~~~~

Textual Representation

[comment]: <> (replace-data:crl/full-indirect-with-revocation-crl/crl.txt)
~~~~~
C509CRL
  TBSCertList
    CRL Type: C509CRL (0)
    Signature Algorithm: Ed25519 (12)
    Authority Subject
      Type: C509
      Name: CN=crl-signer
    Authority Key Identifier:
      DB:F2:AC:ED:E5:68:2F:FF:C8:85:FB:02:67:91:15:21:
      4F:A8:E6:61
    CRL Number: 4
    This Update: 2025-01-07T00:12:34Z
    Next Update: 2025-01-14T00:12:34Z
    Base CRL Number: <null>
    Extensions: <empty>
  revokedCertsList:
    PerIssuerRevokedCerts[0]
      Issuer
        Type: C509
        Name: CN=test crlocsp-ca
      RevokedCertsControl
        Flags: sorted, with reason (0x3)
        Serial number length: 16
        Date length: 3
        Base date: 2025-01-01T00:12:34Z
      Extensions: <empty>
      RevokedCerts:
        0x12341234123412341234123412341234
            2025-01-01T00:12:34Z, keyCompromise
        0x56785678567856785678567856785678
            2025-01-05T00:12:34Z, unspecified
        0x9ABC9ABC9ABC9ABC9ABC9ABC9ABC9ABC
            2025-01-03T00:12:34Z, unspecified
      RemovedFromCRLCerts: <null>
    PerIssuerRevokedCerts[1]
      Issuer
        Type: C509
        Name: CN=example CA
      RevokedCertsControl
        Flags: sorted, with reason (0x3)
        Serial number length: 16
        Date length: 3
        Base date: 2025-01-02T00:12:34Z
      Extensions: <empty>
      RevokedCerts:
        0x11221122112211221122112211221122
            2025-01-06T00:12:34Z, certificateHold
        0x33443344334433443344334433443344
            2025-01-04T00:12:34Z, certificateHold
        0x55665566556655665566556655665566
            2025-01-02T00:12:34Z, certificateHold
      RemovedFromCRLCerts: <null>
  Signature Value
    6c:ec:9d:82:16:96:5a:f9:a2:35:21:a3:f8:d6:86:84:
    e5:6b:7a:a1:ed:7f:3c:15:3d:2f:d9:b8:a1:e0:f0:82:
    5d:22:a6:1c:8a:cc:89:29:ce:7f:24:09:e6:68:a6:1f:
    7a:56:c0:4f:37:c5:09:a2:a0:1e:64:6c:3e:2d:9c:09
~~~~~

Annotated hex

[comment]: <> (replace-data:crl/full-indirect-with-revocation-crl/crl.diag)
~~~~~
  0: 8B             # C509CertificateList=array[11]
  1:   00             # [0]. crlType=0
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   82             # [2]. authoritySubject=array[2]
  4:     04             # Type=C509 (4)
  5:     6A             # Name=char[10]
  6:       63726C2D7369676E6572 # "crl-signer"
 16:   54             # [3]. authorityKeyIdentifier=byte[20]
 17:     DBF2ACEDE5682FFFC885FB02679115214FA8E661
 37:   04             # [4]. crlNumber=4
 38:   1A 677C7172    # [5]. thisUpdate=1736208754:
                      #      2025-01-07T00:12:34Z
 43:   1A 00093A80    # [6]. nextUpdate=604800: 2025-01-14T00:12:34Z
 48:   F6             # [7]. baseCrlNumber=<null>
 49:   80             # [8]. crlExtensions=array[0]
 50:   8A             # [9]. revokedCertsList=array[10]
                        #---PerIssuerRevokedCerts[0]---
 51:     82             # [0]. issuer=array[2]
 52:       04             # Type=C509 (4)
 53:       6F             # Name=char[15]
 54:         746573742063726C6F6373702D6361 # "test crlocsp-ca"
 69:     84             # [1]. revokedCertsControl=array[4]
 70:       03             # [0]. flags: sorted, with reason (0x3)
 71:       10             # [1]. serialNumberLength=16
 72:       03             # [2]. dateLength=3
 73:       1A 67748872    # [3]. baseDate=1735690354:
                          #      2025-01-01T00:12:34Z
 78:     80             # [2]. extensions=array[0]
 79:     58 3C          # [3]. revokedCerts=byte[60], 3 entries
                          #---entries[0]---
 81:       12341234123412341234123412341234 # CSN=123412341234123412
                                            # 34123412341234
 97:       000000         # date=000000: 2025-01-01T00:12:34Z
100:       01             # reason=1: keyCompromise
                          #---entries[1]---
101:       56785678567856785678567856785678 # CSN=567856785678567856
                                            # 78567856785678
117:       054600         # date=054600: 2025-01-05T00:12:34Z
120:       00             # reason=0: unspecified
                          #---entries[2]---
121:       9ABC9ABC9ABC9ABC9ABC9ABC9ABC9ABC # CSN=9ABC9ABC9ABC9ABC9A
                                            # BC9ABC9ABC9ABC
137:       02A300         # date=02A300: 2025-01-03T00:12:34Z
140:       00             # reason=0: unspecified
141:     F6             # [4]. removedFromCRLCerts=<null>
                        #---PerIssuerRevokedCerts[1]---
142:     82             # [5]. issuer=array[2]
143:       04             # Type=C509 (4)
144:       6A             # Name=char[10]
145:         6578616D706C65204341 # "example CA"
155:     84             # [6]. revokedCertsControl=array[4]
156:       03             # [0]. flags: sorted, with reason (0x3)
157:       10             # [1]. serialNumberLength=16
158:       03             # [2]. dateLength=3
159:       1A 6775D9F2    # [3]. baseDate=1735776754:
                          #      2025-01-02T00:12:34Z
164:     80             # [7]. extensions=array[0]
165:     58 3C          # [8]. revokedCerts=byte[60], 3 entries
                          #---entries[0]---
167:       11221122112211221122112211221122 # CSN=112211221122112211
                                            # 22112211221122
183:       054600         # date=054600: 2025-01-06T00:12:34Z
186:       06             # reason=6: certificateHold
                          #---entries[1]---
187:       33443344334433443344334433443344 # CSN=334433443344334433
                                            # 44334433443344
203:       02A300         # date=02A300: 2025-01-04T00:12:34Z
206:       06             # reason=6: certificateHold
                          #---entries[2]---
207:       55665566556655665566556655665566 # CSN=556655665566556655
                                            # 66556655665566
223:       000000         # date=000000: 2025-01-02T00:12:34Z
226:       06             # reason=6: certificateHold
227:     F6             # [9]. removedFromCRLCerts=<null>
228:   58 40          # [10]. signature value=byte[64]
230:     6CEC9D8216965AF9A23521A3F8D68684E56B7AA1ED7F3C153D2FD9B8A1
259:     E0F0825D22A61C8ACC8929CE7F2409E668A61F7A56C04F37C509A2A01E
288:     646C3E2D9C09
~~~~~

## OCSP Request Examples

### Simple OCSP Request Example {#exam-simple-ocsp-req}

[comment]: <> (replace-reduction:ocspreq/simple-ocspreq/ocspreq.hex % ocspreq/simple-ocspreq/x509ocspreq.pem)
- Size reduction: 56%
- Simple OCSP Request (`C509SimpleOCSPRequest`)
- Note that the X.509 OCSP Request and the C509 OCSP Request are not convertible.

#### X.509 OCSP Request

[comment]: <> (replace-size:ocspreq/simple-ocspreq/x509ocspreq.pem)
PEM content (164 bytes):

[comment]: <> (replace-data:ocspreq/simple-ocspreq/x509ocspreq.pem)
~~~~~
-----BEGIN OCSP REQUEST-----
MIGhMIGeMGcwZTBjMAsGCWCGSAFlAwQCAQQgMlOOdIW9N65FTx8NK5dV11i5H26O
Onrzl6D0AGBcb/gEIMwRyHQKBQnsTaFM5YhucjZMD2O2DtY0fxPBbuclt2aiAhAS
NBI0EjQSNBI0EjQSNBI0ojMwMTAvBgkrBgEFBQcwAQIEIgQgERERERERERERERER
ERERERERERERERERERERERERERE=
-----END OCSP REQUEST-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:ocspreq/simple-ocspreq/x509ocspreq.txt)
~~~~~
OCSP Request:
  Version: v1 (0)
  Requestor Name: <none>
  Request List:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
  Request Extensions:
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Signature: <none>
~~~~~

#### C509 OCSP Request

[comment]: <> (replace-size:ocspreq/simple-ocspreq/ocspreq.hex)
Plain Hex (72 bytes):

[comment]: <> (replace-data:ocspreq/simple-ocspreq/ocspreq.hex)
~~~~~
86022F58201111111111111111111111111111111111111111111111111111111111
111111500ADD7E90492F2355877BC3DB7FE81D005012341234123412341234123412
34123480
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspreq/simple-ocspreq/ocspreq.txt)
~~~~~
C509SimpleOCSPRequest
  Type: C509SimpleOCSPRequest (2)
  Hash Algorithm: SHA256 (-16)
  IssuerCertHash:
    0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
  SerialNumber:
    12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
  Nonce
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Extensions: <empty>
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspreq/simple-ocspreq/ocspreq.diag)
~~~~~
 0: 86             # C509OCSPRequest=array[6]
 1:   02             # [0]. ocspRequestType=C509SimpleOCSPRequest
                     #      (2)
 2:   2F             # [1]. hashAlgorithm=SHA256 (-16)
 3:   58 20          # [2]. nonce=byte[32]
 5:     1111111111111111111111111111111111111111111111111111111111
34:     111111
37:   50             # [3]. issuerCertHash=byte[16]
38:     0ADD7E90492F2355877BC3DB7FE81D00
54:   50             # [4]. serialNumber=byte[16]
55:     12341234123412341234123412341234
71:   80             # [5]. extensions=array[0]
~~~~~

### Unsigned Basic OCSP Request Example {#exam-unsigned-ocsp-req}

[comment]: <> (replace-reduction:ocspreq/unsigned-ocspreq/ocspreq.hex % ocspreq/unsigned-ocspreq/x509ocspreq.pem)
- Size reduction: 69%
- Unsigned Basic OCSP Request (`C509BasicOCSPRequest`)
- Note that the X.509 OCSP Request and the C509 OCSP Request are not convertible.

#### X.509 OCSP Request

[comment]: <> (replace-size:ocspreq/unsigned-ocspreq/x509ocspreq.pem)
PEM content (477 bytes):

[comment]: <> (replace-data:ocspreq/unsigned-ocspreq/x509ocspreq.pem)
~~~~~
-----BEGIN OCSP REQUEST-----
MIIB2TCCAdUwggGcMGUwYzALBglghkgBZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddY
uR9ujjp685eg9ABgXG/4BCDMEch0CgUJ7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdm
ogIQEjQSNBI0EjQSNBI0EjQSNDBlMGMwCwYJYIZIAWUDBAIBBCAyU450hb03rkVP
Hw0rl1XXWLkfbo46evOXoPQAYFxv+AQgzBHIdAoFCexNoUzliG5yNkwPY7YO1jR/
E8Fu5yW3ZqICEDRWNFY0VjRWNFY0VjRWNFYwZTBjMAsGCWCGSAFlAwQCAQQgMlOO
dIW9N65FTx8NK5dV11i5H26OOnrzl6D0AGBcb/gEIMwRyHQKBQnsTaFM5YhucjZM
D2O2DtY0fxPBbuclt2aiAhBWeFZ4VnhWeFZ4VnhWeFZ4MGUwYzALBglghkgBZQME
AgEEIDMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzBCBERERERERERERE
RERERERERERERERERERERERERERERAIQIjMiMyIzIjMiMyIzIjMiM6IzMDEwLwYJ
KwYBBQUHMAECBCIEIBERERERERERERERERERERERERERERERERERERERERER
-----END OCSP REQUEST-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:ocspreq/unsigned-ocspreq/x509ocspreq.txt)
~~~~~
OCSP Request:
  Version: v1 (0)
  Requestor Name: <none>
  Request List:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33
      Issuer Key Hash:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44
      Serial Number:
        22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
  Request Extensions:
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Signature: <none>
~~~~~

#### C509 OCSP Request

[comment]: <> (replace-size:ocspreq/unsigned-ocspreq/ocspreq.hex)
Plain Hex (150 bytes):

[comment]: <> (replace-data:ocspreq/unsigned-ocspreq/ocspreq.hex)
~~~~~
8601F62F582011111111111111111111111111111111111111111111111111111111
111111118086500ADD7E90492F2355877BC3DB7FE81D008086501234123412341234
12341234123412348050345634563456345634563456345634568050567856785678
56785678567856785678805022222222222222222222222222222222808250223322
3322332233223322332233223380
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspreq/unsigned-ocspreq/ocspreq.txt)
~~~~~
C509BasicOCSPRequest
  Type: BasicOCSPRequest (1)
  Signature Algorithm: null
  Hash Algorithm: SHA256 (-16)
  Nonce
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Extensions: <empty>
  Requests
    OcspPerIssuerRequest
      issuerCertHash
        0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
          Extensions: <empty>
    OcspPerIssuerRequest
      issuerCertHash
        22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
          Extensions: <empty>
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspreq/unsigned-ocspreq/ocspreq.diag)
~~~~~
  0: 86             # C509OCSPRequest=array[6]
  1:   01             # [0]. ocspRequestType=BasicOCSPRequest (1)
  2:   F6             # signatureAlgorithm=<null>
  3:   2F             # [1]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [2]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   80             # [3]. extensions=array[0]
 39:   86             # [4]. requests=array[6]
                        #---PerIssuerRequests[0]---
 40:     50             # [0]. issuerCertHash=byte[16]
 41:       0ADD7E90492F2355877BC3DB7FE81D00
 57:     80             # [1]. extensions=array[0]
 58:     86             # [2]. singleRequests=array[6]
                          #---SingleCertRequests[0]---
 59:       50             # [0]. serialNumber=byte[16]
 60:         12341234123412341234123412341234
 76:       80             # [1]. extensions=array[0]
                          #---SingleCertRequests[1]---
 77:       50             # [2]. serialNumber=byte[16]
 78:         34563456345634563456345634563456
 94:       80             # [3]. extensions=array[0]
                          #---SingleCertRequests[2]---
 95:       50             # [4]. serialNumber=byte[16]
 96:         56785678567856785678567856785678
112:       80             # [5]. extensions=array[0]
                        #---PerIssuerRequests[1]---
113:     50             # [3]. issuerCertHash=byte[16]
114:       22222222222222222222222222222222
130:     80             # [4]. extensions=array[0]
131:     82             # [5]. singleRequests=array[2]
                          #---SingleCertRequests[0]---
132:       50             # [0]. serialNumber=byte[16]
133:         22332233223322332233223322332233
149:       80             # [1]. extensions=array[0]
~~~~~

### Signed Basic OCSP Request Example Without Requestor's Certificate {#exam-signed-ocsp-req}

[comment]: <> (replace-reduction:ocspreq/signed-ocspreq/ocspreq.hex % ocspreq/signed-ocspreq/x509ocspreq.pem)
- Size reduction: 60%
- Verifiable with certificate in {{ocsp-requestor-cert}}
- Signed Basic OCSP Request (`C509BasicOCSPRequest`) without requestor's certificate
- Note that the X.509 OCSP Request and the C509 OCSP Request are not convertible.

#### X.509 OCSP Request

[comment]: <> (replace-size:ocspreq/signed-ocspreq/x509ocspreq.pem)
PEM content (586 bytes):

[comment]: <> (replace-data:ocspreq/signed-ocspreq/x509ocspreq.pem)
~~~~~
-----BEGIN OCSP REQUEST-----
MIICRjCCAfShHaQbMBkxFzAVBgNVBAMMDm9jc3AtcmVxdWVzdG9yMIIBnDBlMGMw
CwYJYIZIAWUDBAIBBCAyU450hb03rkVPHw0rl1XXWLkfbo46evOXoPQAYFxv+AQg
zBHIdAoFCexNoUzliG5yNkwPY7YO1jR/E8Fu5yW3ZqICEBI0EjQSNBI0EjQSNBI0
EjQwZTBjMAsGCWCGSAFlAwQCAQQgMlOOdIW9N65FTx8NK5dV11i5H26OOnrzl6D0
AGBcb/gEIMwRyHQKBQnsTaFM5YhucjZMD2O2DtY0fxPBbuclt2aiAhA0VjRWNFY0
VjRWNFY0VjRWMGUwYzALBglghkgBZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9u
jjp685eg9ABgXG/4BCDMEch0CgUJ7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQ
VnhWeFZ4VnhWeFZ4VnhWeDBlMGMwCwYJYIZIAWUDBAIBBCAzMzMzMzMzMzMzMzMz
MzMzMzMzMzMzMzMzMzMzMzMzMwQgRERERERERERERERERERERERERERERERERERE
REREREQCECIzIjMiMyIzIjMiMyIzIjOiMzAxMC8GCSsGAQUFBzABAgQiBCARERER
EREREREREREREREREREREREREREREREREREREaBMMEowBQYDK2VwA0EAFmwzP8OV
zuGAgh7ss4s+Y9dcBKlgbf3MIEWQIoLc9txFklixav76l8JoIOL6l2a+aQGhi9S8
Jgmtl4qz5bj1Ag==
-----END OCSP REQUEST-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:ocspreq/signed-ocspreq/x509ocspreq.txt)
~~~~~
OCSP Request:
  Version: v1 (0)
  Requestor Name: Directory Name: CN=ocsp-requestor
  Request List:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33
      Issuer Key Hash:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44
      Serial Number:
        22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
  Request Extensions:
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Signature Algorithm: ED25519
  Signature Value:
    16:6c:33:3f:c3:95:ce:e1:80:82:1e:ec:b3:8b:3e:63:d7:5c:
    04:a9:60:6d:fd:cc:20:45:90:22:82:dc:f6:dc:45:92:58:b1:
    6a:fe:fa:97:c2:68:20:e2:fa:97:66:be:69:01:a1:8b:d4:bc:
    26:09:ad:97:8a:b3:e5:b8:f5:02
  Certificates: <none>
~~~~~

#### C509 OCSP Request

[comment]: <> (replace-size:ocspreq/signed-ocspreq/ocspreq.hex)
Plain Hex (234 bytes):

[comment]: <> (replace-data:ocspreq/signed-ocspreq/ocspreq.hex)
~~~~~
89010C2F582011111111111111111111111111111111111111111111111111111111
111111118086500ADD7E90492F2355877BC3DB7FE81D008086501234123412341234
12341234123412348050345634563456345634563456345634568050567856785678
56785678567856785678805022222222222222222222222222222222808250223322
3322332233223322332233223380501199CDFD23AB4ADD8E0BE781A9A5C107F65840
58C55DDAF2B820C5814FE540C616E769381C8DA63D000E71A860BD1833F5BE2A2DB6
D04DE871496ACEFDE8647D16B9ABE2E95E6C055FF8CB4942313AE0135305
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspreq/signed-ocspreq/ocspreq.txt)
~~~~~
C509BasicOCSPRequest
  Type: BasicOCSPRequest (1)
  Signature Algorithm: Ed25519 (12)
  Hash Algorithm: SHA256 (-16)
  Nonce
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Extensions: <empty>
  Requests
    OcspPerIssuerRequest
      issuerCertHash
        0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
          Extensions: <empty>
    OcspPerIssuerRequest
      issuerCertHash
        22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
          Extensions: <empty>
  RequestorCertHash
    11:99:cd:fd:23:ab:4a:dd:8e:0b:e7:81:a9:a5:c1:07
  Requestor Certs: null
  signatureValue
    58:c5:5d:da:f2:b8:20:c5:81:4f:e5:40:c6:16:e7:69:
    38:1c:8d:a6:3d:00:0e:71:a8:60:bd:18:33:f5:be:2a:
    2d:b6:d0:4d:e8:71:49:6a:ce:fd:e8:64:7d:16:b9:ab:
    e2:e9:5e:6c:05:5f:f8:cb:49:42:31:3a:e0:13:53:05
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspreq/signed-ocspreq/ocspreq.diag)
~~~~~
  0: 89             # C509OCSPRequest=array[9]
  1:   01             # [0]. ocspRequestType=BasicOCSPRequest (1)
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   2F             # [2]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [3]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   80             # [4]. extensions=array[0]
 39:   86             # [5]. requests=array[6]
                        #---PerIssuerRequests[0]---
 40:     50             # [0]. issuerCertHash=byte[16]
 41:       0ADD7E90492F2355877BC3DB7FE81D00
 57:     80             # [1]. extensions=array[0]
 58:     86             # [2]. singleRequests=array[6]
                          #---SingleCertRequests[0]---
 59:       50             # [0]. serialNumber=byte[16]
 60:         12341234123412341234123412341234
 76:       80             # [1]. extensions=array[0]
                          #---SingleCertRequests[1]---
 77:       50             # [2]. serialNumber=byte[16]
 78:         34563456345634563456345634563456
 94:       80             # [3]. extensions=array[0]
                          #---SingleCertRequests[2]---
 95:       50             # [4]. serialNumber=byte[16]
 96:         56785678567856785678567856785678
112:       80             # [5]. extensions=array[0]
                        #---PerIssuerRequests[1]---
113:     50             # [3]. issuerCertHash=byte[16]
114:       22222222222222222222222222222222
130:     80             # [4]. extensions=array[0]
131:     82             # [5]. singleRequests=array[2]
                          #---SingleCertRequests[0]---
132:       50             # [0]. serialNumber=byte[16]
133:         22332233223322332233223322332233
149:       80             # [1]. extensions=array[0]
150:   50             # [6]. requestorCertHash=byte[16]
151:     1199CDFD23AB4ADD8E0BE781A9A5C107
167:   F6             # [7]. requestorCerts=<null>
168:   58 40          # [8]. signatureValue=byte[64]
170:     58C55DDAF2B820C5814FE540C616E769381C8DA63D000E71A860BD1833
199:     F5BE2A2DB6D04DE871496ACEFDE8647D16B9ABE2E95E6C055FF8CB4942
228:     313AE0135305
~~~~~

### Signed Basic OCSP Request Example With Requestor's Certificate {#exam-signed-ocsp-req-withcert}

[comment]: <> (replace-reduction:ocspreq/signed-ocspreq-with-cert/ocspreq.hex % ocspreq/signed-ocspreq-with-cert/x509ocspreq.pem)
- Size reduction: 57%
- Verifiable with certificate in {{ocsp-requestor-cert}}
- Signed Basic OCSP Request (`C509BasicOCSPRequest`) with embedded requestor's certificate
- Note that the X.509 OCSP Request and the C509 OCSP Request are not convertible.

#### X.509 OCSP Request

[comment]: <> (replace-size:ocspreq/signed-ocspreq-with-cert/x509ocspreq.pem)
PEM content (1037 bytes):

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-cert/x509ocspreq.pem)
~~~~~
-----BEGIN OCSP REQUEST-----
MIIECTCCAnOhHaQbMBkxFzAVBgNVBAMMDm9jc3AtcmVxdWVzdG9yMIIBnDBlMGMw
CwYJYIZIAWUDBAIBBCAyU450hb03rkVPHw0rl1XXWLkfbo46evOXoPQAYFxv+AQg
zBHIdAoFCexNoUzliG5yNkwPY7YO1jR/E8Fu5yW3ZqICEBI0EjQSNBI0EjQSNBI0
EjQwZTBjMAsGCWCGSAFlAwQCAQQgMlOOdIW9N65FTx8NK5dV11i5H26OOnrzl6D0
AGBcb/gEIMwRyHQKBQnsTaFM5YhucjZMD2O2DtY0fxPBbuclt2aiAhA0VjRWNFY0
VjRWNFY0VjRWMGUwYzALBglghkgBZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9u
jjp685eg9ABgXG/4BCDMEch0CgUJ7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQ
VnhWeFZ4VnhWeFZ4VnhWeDBlMGMwCwYJYIZIAWUDBAIBBCAzMzMzMzMzMzMzMzMz
MzMzMzMzMzMzMzMzMzMzMzMzMwQgRERERERERERERERERERERERERERERERERERE
REREREQCECIzIjMiMyIzIjMiMyIzIjOigbEwga4wGgYJKwYBBQUHMAEEBA0wCwYJ
KwYBBQUHMAEBMF8GCSsGAQUFBzABCARSMFAwBzAFBgMrZXAwITAKBggqhkjOPQQD
AjATBgcqhkjOPQIBBggqhkjOPQMBBzAiMAoGCCqGSM49BAMCMBQGByqGSM49AgEG
CSskAwMCCAEBBzAvBgkrBgEFBQcwAQIEIgQgERERERERERERERERERERERERERER
ERERERERERERERGgggGOMIIBijAFBgMrZXADQQBzFoipqmC9YnOOB8B1uufNfyT+
tHtAV9uJqk8v94w7gZonrJYPFh5w7+Jll2U2RimuVndi0Lw8QL/fxy4HQ9kLoIIB
PDCCATgwggE0MIHnoAMCAQICAhI2MAUGAytlcDAaMRgwFgYDVQQDDA90ZXN0IGNy
bG9jc3AtY2EwHhcNMjUwMTAyMDAwMDAwWhcNMjYwMTAyMDAwMDAwWjAZMRcwFQYD
VQQDDA5vY3NwLXJlcXVlc3RvcjAqMAUGAytlcAMhAARTCxdk7dS04zq0SvD4OJYc
AHF210tqNUbst/1XMg3To1IwUDAdBgNVHQ4EFgQUsTbUWYobG2qG2mUQrqVk2BKX
5PkwDgYDVR0PAQH/BAQDAgeAMB8GA1UdIwQYMBaAFNl9d+Y0wvcAMAylj8h3NlsV
UAeiMAUGAytlcANBAJj5kiFekcWb6v8et+o+/Suqfh29AdErA3eBmFnJZ5A/+c/q
9jFbvdahCBJJteLJhUIc0BJ0GlmWOBLI0no1fQI=
-----END OCSP REQUEST-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-cert/x509ocspreq.txt)
~~~~~
OCSP Request:
  Version: v1 (0)
  Requestor Name: Directory Name: CN=ocsp-requestor
  Request List:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33
      Issuer Key Hash:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44
      Serial Number:
        22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
  Request Extensions:
    X509v3 pkix-ocsp-response:
      30:0b:06:09:2b:06:01:05:05:07:30:01:01
    X509v3 pkix-ocsp-prefSigAlgs:
      30:50:30:07:30:05:06:03:2b:65:70:30:21:30:0a:06:08:2a:
      86:48:ce:3d:04:03:02:30:13:06:07:2a:86:48:ce:3d:02:01:
      06:08:2a:86:48:ce:3d:03:01:07:30:22:30:0a:06:08:2a:86:
      48:ce:3d:04:03:02:30:14:06:07:2a:86:48:ce:3d:02:01:06:
      09:2b:24:03:03:02:08:01:01:07
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Signature Algorithm: ED25519
  Signature Value:
    73:16:88:a9:aa:60:bd:62:73:8e:07:c0:75:ba:e7:cd:7f:24:
    fe:b4:7b:40:57:db:89:aa:4f:2f:f7:8c:3b:81:9a:27:ac:96:
    0f:16:1e:70:ef:e2:65:97:65:36:46:29:ae:56:77:62:d0:bc:
    3c:40:bf:df:c7:2e:07:43:d9:0b
  Certificates:
    Certificate 1:
      30:82:01:34:30:81:e7:a0:03:02:01:02:02:02:12:36:30:05:
      06:03:2b:65:70:30:1a:31:18:30:16:06:03:55:04:03:0c:0f:
      74:65:73:74:20:63:72:6c:6f:63:73:70:2d:63:61:30:1e:17:
      0d:32:35:30:31:30:32:30:30:30:30:30:30:5a:17:0d:32:36:
      30:31:30:32:30:30:30:30:30:30:5a:30:19:31:17:30:15:06:
      03:55:04:03:0c:0e:6f:63:73:70:2d:72:65:71:75:65:73:74:
      6f:72:30:2a:30:05:06:03:2b:65:70:03:21:00:04:53:0b:17:
      64:ed:d4:b4:e3:3a:b4:4a:f0:f8:38:96:1c:00:71:76:d7:4b:
      6a:35:46:ec:b7:fd:57:32:0d:d3:a3:52:30:50:30:1d:06:03:
      55:1d:0e:04:16:04:14:b1:36:d4:59:8a:1b:1b:6a:86:da:65:
      10:ae:a5:64:d8:12:97:e4:f9:30:0e:06:03:55:1d:0f:01:01:
      ff:04:04:03:02:07:80:30:1f:06:03:55:1d:23:04:18:30:16:
      80:14:d9:7d:77:e6:34:c2:f7:00:30:0c:a5:8f:c8:77:36:5b:
      15:50:07:a2:30:05:06:03:2b:65:70:03:41:00:98:f9:92:21:
      5e:91:c5:9b:ea:ff:1e:b7:ea:3e:fd:2b:aa:7e:1d:bd:01:d1:
      2b:03:77:81:98:59:c9:67:90:3f:f9:cf:ea:f6:31:5b:bd:d6:
      a1:08:12:49:b5:e2:c9:85:42:1c:d0:12:74:1a:59:96:38:12:
      c8:d2:7a:35:7d:02
~~~~~

#### C509 OCSP Request

[comment]: <> (replace-size:ocspreq/signed-ocspreq-with-cert/ocspreq.hex)
Plain Hex (446 bytes):

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-cert/ocspreq.hex)
~~~~~
89010C2F582011111111111111111111111111111111111111111111111111111111
1111111184188181011882840CF6008201181886500ADD7E90492F2355877BC3DB7F
E81D0080865012341234123412341234123412341234805034563456345634563456
34563456345680505678567856785678567856785678567880502222222222222222
22222222222222228082502233223322332233223322332233223380501199CDFD23
AB4ADD8E0BE781A9A5C107820458C38B024212360C6F746573742063726C6F637370
2D63611A6775D7001A69570A806E6F6373702D726571756573746F720C582004530B
1764EDD4B4E33AB44AF0F838961C007176D74B6A3546ECB7FD57320DD3860154C5CB
A591EB10331085FD1CA6CB35B48A8CA26EB2210107540AC586DCD9A3D33D0544FF82
1DC1556BA7E7E35D58401F44EB7AC9446DB316D2B60EA149C7CABDDA924112E2D12F
B9A0345197186375AAF0CD4A1F052213DAC15121B57AC81925A5994ECBA62B3C8841
ECA82669DD0D584009217CA53FFFD522668D45477F84763E501250D87529C344180F
0D0682BE79F638E5F931D44D9932AFE5F1ABBFF7DC7D690A1E97996D1F2FBCDBAF52
575D5B0A
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-cert/ocspreq.txt)
~~~~~
C509BasicOCSPRequest
  Type: BasicOCSPRequest (1)
  Signature Algorithm: Ed25519 (12)
  Hash Algorithm: SHA256 (-16)
  Nonce
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Extensions
    AcceptOCSPResponseTypes (129)
      C509BasicOCSPResponse (1)
    preferredSignatureAlgorithms (130)
        Preferred Signature Algorithm:
          Signature Algorithm: Ed25519 (12)
        Preferred Signature Algorithm:
          Signature Algorithm: ecdsa-with-sha256 (0)
          Public Key Algorithms:
            EC public key on curve secp256r1 (1)
            EC public key on curve brainpoolp256r1 (24)
  Requests
    OcspPerIssuerRequest
      issuerCertHash
        0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
          Extensions: <empty>
    OcspPerIssuerRequest
      issuerCertHash
        22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
          Extensions: <empty>
  RequestorCertHash
    11:99:cd:fd:23:ab:4a:dd:8e:0b:e7:81:a9:a5:c1:07
  Requestor Certs
    Type: C509
    Chain
      C509Certificate
        8b:02:42:12:36:0c:6f:74:65:73:74:20:63:72:6c:6f:
        63:73:70:2d:63:61:1a:67:75:d7:00:1a:69:57:0a:80:
        6e:6f:63:73:70:2d:72:65:71:75:65:73:74:6f:72:0c:
        58:20:04:53:0b:17:64:ed:d4:b4:e3:3a:b4:4a:f0:f8:
        38:96:1c:00:71:76:d7:4b:6a:35:46:ec:b7:fd:57:32:
        0d:d3:86:01:54:c5:cb:a5:91:eb:10:33:10:85:fd:1c:
        a6:cb:35:b4:8a:8c:a2:6e:b2:21:01:07:54:0a:c5:86:
        dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:
        5d:58:40:1f:44:eb:7a:c9:44:6d:b3:16:d2:b6:0e:a1:
        49:c7:ca:bd:da:92:41:12:e2:d1:2f:b9:a0:34:51:97:
        18:63:75:aa:f0:cd:4a:1f:05:22:13:da:c1:51:21:b5:
        7a:c8:19:25:a5:99:4e:cb:a6:2b:3c:88:41:ec:a8:26:
        69:dd:0d
  signatureValue
    09:21:7c:a5:3f:ff:d5:22:66:8d:45:47:7f:84:76:3e:
    50:12:50:d8:75:29:c3:44:18:0f:0d:06:82:be:79:f6:
    38:e5:f9:31:d4:4d:99:32:af:e5:f1:ab:bf:f7:dc:7d:
    69:0a:1e:97:99:6d:1f:2f:bc:db:af:52:57:5d:5b:0a
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-cert/ocspreq.diag)
~~~~~
  0: 89             # C509OCSPRequest=array[9]
  1:   01             # [0]. ocspRequestType=BasicOCSPRequest (1)
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   2F             # [2]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [3]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   84             # [4]. extensions=array[4]
                        #---extension[0]---
 39:     18 81          # [0]. type=AcceptOCSPResponseTypes (129)
 41:     81             # [1]. value=array[1]
 42:       01             # [0]. C509BasicOCSPResponse (1)
                        #---extension[1]---
 43:     18 82          # [2]. type=preferredSignatureAlgorithms
                        #      (130)
 45:     84             # [3]. value=array[4]
                          #---preferredSignatureAlgorithms[0]---
 46:       0C             # [0]. sigIdentifier=Ed25519 (12)
 47:       F6             # [1]. pubKeyAlgIdentifiers=<null>
                          #---preferredSignatureAlgorithms[1]---
 48:       00             # [2]. sigIdentifier=ecdsa-with-sha256 (0)
 49:       82             # [3]. pubKeyAlgIdentifiers=array[2]
 50:         01             # [0]. pubKeyAlgIdentifier=EC public key
                            #      on curve secp256r1 (1)
 51:         18 18          # [1]. pubKeyAlgIdentifier=EC public key
                            #      on curve brainpoolp256r1 (24)
 53:   86             # [5]. requests=array[6]
                        #---PerIssuerRequests[0]---
 54:     50             # [0]. issuerCertHash=byte[16]
 55:       0ADD7E90492F2355877BC3DB7FE81D00
 71:     80             # [1]. extensions=array[0]
 72:     86             # [2]. singleRequests=array[6]
                          #---SingleCertRequests[0]---
 73:       50             # [0]. serialNumber=byte[16]
 74:         12341234123412341234123412341234
 90:       80             # [1]. extensions=array[0]
                          #---SingleCertRequests[1]---
 91:       50             # [2]. serialNumber=byte[16]
 92:         34563456345634563456345634563456
108:       80             # [3]. extensions=array[0]
                          #---SingleCertRequests[2]---
109:       50             # [4]. serialNumber=byte[16]
110:         56785678567856785678567856785678
126:       80             # [5]. extensions=array[0]
                        #---PerIssuerRequests[1]---
127:     50             # [3]. issuerCertHash=byte[16]
128:       22222222222222222222222222222222
144:     80             # [4]. extensions=array[0]
145:     82             # [5]. singleRequests=array[2]
                          #---SingleCertRequests[0]---
146:       50             # [0]. serialNumber=byte[16]
147:         22332233223322332233223322332233
163:       80             # [1]. extensions=array[0]
164:   50             # [6]. requestorCertHash=byte[16]
165:     1199CDFD23AB4ADD8E0BE781A9A5C107
181:   82             # [7]. requestorCerts=array[2]
182:     04             # Type=C509 (4)
183:     58 C3          # Chain(COSE_C509)=byte[195]
185:       8B024212360C6F746573742063726C6F6373702D63611A6775D7001A
213:       69570A806E6F6373702D726571756573746F720C582004530B1764ED
241:       D4B4E33AB44AF0F838961C007176D74B6A3546ECB7FD57320DD38601
269:       54C5CBA591EB10331085FD1CA6CB35B48A8CA26EB2210107540AC586
297:       DCD9A3D33D0544FF821DC1556BA7E7E35D58401F44EB7AC9446DB316
325:       D2B60EA149C7CABDDA924112E2D12FB9A0345197186375AAF0CD4A1F
353:       052213DAC15121B57AC81925A5994ECBA62B3C8841ECA82669DD0D
380:   58 40          # [8]. signatureValue=byte[64]
382:     09217CA53FFFD522668D45477F84763E501250D87529C344180F0D0682
411:     BE79F638E5F931D44D9932AFE5F1ABBFF7DC7D690A1E97996D1F2FBCDB
440:     AF52575D5B0A
~~~~~

### Signed Basic OCSP Request Example With Requestor's Certificate Chain {#exam-signed-ocsp-req-withcertchain}

[comment]: <> (replace-reduction:ocspreq/signed-ocspreq-with-certchain/ocspreq.hex % ocspreq/signed-ocspreq-with-certchain/x509ocspreq.pem)
- Size reduction: 53%
- Verifiable with certificate in {{ocsp-requestor-cert}}
- Signed Basic OCSP Request (`C509BasicOCSPRequest`) with embedded requestor's certificate chain (2 certificates)
- Note that the X.509 OCSP Request and the C509 OCSP Request are not convertible.

#### X.509 OCSP Request

[comment]: <> (replace-size:ocspreq/signed-ocspreq-with-certchain/x509ocspreq.pem)
PEM content (1373 bytes):

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-certchain/x509ocspreq.pem)
~~~~~
-----BEGIN OCSP REQUEST-----
MIIFWTCCAnOhHaQbMBkxFzAVBgNVBAMMDm9jc3AtcmVxdWVzdG9yMIIBnDBlMGMw
CwYJYIZIAWUDBAIBBCAyU450hb03rkVPHw0rl1XXWLkfbo46evOXoPQAYFxv+AQg
zBHIdAoFCexNoUzliG5yNkwPY7YO1jR/E8Fu5yW3ZqICEBI0EjQSNBI0EjQSNBI0
EjQwZTBjMAsGCWCGSAFlAwQCAQQgMlOOdIW9N65FTx8NK5dV11i5H26OOnrzl6D0
AGBcb/gEIMwRyHQKBQnsTaFM5YhucjZMD2O2DtY0fxPBbuclt2aiAhA0VjRWNFY0
VjRWNFY0VjRWMGUwYzALBglghkgBZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9u
jjp685eg9ABgXG/4BCDMEch0CgUJ7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQ
VnhWeFZ4VnhWeFZ4VnhWeDBlMGMwCwYJYIZIAWUDBAIBBCAzMzMzMzMzMzMzMzMz
MzMzMzMzMzMzMzMzMzMzMzMzMwQgRERERERERERERERERERERERERERERERERERE
REREREQCECIzIjMiMyIzIjMiMyIzIjOigbEwga4wGgYJKwYBBQUHMAEEBA0wCwYJ
KwYBBQUHMAEBMF8GCSsGAQUFBzABCARSMFAwBzAFBgMrZXAwITAKBggqhkjOPQQD
AjATBgcqhkjOPQIBBggqhkjOPQMBBzAiMAoGCCqGSM49BAMCMBQGByqGSM49AgEG
CSskAwMCCAEBBzAvBgkrBgEFBQcwAQIEIgQgERERERERERERERERERERERERERER
ERERERERERERERGgggLeMIIC2jAFBgMrZXADQQBzFoipqmC9YnOOB8B1uufNfyT+
tHtAV9uJqk8v94w7gZonrJYPFh5w7+Jll2U2RimuVndi0Lw8QL/fxy4HQ9kLoIIC
jDCCAogwggE0MIHnoAMCAQICAhI2MAUGAytlcDAaMRgwFgYDVQQDDA90ZXN0IGNy
bG9jc3AtY2EwHhcNMjUwMTAyMDAwMDAwWhcNMjYwMTAyMDAwMDAwWjAZMRcwFQYD
VQQDDA5vY3NwLXJlcXVlc3RvcjAqMAUGAytlcAMhAARTCxdk7dS04zq0SvD4OJYc
AHF210tqNUbst/1XMg3To1IwUDAdBgNVHQ4EFgQUsTbUWYobG2qG2mUQrqVk2BKX
5PkwDgYDVR0PAQH/BAQDAgeAMB8GA1UdIwQYMBaAFNl9d+Y0wvcAMAylj8h3NlsV
UAeiMAUGAytlcANBAJj5kiFekcWb6v8et+o+/Suqfh29AdErA3eBmFnJZ5A/+c/q
9jFbvdahCBJJteLJhUIc0BJ0GlmWOBLI0no1fQIwggFMMIH/oAMCAQICAQEwBQYD
K2VwMB4xHDAaBgNVBAMME3Rlc3QgY3Jsb2NzcC1yb290Y2EwHhcNMjUwMTAxMDAw
MDAwWhcNMjYxMjMxMjM1OTU5WjAaMRgwFgYDVQQDDA90ZXN0IGNybG9jc3AtY2Ew
KjAFBgMrZXADIQBe+KNVoAGnxQ0jSUcBIIExpLsquSDUC/sO4farKP90AKNmMGQw
HQYDVR0OBBYEFNl9d+Y0wvcAMAylj8h3NlsVUAeiMA4GA1UdDwEB/wQEAwIBBjAS
BgNVHRMBAf8ECDAGAQH/AgEBMB8GA1UdIwQYMBaAFJEjnPr554Nssp9R4TGR2xDT
rhaTMAUGAytlcANBANZeAdfL+kF/sXuZ95ftaSevVi/2Po01s+On04FgzGRnQBBN
jzkYl92rEZjz0FomGSBDYqb4PDOIIRs2vFY9QQI=
-----END OCSP REQUEST-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-certchain/x509ocspreq.txt)
~~~~~
OCSP Request:
  Version: v1 (0)
  Requestor Name: Directory Name: CN=ocsp-requestor
  Request List:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33
      Issuer Key Hash:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44
      Serial Number:
        22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
  Request Extensions:
    X509v3 pkix-ocsp-response:
      30:0b:06:09:2b:06:01:05:05:07:30:01:01
    X509v3 pkix-ocsp-prefSigAlgs:
      30:50:30:07:30:05:06:03:2b:65:70:30:21:30:0a:06:08:2a:
      86:48:ce:3d:04:03:02:30:13:06:07:2a:86:48:ce:3d:02:01:
      06:08:2a:86:48:ce:3d:03:01:07:30:22:30:0a:06:08:2a:86:
      48:ce:3d:04:03:02:30:14:06:07:2a:86:48:ce:3d:02:01:06:
      09:2b:24:03:03:02:08:01:01:07
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Signature Algorithm: ED25519
  Signature Value:
    73:16:88:a9:aa:60:bd:62:73:8e:07:c0:75:ba:e7:cd:7f:24:
    fe:b4:7b:40:57:db:89:aa:4f:2f:f7:8c:3b:81:9a:27:ac:96:
    0f:16:1e:70:ef:e2:65:97:65:36:46:29:ae:56:77:62:d0:bc:
    3c:40:bf:df:c7:2e:07:43:d9:0b
  Certificates:
    Certificate 1:
      30:82:01:34:30:81:e7:a0:03:02:01:02:02:02:12:36:30:05:
      06:03:2b:65:70:30:1a:31:18:30:16:06:03:55:04:03:0c:0f:
      74:65:73:74:20:63:72:6c:6f:63:73:70:2d:63:61:30:1e:17:
      0d:32:35:30:31:30:32:30:30:30:30:30:30:5a:17:0d:32:36:
      30:31:30:32:30:30:30:30:30:30:5a:30:19:31:17:30:15:06:
      03:55:04:03:0c:0e:6f:63:73:70:2d:72:65:71:75:65:73:74:
      6f:72:30:2a:30:05:06:03:2b:65:70:03:21:00:04:53:0b:17:
      64:ed:d4:b4:e3:3a:b4:4a:f0:f8:38:96:1c:00:71:76:d7:4b:
      6a:35:46:ec:b7:fd:57:32:0d:d3:a3:52:30:50:30:1d:06:03:
      55:1d:0e:04:16:04:14:b1:36:d4:59:8a:1b:1b:6a:86:da:65:
      10:ae:a5:64:d8:12:97:e4:f9:30:0e:06:03:55:1d:0f:01:01:
      ff:04:04:03:02:07:80:30:1f:06:03:55:1d:23:04:18:30:16:
      80:14:d9:7d:77:e6:34:c2:f7:00:30:0c:a5:8f:c8:77:36:5b:
      15:50:07:a2:30:05:06:03:2b:65:70:03:41:00:98:f9:92:21:
      5e:91:c5:9b:ea:ff:1e:b7:ea:3e:fd:2b:aa:7e:1d:bd:01:d1:
      2b:03:77:81:98:59:c9:67:90:3f:f9:cf:ea:f6:31:5b:bd:d6:
      a1:08:12:49:b5:e2:c9:85:42:1c:d0:12:74:1a:59:96:38:12:
      c8:d2:7a:35:7d:02
    Certificate 2:
      30:82:01:4c:30:81:ff:a0:03:02:01:02:02:01:01:30:05:06:
      03:2b:65:70:30:1e:31:1c:30:1a:06:03:55:04:03:0c:13:74:
      65:73:74:20:63:72:6c:6f:63:73:70:2d:72:6f:6f:74:63:61:
      30:1e:17:0d:32:35:30:31:30:31:30:30:30:30:30:30:5a:17:
      0d:32:36:31:32:33:31:32:33:35:39:35:39:5a:30:1a:31:18:
      30:16:06:03:55:04:03:0c:0f:74:65:73:74:20:63:72:6c:6f:
      63:73:70:2d:63:61:30:2a:30:05:06:03:2b:65:70:03:21:00:
      5e:f8:a3:55:a0:01:a7:c5:0d:23:49:47:01:20:81:31:a4:bb:
      2a:b9:20:d4:0b:fb:0e:e1:f6:ab:28:ff:74:00:a3:66:30:64:
      30:1d:06:03:55:1d:0e:04:16:04:14:d9:7d:77:e6:34:c2:f7:
      00:30:0c:a5:8f:c8:77:36:5b:15:50:07:a2:30:0e:06:03:55:
      1d:0f:01:01:ff:04:04:03:02:01:06:30:12:06:03:55:1d:13:
      01:01:ff:04:08:30:06:01:01:ff:02:01:01:30:1f:06:03:55:
      1d:23:04:18:30:16:80:14:91:23:9c:fa:f9:e7:83:6c:b2:9f:
      51:e1:31:91:db:10:d3:ae:16:93:30:05:06:03:2b:65:70:03:
      41:00:d6:5e:01:d7:cb:fa:41:7f:b1:7b:99:f7:97:ed:69:27:
      af:56:2f:f6:3e:8d:35:b3:e3:a7:d3:81:60:cc:64:67:40:10:
      4d:8f:39:18:97:dd:ab:11:98:f3:d0:5a:26:19:20:43:62:a6:
      f8:3c:33:88:21:1b:36:bc:56:3d:41:02
~~~~~

#### C509 OCSP Request

[comment]: <> (replace-size:ocspreq/signed-ocspreq-with-certchain/ocspreq.hex)
Plain Hex (651 bytes):

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-certchain/ocspreq.hex)
~~~~~
89010C2F582011111111111111111111111111111111111111111111111111111111
1111111184188181011882840CF6008201181886500ADD7E90492F2355877BC3DB7F
E81D0080865012341234123412341234123412341234805034563456345634563456
34563456345680505678567856785678567856785678567880502222222222222222
22222222222222228082502233223322332233223322332233223380501199CDFD23
AB4ADD8E0BE781A9A5C10782048258C38B024212360C6F746573742063726C6F6373
702D63611A6775D7001A69570A806E6F6373702D726571756573746F720C58200453
0B1764EDD4B4E33AB44AF0F838961C007176D74B6A3546ECB7FD57320DD3860154C5
CBA591EB10331085FD1CA6CB35B48A8CA26EB2210107540AC586DCD9A3D33D0544FF
821DC1556BA7E7E35D58401F44EB7AC9446DB316D2B60EA149C7CABDDA924112E2D1
2FB9A0345197186375AAF0CD4A1F052213DAC15121B57AC81925A5994ECBA62B3C88
41ECA82669DD0D58CA8B0241010C73746573742063726C6F6373702D726F6F746361
1A677485801A6B36EC7F6F746573742063726C6F6373702D63610C58205EF8A355A0
01A7C50D23494701208131A4BB2AB920D40BFB0EE1F6AB28FF74008801540AC586DC
D9A3D33D0544FF821DC1556BA7E7E35D21186023010754751723545622D4FC0C86E1
F53578993F9965357858404DD5D4AD3B4BF601D737AEE348A428999A8FF59DFDE583
8323E94FFEF40846D70C0D93A6A8883E8CF48B8F71CEF874985D2BEBBA073F3D6640
9EBC3EC36BB809584032E88B8F18AC8221C70FCC0738995B60F040627E95EC273B21
92503BC16A4D96D8139D15E6788112635C8516438C87B5413F687EF4F0DC7F472E60
B18F5EFA03
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-certchain/ocspreq.txt)
~~~~~
C509BasicOCSPRequest
  Type: BasicOCSPRequest (1)
  Signature Algorithm: Ed25519 (12)
  Hash Algorithm: SHA256 (-16)
  Nonce
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
    11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Extensions
    AcceptOCSPResponseTypes (129)
      C509BasicOCSPResponse (1)
    preferredSignatureAlgorithms (130)
        Preferred Signature Algorithm:
          Signature Algorithm: Ed25519 (12)
        Preferred Signature Algorithm:
          Signature Algorithm: ecdsa-with-sha256 (0)
          Public Key Algorithms:
            EC public key on curve secp256r1 (1)
            EC public key on curve brainpoolp256r1 (24)
  Requests
    OcspPerIssuerRequest
      issuerCertHash
        0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
          Extensions: <empty>
        SingleCertRequest
          SerialNumber:
            56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
          Extensions: <empty>
    OcspPerIssuerRequest
      issuerCertHash
        22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
      extensions: <empty>
      singleRequests
        SingleCertRequest
          SerialNumber:
            22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
          Extensions: <empty>
  RequestorCertHash
    11:99:cd:fd:23:ab:4a:dd:8e:0b:e7:81:a9:a5:c1:07
  Requestor Certs
    Type: C509
    Chain
      C509Certificate
        8b:02:42:12:36:0c:6f:74:65:73:74:20:63:72:6c:6f:
        63:73:70:2d:63:61:1a:67:75:d7:00:1a:69:57:0a:80:
        6e:6f:63:73:70:2d:72:65:71:75:65:73:74:6f:72:0c:
        58:20:04:53:0b:17:64:ed:d4:b4:e3:3a:b4:4a:f0:f8:
        38:96:1c:00:71:76:d7:4b:6a:35:46:ec:b7:fd:57:32:
        0d:d3:86:01:54:c5:cb:a5:91:eb:10:33:10:85:fd:1c:
        a6:cb:35:b4:8a:8c:a2:6e:b2:21:01:07:54:0a:c5:86:
        dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:
        5d:58:40:1f:44:eb:7a:c9:44:6d:b3:16:d2:b6:0e:a1:
        49:c7:ca:bd:da:92:41:12:e2:d1:2f:b9:a0:34:51:97:
        18:63:75:aa:f0:cd:4a:1f:05:22:13:da:c1:51:21:b5:
        7a:c8:19:25:a5:99:4e:cb:a6:2b:3c:88:41:ec:a8:26:
        69:dd:0d
      C509Certificate
        8b:02:41:01:0c:73:74:65:73:74:20:63:72:6c:6f:63:
        73:70:2d:72:6f:6f:74:63:61:1a:67:74:85:80:1a:6b:
        36:ec:7f:6f:74:65:73:74:20:63:72:6c:6f:63:73:70:
        2d:63:61:0c:58:20:5e:f8:a3:55:a0:01:a7:c5:0d:23:
        49:47:01:20:81:31:a4:bb:2a:b9:20:d4:0b:fb:0e:e1:
        f6:ab:28:ff:74:00:88:01:54:0a:c5:86:dc:d9:a3:d3:
        3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:5d:21:18:60:
        23:01:07:54:75:17:23:54:56:22:d4:fc:0c:86:e1:f5:
        35:78:99:3f:99:65:35:78:58:40:4d:d5:d4:ad:3b:4b:
        f6:01:d7:37:ae:e3:48:a4:28:99:9a:8f:f5:9d:fd:e5:
        83:83:23:e9:4f:fe:f4:08:46:d7:0c:0d:93:a6:a8:88:
        3e:8c:f4:8b:8f:71:ce:f8:74:98:5d:2b:eb:ba:07:3f:
        3d:66:40:9e:bc:3e:c3:6b:b8:09
  signatureValue
    32:e8:8b:8f:18:ac:82:21:c7:0f:cc:07:38:99:5b:60:
    f0:40:62:7e:95:ec:27:3b:21:92:50:3b:c1:6a:4d:96:
    d8:13:9d:15:e6:78:81:12:63:5c:85:16:43:8c:87:b5:
    41:3f:68:7e:f4:f0:dc:7f:47:2e:60:b1:8f:5e:fa:03
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspreq/signed-ocspreq-with-certchain/ocspreq.diag)
~~~~~
  0: 89             # C509OCSPRequest=array[9]
  1:   01             # [0]. ocspRequestType=BasicOCSPRequest (1)
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   2F             # [2]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [3]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   84             # [4]. extensions=array[4]
                        #---extension[0]---
 39:     18 81          # [0]. type=AcceptOCSPResponseTypes (129)
 41:     81             # [1]. value=array[1]
 42:       01             # [0]. C509BasicOCSPResponse (1)
                        #---extension[1]---
 43:     18 82          # [2]. type=preferredSignatureAlgorithms
                        #      (130)
 45:     84             # [3]. value=array[4]
                          #---preferredSignatureAlgorithms[0]---
 46:       0C             # [0]. sigIdentifier=Ed25519 (12)
 47:       F6             # [1]. pubKeyAlgIdentifiers=<null>
                          #---preferredSignatureAlgorithms[1]---
 48:       00             # [2]. sigIdentifier=ecdsa-with-sha256 (0)
 49:       82             # [3]. pubKeyAlgIdentifiers=array[2]
 50:         01             # [0]. pubKeyAlgIdentifier=EC public key
                            #      on curve secp256r1 (1)
 51:         18 18          # [1]. pubKeyAlgIdentifier=EC public key
                            #      on curve brainpoolp256r1 (24)
 53:   86             # [5]. requests=array[6]
                        #---PerIssuerRequests[0]---
 54:     50             # [0]. issuerCertHash=byte[16]
 55:       0ADD7E90492F2355877BC3DB7FE81D00
 71:     80             # [1]. extensions=array[0]
 72:     86             # [2]. singleRequests=array[6]
                          #---SingleCertRequests[0]---
 73:       50             # [0]. serialNumber=byte[16]
 74:         12341234123412341234123412341234
 90:       80             # [1]. extensions=array[0]
                          #---SingleCertRequests[1]---
 91:       50             # [2]. serialNumber=byte[16]
 92:         34563456345634563456345634563456
108:       80             # [3]. extensions=array[0]
                          #---SingleCertRequests[2]---
109:       50             # [4]. serialNumber=byte[16]
110:         56785678567856785678567856785678
126:       80             # [5]. extensions=array[0]
                        #---PerIssuerRequests[1]---
127:     50             # [3]. issuerCertHash=byte[16]
128:       22222222222222222222222222222222
144:     80             # [4]. extensions=array[0]
145:     82             # [5]. singleRequests=array[2]
                          #---SingleCertRequests[0]---
146:       50             # [0]. serialNumber=byte[16]
147:         22332233223322332233223322332233
163:       80             # [1]. extensions=array[0]
164:   50             # [6]. requestorCertHash=byte[16]
165:     1199CDFD23AB4ADD8E0BE781A9A5C107
181:   82             # [7]. requestorCerts=array[2]
182:     04             # Type=C509 (4)
183:     82             # Chain(COSE_C509)=array[2]
184:       58 C3          # [0]. C509CertData=byte[195]
186:         8B024212360C6F746573742063726C6F6373702D63611A6775D700
213:         1A69570A806E6F6373702D726571756573746F720C582004530B17
240:         64EDD4B4E33AB44AF0F838961C007176D74B6A3546ECB7FD57320D
267:         D3860154C5CBA591EB10331085FD1CA6CB35B48A8CA26EB2210107
294:         540AC586DCD9A3D33D0544FF821DC1556BA7E7E35D58401F44EB7A
321:         C9446DB316D2B60EA149C7CABDDA924112E2D12FB9A03451971863
348:         75AAF0CD4A1F052213DAC15121B57AC81925A5994ECBA62B3C8841
375:         ECA82669DD0D
381:       58 CA          # [1]. C509CertData=byte[202]
383:         8B0241010C73746573742063726C6F6373702D726F6F7463611A67
410:         7485801A6B36EC7F6F746573742063726C6F6373702D63610C5820
437:         5EF8A355A001A7C50D23494701208131A4BB2AB920D40BFB0EE1F6
464:         AB28FF74008801540AC586DCD9A3D33D0544FF821DC1556BA7E7E3
491:         5D21186023010754751723545622D4FC0C86E1F53578993F996535
518:         7858404DD5D4AD3B4BF601D737AEE348A428999A8FF59DFDE58383
545:         23E94FFEF40846D70C0D93A6A8883E8CF48B8F71CEF874985D2BEB
572:         BA073F3D66409EBC3EC36BB809
585:   58 40          # [8]. signatureValue=byte[64]
587:     32E88B8F18AC8221C70FCC0738995B60F040627E95EC273B2192503BC1
616:     6A4D96D8139D15E6788112635C8516438C87B5413F687EF4F0DC7F472E
645:     60B18F5EFA03
~~~~~

## OCSP Response Examples

### Error OCSP Response Example {#exam-error-ocsp-resp}

[comment]: <> (replace-reduction:ocspresp/error-ocspresp/ocspresp.hex % ocspresp/error-ocspresp/x509ocspresp.pem)
- Size reduction: 40%
- Error Response (`C509ErrorOCSPResponse`)

#### X.509 OCSP Response

[comment]: <> (replace-size:ocspresp/error-ocspresp/x509ocspresp.pem)
PEM content (5 bytes):

[comment]: <> (replace-data:ocspresp/error-ocspresp/x509ocspresp.pem)
~~~~~
-----BEGIN OCSP RESPONSE-----
MAMKAQY=
-----END OCSP RESPONSE-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:ocspresp/error-ocspresp/x509ocspresp.txt)
~~~~~
OCSP Response:
  Response Status: unauthorized (6)
~~~~~

#### C509 OCSP Response

[comment]: <> (replace-size:ocspresp/error-ocspresp/ocspresp.hex)
Plain Hex (3 bytes):

[comment]: <> (replace-data:ocspresp/error-ocspresp/ocspresp.hex)
~~~~~
820006
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspresp/error-ocspresp/ocspresp.txt)
~~~~~
C509ErrorResponse
  Type:   C509ErrorOCSPResponse (0)
  Status: unauthorized (6)
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspresp/error-ocspresp/ocspresp.diag)
~~~~~
0: 82             # C509OCSPResponse=array[2]
1:   00             # [0]. ocspResponseType=C509ErrorOCSPResponse
                    #      (0)
2:   06             # [1]. responseStatus=unauthorized (6)
~~~~~

### Simple OCSP Response Example {#exam-simple-ocsp-resp}

[comment]: <> (replace-reduction:ocspresp/simple-ocspresp/ocspresp.hex % ocspresp/simple-ocspresp/x509ocspresp.pem)
- Size reduction: 52%
- Verifiable with certificate in {{ocsp-responder-cert}}
- Simple OCSP Response (`C509SimpleOCSPResponse`) without responder's certificate
- Note that the X.509 OCSP Response and the C509 OCSP Response are not convertible.

#### X.509 OCSP Response

[comment]: <> (replace-size:ocspresp/simple-ocspresp/x509ocspresp.pem)
PEM content (350 bytes):

[comment]: <> (replace-data:ocspresp/simple-ocspresp/x509ocspresp.pem)
~~~~~
-----BEGIN OCSP RESPONSE-----
MIIBWgoBAKCCAVMwggFPBgkrBgEFBQcwAQEEggFAMIIBPDCB76IWBBTq5ZqK6ar0
EEsV5Q6O4BcVF3QYrxgPMjAyNTAzMDMwMDAwMDBaMIGOMIGLMGMwCwYJYIZIAWUD
BAIBBCAyU450hb03rkVPHw0rl1XXWLkfbo46evOXoPQAYFxv+AQgzBHIdAoFCexN
oUzliG5yNkwPY7YO1jR/E8Fu5yW3ZqICEBI0EjQSNBI0EjQSNBI0EjSAABgPMjAy
NTAzMDIxNjAwMDBaoBEYDzIwMjUwMzAzMDcwMDAwWqEzMDEwLwYJKwYBBQUHMAEC
BCIEIBERERERERERERERERERERERERERERERERERERERERERMAUGAytlcANBAODQ
ZzP1vXROPTp/QYga51evu80Im2q94vHDEqTc0wKMOtkn7T9VB4YsE9nBSiQ6Yh2/
qwzkG822o+xFZ2e9ig0=
-----END OCSP RESPONSE-----
~~~~~

Textual Representation:

[comment]: <> (replace-data:ocspresp/simple-ocspresp/x509ocspresp.txt)
~~~~~
OCSP Response:
  Response Status: successful (0)
  Response Type: pkix-ocsp-basic
  Version: v1 (0)
  Responder Id (KeyHash):
    ea:e5:9a:8a:e9:aa:f4:10:4b:15:e5:0e:8e:e0:17:15:17:74:18:af
  Produced At: 2025-03-03T00:00:00Z
  Responses:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
      Cert Status: good
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
  Response Extensions:
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
  Signature Algorithm: ED25519
  Signature Value:
    e0:d0:67:33:f5:bd:74:4e:3d:3a:7f:41:88:1a:e7:57:af:bb:
    cd:08:9b:6a:bd:e2:f1:c3:12:a4:dc:d3:02:8c:3a:d9:27:ed:
    3f:55:07:86:2c:13:d9:c1:4a:24:3a:62:1d:bf:ab:0c:e4:1b:
    cd:b6:a3:ec:45:67:67:bd:8a:0d
  Certificates: <none>
~~~~~

#### C509 OCSP Response

[comment]: <> (replace-size:ocspresp/simple-ocspresp/ocspresp.hex)
Plain Hex (169 bytes):

[comment]: <> (replace-data:ocspresp/simple-ocspresp/ocspresp.hex)
~~~~~
8E020C2F582011111111111111111111111111111111111111111111111111111111
1111111150AB2302A2C45A3E3B2AD2EC985FD680D3500ADD7E90492F2355877BC3DB
7FE81D005012341234123412341234123412341234001A67C4F10039707F19627080
F6584059091795D78EA23FA1F52D03CAAB732B39B4B13D55FCCE136AFD08F05C9CF8
5D9DAE5C58973C0C5ACB26FC22CA0D5D359BBD67148892E28F1DB73EC398A7A10E
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspresp/simple-ocspresp/ocspresp.txt)
~~~~~
C509SimpleOCSPResponse
  TBSSimpleOCSPResponse
    Type: C509SimpleOCSPResponse (2)
    Signature Algorithm: Ed25519 (12)
    Hash Algorithm: SHA256 (-16)
    Nonce
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
    ResponderCertHash
      ab:23:02:a2:c4:5a:3e:3b:2a:d2:ec:98:5f:d6:80:d3
    IssuerCertHash
      0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
    SerialNumber
      12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
    Cert Status: good
    ProducedAt: 2025-03-03T00:00:00Z
    This Update: -28800, 2025-03-02T16:00:00Z
    Next Update: 25200, 2025-03-03T07:00:00Z
    Extensions: <empty>
    Responder Certs: null
  Signature Value
    59:09:17:95:d7:8e:a2:3f:a1:f5:2d:03:ca:ab:73:2b:
    39:b4:b1:3d:55:fc:ce:13:6a:fd:08:f0:5c:9c:f8:5d:
    9d:ae:5c:58:97:3c:0c:5a:cb:26:fc:22:ca:0d:5d:35:
    9b:bd:67:14:88:92:e2:8f:1d:b7:3e:c3:98:a7:a1:0e
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspresp/simple-ocspresp/ocspresp.diag)
~~~~~
  0: 8E             # C509OCSPResponse=array[14]
  1:   02             # [0]. ocspResponseType=C509SimpleOCSPResponse
                      #      (2)
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   2F             # [2]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [3]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   50             # [4]. responderCertHash=byte[16]
 39:     AB2302A2C45A3E3B2AD2EC985FD680D3
 55:   50             # [5]. issuerCertHash=byte[16]
 56:     0ADD7E90492F2355877BC3DB7FE81D00
 72:   50             # [6]. serialNumber=byte[16]
 73:     12341234123412341234123412341234
 89:   00             # [7]. certStatus=good (0)
 90:   1A 67C4F100    # [8]. producedAt=1740960000:
                      #      2025-03-03T00:00:00Z
 95:   39 707F        # [9]. thisUpdate=-28800: 2025-03-02T16:00:00Z
 98:   19 6270        # [10]. nextUpdate=25200: 2025-03-03T07:00:00Z
101:   80             # [11]. extensions=array[0]
102:   F6             # [12]. responderCerts=<null>
103:   58 40          # [13]. signatureValue=byte[64]
105:     59091795D78EA23FA1F52D03CAAB732B39B4B13D55FCCE136AFD08F05C
134:     9CF85D9DAE5C58973C0C5ACB26FC22CA0D5D359BBD67148892E28F1DB7
163:     3EC398A7A10E
~~~~~


### Basic OCSP Response Example Without Responder's Certificate {#exam-basic-ocsp-resp}

[comment]: <> (replace-reduction:ocspresp/basic-ocspresp/ocspresp.hex % ocspresp/basic-ocspresp/x509ocspresp.pem)
- Size reduction: 67%
- Verifiable with certificate in {{ocsp-responder-cert}}
- Basic OCSP Response (`C509BasicOCSPResponse`) without responder's certificate
- Note that the X.509 OCSP Response and the C509 OCSP Response are not convertible.

#### X.509 OCSP Response

[comment]: <> (replace-size:ocspresp/basic-ocspresp/x509ocspresp.pem)
PEM content (839 bytes):

[comment]: <> (replace-data:ocspresp/basic-ocspresp/x509ocspresp.pem)
~~~~~
-----BEGIN OCSP RESPONSE-----
MIIDQwoBAKCCAzwwggM4BgkrBgEFBQcwAQEEggMpMIIDJTCCAteiFgQU6uWaiumq
9BBLFeUOjuAXFRd0GK8YDzIwMjUwMzAzMDAwMDAwWjCCAmQwgYswYzALBglghkgB
ZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9ujjp685eg9ABgXG/4BCDMEch0CgUJ
7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQEjQSNBI0EjQSNBI0EjQSNIAAGA8y
MDI1MDMwMjE2MDAwMFqgERgPMjAyNTAzMDMwNzAwMDBaMIGhMGMwCwYJYIZIAWUD
BAIBBCAyU450hb03rkVPHw0rl1XXWLkfbo46evOXoPQAYFxv+AQgzBHIdAoFCexN
oUzliG5yNkwPY7YO1jR/E8Fu5yW3ZqICEDRWNFY0VjRWNFY0VjRWNFahFhgPMTk3
MDAxMDEwMDAwMDBaoAMKAQYYDzIwMjUwMzAyMTYwMDAwWqARGA8yMDI1MDMwMzA3
MDAwMFowgaEwYzALBglghkgBZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9ujjp6
85eg9ABgXG/4BCDMEch0CgUJ7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQVnhW
eFZ4VnhWeFZ4VnhWeKEWGA8yMDI1MDMwMTE2MDAwMFqgAwoBBBgPMjAyNTAzMDIx
NjAwMDBaoBEYDzIwMjUwMzAzMDcwMDAwWjCBizBjMAsGCWCGSAFlAwQCAQQgMzMz
MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMEIERERERERERERERERERERERE
REREREREREREREREREREAhAiMyIzIjMiMyIzIjMiMyIzggAYDzIwMjUwMzAyMTYw
MDAwWqARGA8yMDI1MDMwMzA3MDAwMFqhRDBCMC8GCSsGAQUFBzABAgQiBCARERER
ERERERERERERERERERERERERERERERERERERETAPBgkrBgEFBQcwAQkEAgUAMAUG
AytlcANBAA1Zm6ZAb7HE0iRV5A0fOlG+qbNhfAYboRX/sCq3s9V9CJ/IiSzWVBGT
VrCMyh22yUzKnye45cvOcFImWkdJqwc=
-----END OCSP RESPONSE-----
~~~~~

[comment]: <> (replace-data:ocspresp/basic-ocspresp/x509ocspresp.txt)
~~~~~
OCSP Response:
  Response Status: successful (0)
  Response Type: pkix-ocsp-basic
  Version: v1 (0)
  Responder Id (KeyHash):
    ea:e5:9a:8a:e9:aa:f4:10:4b:15:e5:0e:8e:e0:17:15:17:74:18:af
  Produced At: 2025-03-03T00:00:00Z
  Responses:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
      Cert Status: good
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
      Cert Status: revoked
        Revocation Time: 1970-01-01T00:00:00Z
        Revocation Reason: certificateHold (6)
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
      Cert Status: revoked
        Revocation Time: 2025-03-01T16:00:00Z
        Revocation Reason: superseded (4)
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33
      Issuer Key Hash:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44
      Serial Number:
        22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
      Cert Status: unknown
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
  Response Extensions:
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
    X509v3 pkix-ocsp-extendedRevoke:
      NULL
  Signature Algorithm: ED25519
  Signature Value:
    0d:59:9b:a6:40:6f:b1:c4:d2:24:55:e4:0d:1f:3a:51:be:a9:
    b3:61:7c:06:1b:a1:15:ff:b0:2a:b7:b3:d5:7d:08:9f:c8:89:
    2c:d6:54:11:93:56:b0:8c:ca:1d:b6:c9:4c:ca:9f:27:b8:e5:
    cb:ce:70:52:26:5a:47:49:ab:07
  Certificates: <none>
~~~~~

#### C509 OCSP Response

[comment]: <> (replace-size:ocspresp/basic-ocspresp/ocspresp.hex)
Plain Hex (273 bytes):

[comment]: <> (replace-data:ocspresp/basic-ocspresp/ocspresp.hex)
~~~~~
8A010C2F582011111111111111111111111111111111111111111111111111111111
1111111150AB2302A2C45A3E3B2AD2EC985FD680D31A67C4F1008086500ADD7E9049
2F2355877BC3DB7FE81D00808F50123412341234123412341234123412340039707F
1962708050345634563456345634563456345634560139707F196270805056785678
567856785678567856785678821A67C32F000439707F196270805022222222222222
222222222222222222808550223322332233223322332233223322330239707F1962
7080F65840C9FD549CF8A9B7A79E1E7A0C28B1C61E65DCE2D312F41037DF34D372BF
92E69BEE7B2E23ECFA8A5C2342B9907ECE3B38A6EE1E1F474CD2E6419DBB5DB738B1
06
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspresp/basic-ocspresp/ocspresp.txt)
~~~~~
C509BasicOCSPResponse
  TBSBasicOCSPResponse
    Type: C509BasicOCSPResponse (1)
    Signature Algorithm: Ed25519 (12)
    Hash Algorithm: SHA256 (-16)
    Nonce
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
    ResponderCertHash
      ab:23:02:a2:c4:5a:3e:3b:2a:d2:ec:98:5f:d6:80:d3
    ProducedAt: 2025-03-03T00:00:00Z
    Extensions: <empty>
    Responses
      OcspPerIssuerResponse
        IssuerCertHash
          0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
        Extensions: <empty>
        SingleResponses
          SingleCertResponse
            SerialNumber:
              12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
            Cert Status: good
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
          SingleCertResponse
            SerialNumber:
              34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
            Cert Status: not-issued
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
          SingleCertResponse
            SerialNumber:
              56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
            Cert Status: revoked (superseded)
              Revoked at 2025-03-01T16:00:00Z
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
      OcspPerIssuerResponse
        IssuerCertHash
          22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
        Extensions: <empty>
        SingleResponses
          SingleCertResponse
            SerialNumber:
              22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
            Cert Status: unknown
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
    Responder Certs: null
  Signature Value
    c9:fd:54:9c:f8:a9:b7:a7:9e:1e:7a:0c:28:b1:c6:1e:
    65:dc:e2:d3:12:f4:10:37:df:34:d3:72:bf:92:e6:9b:
    ee:7b:2e:23:ec:fa:8a:5c:23:42:b9:90:7e:ce:3b:38:
    a6:ee:1e:1f:47:4c:d2:e6:41:9d:bb:5d:b7:38:b1:06
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspresp/basic-ocspresp/ocspresp.diag)
~~~~~
  0: 8A             # C509OCSPResponse=array[10]
  1:   01             # [0]. ocspResponseType=C509BasicOCSPResponse
                      #      (1)
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   2F             # [2]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [3]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   50             # [4]. responderCertHash=byte[16]
 39:     AB2302A2C45A3E3B2AD2EC985FD680D3
 55:   1A 67C4F100    # [5]. producedAt=1740960000:
                      #      2025-03-03T00:00:00Z
 60:   80             # [6]. extensions=array[0]
 61:   86             # [7]. responses=array[6]
                        #---PerIssuerResponses[0]---
 62:     50             # [0]. issuerCertHash=byte[16]
 63:       0ADD7E90492F2355877BC3DB7FE81D00
 79:     80             # [1]. extensions=array[0]
 80:     8F             # [2]. singleResponses=array[15]
                          #---SingleCertResponses[0]---
 81:       50             # [0]. serialNumber=byte[16]
 82:         12341234123412341234123412341234
 98:       00             # [1]. certStatus=good (0)
 99:       39 707F        # [2]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
102:       19 6270        # [3]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
105:       80             # [4]. extensions=array[0]
                          #---SingleCertResponses[1]---
106:       50             # [5]. serialNumber=byte[16]
107:         34563456345634563456345634563456
123:       01             # [6]. certStatus=not-issued (1)
124:       39 707F        # [7]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
127:       19 6270        # [8]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
130:       80             # [9]. extensions=array[0]
                          #---SingleCertResponses[2]---
131:       50             # [10]. serialNumber=byte[16]
132:         56785678567856785678567856785678
148:       82             # [11]. certStatus=array[2]
149:         1A 67C32F00    # [0]. revocationTime=1740844800:
                            #      2025-03-01T16:00:00Z
154:         04             # [1]. revocationReason=superseded (4)
155:       39 707F        # [12]. thisUpdate=-28800:
                          #       2025-03-02T16:00:00Z
158:       19 6270        # [13]. nextUpdate=25200:
                          #       2025-03-03T07:00:00Z
161:       80             # [14]. extensions=array[0]
                        #---PerIssuerResponses[1]---
162:     50             # [3]. issuerCertHash=byte[16]
163:       22222222222222222222222222222222
179:     80             # [4]. extensions=array[0]
180:     85             # [5]. singleResponses=array[5]
                          #---SingleCertResponses[0]---
181:       50             # [0]. serialNumber=byte[16]
182:         22332233223322332233223322332233
198:       02             # [1]. certStatus=unknown (2)
199:       39 707F        # [2]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
202:       19 6270        # [3]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
205:       80             # [4]. extensions=array[0]
206:   F6             # [8]. responderCerts=<null>
207:   58 40          # [9]. signature value=byte[64]
209:     C9FD549CF8A9B7A79E1E7A0C28B1C61E65DCE2D312F41037DF34D372BF
238:     92E69BEE7B2E23ECFA8A5C2342B9907ECE3B38A6EE1E1F474CD2E6419D
267:     BB5DB738B106
~~~~~

### Basic OCSP Response Example With Responder's Certificate {#exam-basic-ocsp-resp-withcert}

[comment]: <> (replace-reduction:ocspresp/basic-ocspresp-with-cert/ocspresp.hex % ocspresp/basic-ocspresp-with-cert/x509ocspresp.pem)
- Size reduction: 60%
- Verifiable with certificate in {{ocsp-responder-cert}}
- Basic OCSP Response (`C509BasicOCSPResponse`) with embedded responder's certificate
- Note that the X.509 OCSP Response and the C509 OCSP Response are not convertible.

#### X.509 OCSP Response

[comment]: <> (replace-size:ocspresp/basic-ocspresp-with-cert/x509ocspresp.pem)
PEM content (1183 bytes):

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-cert/x509ocspresp.pem)
~~~~~
-----BEGIN OCSP RESPONSE-----
MIIEmwoBAKCCBJQwggSQBgkrBgEFBQcwAQEEggSBMIIEfTCCAteiFgQU6uWaiumq
9BBLFeUOjuAXFRd0GK8YDzIwMjUwMzAzMDAwMDAwWjCCAmQwgYswYzALBglghkgB
ZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9ujjp685eg9ABgXG/4BCDMEch0CgUJ
7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQEjQSNBI0EjQSNBI0EjQSNIAAGA8y
MDI1MDMwMjE2MDAwMFqgERgPMjAyNTAzMDMwNzAwMDBaMIGhMGMwCwYJYIZIAWUD
BAIBBCAyU450hb03rkVPHw0rl1XXWLkfbo46evOXoPQAYFxv+AQgzBHIdAoFCexN
oUzliG5yNkwPY7YO1jR/E8Fu5yW3ZqICEDRWNFY0VjRWNFY0VjRWNFahFhgPMTk3
MDAxMDEwMDAwMDBaoAMKAQYYDzIwMjUwMzAyMTYwMDAwWqARGA8yMDI1MDMwMzA3
MDAwMFowgaEwYzALBglghkgBZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9ujjp6
85eg9ABgXG/4BCDMEch0CgUJ7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQVnhW
eFZ4VnhWeFZ4VnhWeKEWGA8yMDI1MDMwMTE2MDAwMFqgAwoBBBgPMjAyNTAzMDIx
NjAwMDBaoBEYDzIwMjUwMzAzMDcwMDAwWjCBizBjMAsGCWCGSAFlAwQCAQQgMzMz
MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMEIERERERERERERERERERERERE
REREREREREREREREREREAhAiMyIzIjMiMyIzIjMiMyIzggAYDzIwMjUwMzAyMTYw
MDAwWqARGA8yMDI1MDMwMzA3MDAwMFqhRDBCMC8GCSsGAQUFBzABAgQiBCARERER
ERERERERERERERERERERERERERERERERERERETAPBgkrBgEFBQcwAQkEAgUAMAUG
AytlcANBAA1Zm6ZAb7HE0iRV5A0fOlG+qbNhfAYboRX/sCq3s9V9CJ/IiSzWVBGT
VrCMyh22yUzKnye45cvOcFImWkdJqwegggFUMIIBUDCCAUwwgf+gAwIBAgICEjUw
BQYDK2VwMBoxGDAWBgNVBAMMD3Rlc3QgY3Jsb2NzcC1jYTAeFw0yNTAxMDIwMDAw
MDBaFw0yNjAxMDIwMDAwMDBaMBkxFzAVBgNVBAMMDm9jc3AtcmVzcG9uZGVyMCow
BQYDK2VwAyEAgZR7vCSKrHlzghGo11v5LLd32ZQHPfI64GOA7yxXOXajajBoMB0G
A1UdDgQWBBTq5ZqK6ar0EEsV5Q6O4BcVF3QYrzAOBgNVHQ8BAf8EBAMCB4AwHwYD
VR0jBBgwFoAU2X135jTC9wAwDKWPyHc2WxVQB6IwFgYDVR0lAQH/BAwwCgYIKwYB
BQUHAwkwBQYDK2VwA0EAE6Mo4UW6t2eMBWxsYX3UvhUJnaoXUOH7fAspqSPXK/f3
h5+FSrkt0RCxXzct4Flmgi+HToCGEf1F3T0sXCiHCA==
-----END OCSP RESPONSE-----
~~~~~

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-cert/x509ocspresp.txt)
~~~~~
OCSP Response:
  Response Status: successful (0)
  Response Type: pkix-ocsp-basic
  Version: v1 (0)
  Responder Id (KeyHash):
    ea:e5:9a:8a:e9:aa:f4:10:4b:15:e5:0e:8e:e0:17:15:17:74:18:af
  Produced At: 2025-03-03T00:00:00Z
  Responses:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
      Cert Status: good
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
      Cert Status: revoked
        Revocation Time: 1970-01-01T00:00:00Z
        Revocation Reason: certificateHold (6)
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
      Cert Status: revoked
        Revocation Time: 2025-03-01T16:00:00Z
        Revocation Reason: superseded (4)
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33
      Issuer Key Hash:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44
      Serial Number:
        22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
      Cert Status: unknown
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
  Response Extensions:
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
    X509v3 pkix-ocsp-extendedRevoke:
      NULL
  Signature Algorithm: ED25519
  Signature Value:
    0d:59:9b:a6:40:6f:b1:c4:d2:24:55:e4:0d:1f:3a:51:be:a9:
    b3:61:7c:06:1b:a1:15:ff:b0:2a:b7:b3:d5:7d:08:9f:c8:89:
    2c:d6:54:11:93:56:b0:8c:ca:1d:b6:c9:4c:ca:9f:27:b8:e5:
    cb:ce:70:52:26:5a:47:49:ab:07
  Certificates:
    Certificate 1:
      30:82:01:4c:30:81:ff:a0:03:02:01:02:02:02:12:35:30:05:
      06:03:2b:65:70:30:1a:31:18:30:16:06:03:55:04:03:0c:0f:
      74:65:73:74:20:63:72:6c:6f:63:73:70:2d:63:61:30:1e:17:
      0d:32:35:30:31:30:32:30:30:30:30:30:30:5a:17:0d:32:36:
      30:31:30:32:30:30:30:30:30:30:5a:30:19:31:17:30:15:06:
      03:55:04:03:0c:0e:6f:63:73:70:2d:72:65:73:70:6f:6e:64:
      65:72:30:2a:30:05:06:03:2b:65:70:03:21:00:81:94:7b:bc:
      24:8a:ac:79:73:82:11:a8:d7:5b:f9:2c:b7:77:d9:94:07:3d:
      f2:3a:e0:63:80:ef:2c:57:39:76:a3:6a:30:68:30:1d:06:03:
      55:1d:0e:04:16:04:14:ea:e5:9a:8a:e9:aa:f4:10:4b:15:e5:
      0e:8e:e0:17:15:17:74:18:af:30:0e:06:03:55:1d:0f:01:01:
      ff:04:04:03:02:07:80:30:1f:06:03:55:1d:23:04:18:30:16:
      80:14:d9:7d:77:e6:34:c2:f7:00:30:0c:a5:8f:c8:77:36:5b:
      15:50:07:a2:30:16:06:03:55:1d:25:01:01:ff:04:0c:30:0a:
      06:08:2b:06:01:05:05:07:03:09:30:05:06:03:2b:65:70:03:
      41:00:13:a3:28:e1:45:ba:b7:67:8c:05:6c:6c:61:7d:d4:be:
      15:09:9d:aa:17:50:e1:fb:7c:0b:29:a9:23:d7:2b:f7:f7:87:
      9f:85:4a:b9:2d:d1:10:b1:5f:37:2d:e0:59:66:82:2f:87:4e:
      80:86:11:fd:45:dd:3d:2c:5c:28:87:08
~~~~~

#### C509 OCSP Response

[comment]: <> (replace-size:ocspresp/basic-ocspresp-with-cert/ocspresp.hex)
Plain Hex (473 bytes):

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-cert/ocspresp.hex)
~~~~~
8A010C2F582011111111111111111111111111111111111111111111111111111111
1111111150AB2302A2C45A3E3B2AD2EC985FD680D31A67C4F1008086500ADD7E9049
2F2355877BC3DB7FE81D00808F50123412341234123412341234123412340039707F
1962708050345634563456345634563456345634560139707F196270805056785678
567856785678567856785678821A67C32F000439707F196270805022222222222222
222222222222222222808550223322332233223322332233223322330239707F1962
7080820458C58B024212350C6F746573742063726C6F6373702D63611A6775D7001A
69570A806E6F6373702D726573706F6E6465720C582081947BBC248AAC79738211A8
D75BF92CB777D994073DF23AE06380EF2C573976880154A50FFCF44AF6195ACBE3B6
39C47B93183FD7372E210107540AC586DCD9A3D33D0544FF821DC1556BA7E7E35D27
0958409B7407F5733D741DF65297A5D42ADE6D84A25CA32D1B2126D427E68ABC9D8B
C7E49C3F99D2D40EE5EFFA3B82C2035194E927E9D175A3763E78BDCF173FAAE00B58
40C0A8BF4AD48896C63324E8559F1522FE25C7DA77320100EE405CCCC59EE3F4AF2A
7BE28DDFA34115A20A9E3318851E8BD8563D2622E7F58E1C4F0DBD693C6E03
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-cert/ocspresp.txt)
~~~~~
C509BasicOCSPResponse
  TBSBasicOCSPResponse
    Type: C509BasicOCSPResponse (1)
    Signature Algorithm: Ed25519 (12)
    Hash Algorithm: SHA256 (-16)
    Nonce
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
    ResponderCertHash
      ab:23:02:a2:c4:5a:3e:3b:2a:d2:ec:98:5f:d6:80:d3
    ProducedAt: 2025-03-03T00:00:00Z
    Extensions: <empty>
    Responses
      OcspPerIssuerResponse
        IssuerCertHash
          0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
        Extensions: <empty>
        SingleResponses
          SingleCertResponse
            SerialNumber:
              12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
            Cert Status: good
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
          SingleCertResponse
            SerialNumber:
              34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
            Cert Status: not-issued
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
          SingleCertResponse
            SerialNumber:
              56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
            Cert Status: revoked (superseded)
              Revoked at 2025-03-01T16:00:00Z
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
      OcspPerIssuerResponse
        IssuerCertHash
          22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
        Extensions: <empty>
        SingleResponses
          SingleCertResponse
            SerialNumber:
              22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
            Cert Status: unknown
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
    Responder Certs
      Type: C509
      Chain
        C509Certificate
          8b:02:42:12:35:0c:6f:74:65:73:74:20:63:72:6c:6f:
          63:73:70:2d:63:61:1a:67:75:d7:00:1a:69:57:0a:80:
          6e:6f:63:73:70:2d:72:65:73:70:6f:6e:64:65:72:0c:
          58:20:81:94:7b:bc:24:8a:ac:79:73:82:11:a8:d7:5b:
          f9:2c:b7:77:d9:94:07:3d:f2:3a:e0:63:80:ef:2c:57:
          39:76:88:01:54:a5:0f:fc:f4:4a:f6:19:5a:cb:e3:b6:
          39:c4:7b:93:18:3f:d7:37:2e:21:01:07:54:0a:c5:86:
          dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:
          5d:27:09:58:40:9b:74:07:f5:73:3d:74:1d:f6:52:97:
          a5:d4:2a:de:6d:84:a2:5c:a3:2d:1b:21:26:d4:27:e6:
          8a:bc:9d:8b:c7:e4:9c:3f:99:d2:d4:0e:e5:ef:fa:3b:
          82:c2:03:51:94:e9:27:e9:d1:75:a3:76:3e:78:bd:cf:
          17:3f:aa:e0:0b
  Signature Value
    c0:a8:bf:4a:d4:88:96:c6:33:24:e8:55:9f:15:22:fe:
    25:c7:da:77:32:01:00:ee:40:5c:cc:c5:9e:e3:f4:af:
    2a:7b:e2:8d:df:a3:41:15:a2:0a:9e:33:18:85:1e:8b:
    d8:56:3d:26:22:e7:f5:8e:1c:4f:0d:bd:69:3c:6e:03
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-cert/ocspresp.diag)
~~~~~
  0: 8A             # C509OCSPResponse=array[10]
  1:   01             # [0]. ocspResponseType=C509BasicOCSPResponse
                      #      (1)
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   2F             # [2]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [3]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   50             # [4]. responderCertHash=byte[16]
 39:     AB2302A2C45A3E3B2AD2EC985FD680D3
 55:   1A 67C4F100    # [5]. producedAt=1740960000:
                      #      2025-03-03T00:00:00Z
 60:   80             # [6]. extensions=array[0]
 61:   86             # [7]. responses=array[6]
                        #---PerIssuerResponses[0]---
 62:     50             # [0]. issuerCertHash=byte[16]
 63:       0ADD7E90492F2355877BC3DB7FE81D00
 79:     80             # [1]. extensions=array[0]
 80:     8F             # [2]. singleResponses=array[15]
                          #---SingleCertResponses[0]---
 81:       50             # [0]. serialNumber=byte[16]
 82:         12341234123412341234123412341234
 98:       00             # [1]. certStatus=good (0)
 99:       39 707F        # [2]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
102:       19 6270        # [3]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
105:       80             # [4]. extensions=array[0]
                          #---SingleCertResponses[1]---
106:       50             # [5]. serialNumber=byte[16]
107:         34563456345634563456345634563456
123:       01             # [6]. certStatus=not-issued (1)
124:       39 707F        # [7]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
127:       19 6270        # [8]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
130:       80             # [9]. extensions=array[0]
                          #---SingleCertResponses[2]---
131:       50             # [10]. serialNumber=byte[16]
132:         56785678567856785678567856785678
148:       82             # [11]. certStatus=array[2]
149:         1A 67C32F00    # [0]. revocationTime=1740844800:
                            #      2025-03-01T16:00:00Z
154:         04             # [1]. revocationReason=superseded (4)
155:       39 707F        # [12]. thisUpdate=-28800:
                          #       2025-03-02T16:00:00Z
158:       19 6270        # [13]. nextUpdate=25200:
                          #       2025-03-03T07:00:00Z
161:       80             # [14]. extensions=array[0]
                        #---PerIssuerResponses[1]---
162:     50             # [3]. issuerCertHash=byte[16]
163:       22222222222222222222222222222222
179:     80             # [4]. extensions=array[0]
180:     85             # [5]. singleResponses=array[5]
                          #---SingleCertResponses[0]---
181:       50             # [0]. serialNumber=byte[16]
182:         22332233223322332233223322332233
198:       02             # [1]. certStatus=unknown (2)
199:       39 707F        # [2]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
202:       19 6270        # [3]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
205:       80             # [4]. extensions=array[0]
206:   82             # [8]. responderCerts=array[2]
207:     04             # Type=C509 (4)
208:     58 C5          # Chain(COSE_C509)=byte[197]
210:       8B024212350C6F746573742063726C6F6373702D63611A6775D7001A
238:       69570A806E6F6373702D726573706F6E6465720C582081947BBC248A
266:       AC79738211A8D75BF92CB777D994073DF23AE06380EF2C5739768801
294:       54A50FFCF44AF6195ACBE3B639C47B93183FD7372E210107540AC586
322:       DCD9A3D33D0544FF821DC1556BA7E7E35D270958409B7407F5733D74
350:       1DF65297A5D42ADE6D84A25CA32D1B2126D427E68ABC9D8BC7E49C3F
378:       99D2D40EE5EFFA3B82C2035194E927E9D175A3763E78BDCF173FAAE0
406:       0B
407:   58 40          # [9]. signature value=byte[64]
409:     C0A8BF4AD48896C63324E8559F1522FE25C7DA77320100EE405CCCC59E
438:     E3F4AF2A7BE28DDFA34115A20A9E3318851E8BD8563D2622E7F58E1C4F
467:     0DBD693C6E03
~~~~~

### Basic OCSP Response Example With Responder's Certificate Chain {#exam-basic-ocsp-resp-withcertchain}

[comment]: <> (replace-reduction:ocspresp/basic-ocspresp-with-certchain/ocspresp.hex % ocspresp/basic-ocspresp-with-certchain/x509ocspresp.pem)
- Size reduction: 55%
- Verifiable with certificate in {{ocsp-responder-cert}}
- Basic OCSP Response (`C509BasicOCSPResponse`) with embedded responder's certificate chain (2 certificates)
- Note that the X.509 OCSP Response and the C509 OCSP Response are not convertible.

#### X.509 OCSP Response

[comment]: <> (replace-size:ocspresp/basic-ocspresp-with-certchain/x509ocspresp.pem)
PEM content (1519 bytes):

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-certchain/x509ocspresp.pem)
~~~~~
-----BEGIN OCSP RESPONSE-----
MIIF6woBAKCCBeQwggXgBgkrBgEFBQcwAQEEggXRMIIFzTCCAteiFgQU6uWaiumq
9BBLFeUOjuAXFRd0GK8YDzIwMjUwMzAzMDAwMDAwWjCCAmQwgYswYzALBglghkgB
ZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9ujjp685eg9ABgXG/4BCDMEch0CgUJ
7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQEjQSNBI0EjQSNBI0EjQSNIAAGA8y
MDI1MDMwMjE2MDAwMFqgERgPMjAyNTAzMDMwNzAwMDBaMIGhMGMwCwYJYIZIAWUD
BAIBBCAyU450hb03rkVPHw0rl1XXWLkfbo46evOXoPQAYFxv+AQgzBHIdAoFCexN
oUzliG5yNkwPY7YO1jR/E8Fu5yW3ZqICEDRWNFY0VjRWNFY0VjRWNFahFhgPMTk3
MDAxMDEwMDAwMDBaoAMKAQYYDzIwMjUwMzAyMTYwMDAwWqARGA8yMDI1MDMwMzA3
MDAwMFowgaEwYzALBglghkgBZQMEAgEEIDJTjnSFvTeuRU8fDSuXVddYuR9ujjp6
85eg9ABgXG/4BCDMEch0CgUJ7E2hTOWIbnI2TA9jtg7WNH8TwW7nJbdmogIQVnhW
eFZ4VnhWeFZ4VnhWeKEWGA8yMDI1MDMwMTE2MDAwMFqgAwoBBBgPMjAyNTAzMDIx
NjAwMDBaoBEYDzIwMjUwMzAzMDcwMDAwWjCBizBjMAsGCWCGSAFlAwQCAQQgMzMz
MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMEIERERERERERERERERERERERE
REREREREREREREREREREAhAiMyIzIjMiMyIzIjMiMyIzggAYDzIwMjUwMzAyMTYw
MDAwWqARGA8yMDI1MDMwMzA3MDAwMFqhRDBCMC8GCSsGAQUFBzABAgQiBCARERER
ERERERERERERERERERERERERERERERERERERETAPBgkrBgEFBQcwAQkEAgUAMAUG
AytlcANBAA1Zm6ZAb7HE0iRV5A0fOlG+qbNhfAYboRX/sCq3s9V9CJ/IiSzWVBGT
VrCMyh22yUzKnye45cvOcFImWkdJqwegggKkMIICoDCCAUwwgf+gAwIBAgICEjUw
BQYDK2VwMBoxGDAWBgNVBAMMD3Rlc3QgY3Jsb2NzcC1jYTAeFw0yNTAxMDIwMDAw
MDBaFw0yNjAxMDIwMDAwMDBaMBkxFzAVBgNVBAMMDm9jc3AtcmVzcG9uZGVyMCow
BQYDK2VwAyEAgZR7vCSKrHlzghGo11v5LLd32ZQHPfI64GOA7yxXOXajajBoMB0G
A1UdDgQWBBTq5ZqK6ar0EEsV5Q6O4BcVF3QYrzAOBgNVHQ8BAf8EBAMCB4AwHwYD
VR0jBBgwFoAU2X135jTC9wAwDKWPyHc2WxVQB6IwFgYDVR0lAQH/BAwwCgYIKwYB
BQUHAwkwBQYDK2VwA0EAE6Mo4UW6t2eMBWxsYX3UvhUJnaoXUOH7fAspqSPXK/f3
h5+FSrkt0RCxXzct4Flmgi+HToCGEf1F3T0sXCiHCDCCAUwwgf+gAwIBAgIBATAF
BgMrZXAwHjEcMBoGA1UEAwwTdGVzdCBjcmxvY3NwLXJvb3RjYTAeFw0yNTAxMDEw
MDAwMDBaFw0yNjEyMzEyMzU5NTlaMBoxGDAWBgNVBAMMD3Rlc3QgY3Jsb2NzcC1j
YTAqMAUGAytlcAMhAF74o1WgAafFDSNJRwEggTGkuyq5INQL+w7h9qso/3QAo2Yw
ZDAdBgNVHQ4EFgQU2X135jTC9wAwDKWPyHc2WxVQB6IwDgYDVR0PAQH/BAQDAgEG
MBIGA1UdEwEB/wQIMAYBAf8CAQEwHwYDVR0jBBgwFoAUkSOc+vnng2yyn1HhMZHb
ENOuFpMwBQYDK2VwA0EA1l4B18v6QX+xe5n3l+1pJ69WL/Y+jTWz46fTgWDMZGdA
EE2PORiX3asRmPPQWiYZIENipvg8M4ghGza8Vj1BAg==
-----END OCSP RESPONSE-----
~~~~~

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-certchain/x509ocspresp.txt)
~~~~~
OCSP Response:
  Response Status: successful (0)
  Response Type: pkix-ocsp-basic
  Version: v1 (0)
  Responder Id (KeyHash):
    ea:e5:9a:8a:e9:aa:f4:10:4b:15:e5:0e:8e:e0:17:15:17:74:18:af
  Produced At: 2025-03-03T00:00:00Z
  Responses:
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
      Cert Status: good
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
      Cert Status: revoked
        Revocation Time: 1970-01-01T00:00:00Z
        Revocation Reason: certificateHold (6)
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        32:53:8e:74:85:bd:37:ae:45:4f:1f:0d:2b:97:55:d7:58:b9:
        1f:6e:8e:3a:7a:f3:97:a0:f4:00:60:5c:6f:f8
      Issuer Key Hash:
        cc:11:c8:74:0a:05:09:ec:4d:a1:4c:e5:88:6e:72:36:4c:0f:
        63:b6:0e:d6:34:7f:13:c1:6e:e7:25:b7:66:a2
      Serial Number:
        56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
      Cert Status: revoked
        Revocation Time: 2025-03-01T16:00:00Z
        Revocation Reason: superseded (4)
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
    Certificate ID:
      Hash Algorithm: id-sha256
      Issuer Name Hash:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:33:
        33:33:33:33:33:33:33:33:33:33:33:33:33:33
      Issuer Key Hash:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:44:
        44:44:44:44:44:44:44:44:44:44:44:44:44:44
      Serial Number:
        22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
      Cert Status: unknown
      This Update: 2025-03-02T16:00:00Z
      Next Update: 2025-03-03T07:00:00Z
  Response Extensions:
    X509v3 pkix-ocsp-nonce:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11
    X509v3 pkix-ocsp-extendedRevoke:
      NULL
  Signature Algorithm: ED25519
  Signature Value:
    0d:59:9b:a6:40:6f:b1:c4:d2:24:55:e4:0d:1f:3a:51:be:a9:
    b3:61:7c:06:1b:a1:15:ff:b0:2a:b7:b3:d5:7d:08:9f:c8:89:
    2c:d6:54:11:93:56:b0:8c:ca:1d:b6:c9:4c:ca:9f:27:b8:e5:
    cb:ce:70:52:26:5a:47:49:ab:07
  Certificates:
    Certificate 1:
      30:82:01:4c:30:81:ff:a0:03:02:01:02:02:02:12:35:30:05:
      06:03:2b:65:70:30:1a:31:18:30:16:06:03:55:04:03:0c:0f:
      74:65:73:74:20:63:72:6c:6f:63:73:70:2d:63:61:30:1e:17:
      0d:32:35:30:31:30:32:30:30:30:30:30:30:5a:17:0d:32:36:
      30:31:30:32:30:30:30:30:30:30:5a:30:19:31:17:30:15:06:
      03:55:04:03:0c:0e:6f:63:73:70:2d:72:65:73:70:6f:6e:64:
      65:72:30:2a:30:05:06:03:2b:65:70:03:21:00:81:94:7b:bc:
      24:8a:ac:79:73:82:11:a8:d7:5b:f9:2c:b7:77:d9:94:07:3d:
      f2:3a:e0:63:80:ef:2c:57:39:76:a3:6a:30:68:30:1d:06:03:
      55:1d:0e:04:16:04:14:ea:e5:9a:8a:e9:aa:f4:10:4b:15:e5:
      0e:8e:e0:17:15:17:74:18:af:30:0e:06:03:55:1d:0f:01:01:
      ff:04:04:03:02:07:80:30:1f:06:03:55:1d:23:04:18:30:16:
      80:14:d9:7d:77:e6:34:c2:f7:00:30:0c:a5:8f:c8:77:36:5b:
      15:50:07:a2:30:16:06:03:55:1d:25:01:01:ff:04:0c:30:0a:
      06:08:2b:06:01:05:05:07:03:09:30:05:06:03:2b:65:70:03:
      41:00:13:a3:28:e1:45:ba:b7:67:8c:05:6c:6c:61:7d:d4:be:
      15:09:9d:aa:17:50:e1:fb:7c:0b:29:a9:23:d7:2b:f7:f7:87:
      9f:85:4a:b9:2d:d1:10:b1:5f:37:2d:e0:59:66:82:2f:87:4e:
      80:86:11:fd:45:dd:3d:2c:5c:28:87:08
    Certificate 2:
      30:82:01:4c:30:81:ff:a0:03:02:01:02:02:01:01:30:05:06:
      03:2b:65:70:30:1e:31:1c:30:1a:06:03:55:04:03:0c:13:74:
      65:73:74:20:63:72:6c:6f:63:73:70:2d:72:6f:6f:74:63:61:
      30:1e:17:0d:32:35:30:31:30:31:30:30:30:30:30:30:5a:17:
      0d:32:36:31:32:33:31:32:33:35:39:35:39:5a:30:1a:31:18:
      30:16:06:03:55:04:03:0c:0f:74:65:73:74:20:63:72:6c:6f:
      63:73:70:2d:63:61:30:2a:30:05:06:03:2b:65:70:03:21:00:
      5e:f8:a3:55:a0:01:a7:c5:0d:23:49:47:01:20:81:31:a4:bb:
      2a:b9:20:d4:0b:fb:0e:e1:f6:ab:28:ff:74:00:a3:66:30:64:
      30:1d:06:03:55:1d:0e:04:16:04:14:d9:7d:77:e6:34:c2:f7:
      00:30:0c:a5:8f:c8:77:36:5b:15:50:07:a2:30:0e:06:03:55:
      1d:0f:01:01:ff:04:04:03:02:01:06:30:12:06:03:55:1d:13:
      01:01:ff:04:08:30:06:01:01:ff:02:01:01:30:1f:06:03:55:
      1d:23:04:18:30:16:80:14:91:23:9c:fa:f9:e7:83:6c:b2:9f:
      51:e1:31:91:db:10:d3:ae:16:93:30:05:06:03:2b:65:70:03:
      41:00:d6:5e:01:d7:cb:fa:41:7f:b1:7b:99:f7:97:ed:69:27:
      af:56:2f:f6:3e:8d:35:b3:e3:a7:d3:81:60:cc:64:67:40:10:
      4d:8f:39:18:97:dd:ab:11:98:f3:d0:5a:26:19:20:43:62:a6:
      f8:3c:33:88:21:1b:36:bc:56:3d:41:02
~~~~~

#### C509 OCSP Response

[comment]: <> (replace-size:ocspresp/basic-ocspresp-with-certchain/ocspresp.hex)
Plain Hex (678 bytes):

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-certchain/ocspresp.hex)
~~~~~
8A010C2F582011111111111111111111111111111111111111111111111111111111
1111111150AB2302A2C45A3E3B2AD2EC985FD680D31A67C4F1008086500ADD7E9049
2F2355877BC3DB7FE81D00808F50123412341234123412341234123412340039707F
1962708050345634563456345634563456345634560139707F196270805056785678
567856785678567856785678821A67C32F000439707F196270805022222222222222
222222222222222222808550223322332233223322332233223322330239707F1962
708082048258C58B024212350C6F746573742063726C6F6373702D63611A6775D700
1A69570A806E6F6373702D726573706F6E6465720C582081947BBC248AAC79738211
A8D75BF92CB777D994073DF23AE06380EF2C573976880154A50FFCF44AF6195ACBE3
B639C47B93183FD7372E210107540AC586DCD9A3D33D0544FF821DC1556BA7E7E35D
270958409B7407F5733D741DF65297A5D42ADE6D84A25CA32D1B2126D427E68ABC9D
8BC7E49C3F99D2D40EE5EFFA3B82C2035194E927E9D175A3763E78BDCF173FAAE00B
58CA8B0241010C73746573742063726C6F6373702D726F6F7463611A677485801A6B
36EC7F6F746573742063726C6F6373702D63610C58205EF8A355A001A7C50D234947
01208131A4BB2AB920D40BFB0EE1F6AB28FF74008801540AC586DCD9A3D33D0544FF
821DC1556BA7E7E35D21186023010754751723545622D4FC0C86E1F53578993F9965
357858404DD5D4AD3B4BF601D737AEE348A428999A8FF59DFDE5838323E94FFEF408
46D70C0D93A6A8883E8CF48B8F71CEF874985D2BEBBA073F3D66409EBC3EC36BB809
5840229137624B9AC5AFD342D815E7BBC3A00C9A300214D9D9458E516DC297173773
BB9107D1D4E0034CFA9158CA484A3C28CD0426807D3B25261480746CBBB5320B
~~~~~

Textual Representation

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-certchain/ocspresp.txt)
~~~~~
C509BasicOCSPResponse
  TBSBasicOCSPResponse
    Type: C509BasicOCSPResponse (1)
    Signature Algorithm: Ed25519 (12)
    Hash Algorithm: SHA256 (-16)
    Nonce
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:
      11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11
    ResponderCertHash
      ab:23:02:a2:c4:5a:3e:3b:2a:d2:ec:98:5f:d6:80:d3
    ProducedAt: 2025-03-03T00:00:00Z
    Extensions: <empty>
    Responses
      OcspPerIssuerResponse
        IssuerCertHash
          0a:dd:7e:90:49:2f:23:55:87:7b:c3:db:7f:e8:1d:00
        Extensions: <empty>
        SingleResponses
          SingleCertResponse
            SerialNumber:
              12:34:12:34:12:34:12:34:12:34:12:34:12:34:12:34
            Cert Status: good
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
          SingleCertResponse
            SerialNumber:
              34:56:34:56:34:56:34:56:34:56:34:56:34:56:34:56
            Cert Status: not-issued
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
          SingleCertResponse
            SerialNumber:
              56:78:56:78:56:78:56:78:56:78:56:78:56:78:56:78
            Cert Status: revoked (superseded)
              Revoked at 2025-03-01T16:00:00Z
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
      OcspPerIssuerResponse
        IssuerCertHash
          22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22
        Extensions: <empty>
        SingleResponses
          SingleCertResponse
            SerialNumber:
              22:33:22:33:22:33:22:33:22:33:22:33:22:33:22:33
            Cert Status: unknown
            This Update: -28800, 2025-03-02T16:00:00Z
            Next Update: 25200, 2025-03-03T07:00:00Z
            Extensions: <empty>
    Responder Certs
      Type: C509
      Chain
        C509Certificate
          8b:02:42:12:35:0c:6f:74:65:73:74:20:63:72:6c:6f:
          63:73:70:2d:63:61:1a:67:75:d7:00:1a:69:57:0a:80:
          6e:6f:63:73:70:2d:72:65:73:70:6f:6e:64:65:72:0c:
          58:20:81:94:7b:bc:24:8a:ac:79:73:82:11:a8:d7:5b:
          f9:2c:b7:77:d9:94:07:3d:f2:3a:e0:63:80:ef:2c:57:
          39:76:88:01:54:a5:0f:fc:f4:4a:f6:19:5a:cb:e3:b6:
          39:c4:7b:93:18:3f:d7:37:2e:21:01:07:54:0a:c5:86:
          dc:d9:a3:d3:3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:
          5d:27:09:58:40:9b:74:07:f5:73:3d:74:1d:f6:52:97:
          a5:d4:2a:de:6d:84:a2:5c:a3:2d:1b:21:26:d4:27:e6:
          8a:bc:9d:8b:c7:e4:9c:3f:99:d2:d4:0e:e5:ef:fa:3b:
          82:c2:03:51:94:e9:27:e9:d1:75:a3:76:3e:78:bd:cf:
          17:3f:aa:e0:0b
        C509Certificate
          8b:02:41:01:0c:73:74:65:73:74:20:63:72:6c:6f:63:
          73:70:2d:72:6f:6f:74:63:61:1a:67:74:85:80:1a:6b:
          36:ec:7f:6f:74:65:73:74:20:63:72:6c:6f:63:73:70:
          2d:63:61:0c:58:20:5e:f8:a3:55:a0:01:a7:c5:0d:23:
          49:47:01:20:81:31:a4:bb:2a:b9:20:d4:0b:fb:0e:e1:
          f6:ab:28:ff:74:00:88:01:54:0a:c5:86:dc:d9:a3:d3:
          3d:05:44:ff:82:1d:c1:55:6b:a7:e7:e3:5d:21:18:60:
          23:01:07:54:75:17:23:54:56:22:d4:fc:0c:86:e1:f5:
          35:78:99:3f:99:65:35:78:58:40:4d:d5:d4:ad:3b:4b:
          f6:01:d7:37:ae:e3:48:a4:28:99:9a:8f:f5:9d:fd:e5:
          83:83:23:e9:4f:fe:f4:08:46:d7:0c:0d:93:a6:a8:88:
          3e:8c:f4:8b:8f:71:ce:f8:74:98:5d:2b:eb:ba:07:3f:
          3d:66:40:9e:bc:3e:c3:6b:b8:09
  Signature Value
    22:91:37:62:4b:9a:c5:af:d3:42:d8:15:e7:bb:c3:a0:
    0c:9a:30:02:14:d9:d9:45:8e:51:6d:c2:97:17:37:73:
    bb:91:07:d1:d4:e0:03:4c:fa:91:58:ca:48:4a:3c:28:
    cd:04:26:80:7d:3b:25:26:14:80:74:6c:bb:b5:32:0b
~~~~~

Annotated hex

[comment]: <> (replace-data:ocspresp/basic-ocspresp-with-certchain/ocspresp.diag)
~~~~~
  0: 8A             # C509OCSPResponse=array[10]
  1:   01             # [0]. ocspResponseType=C509BasicOCSPResponse
                      #      (1)
  2:   0C             # [1]. signatureAlgorithm=Ed25519 (12)
  3:   2F             # [2]. hashAlgorithm=SHA256 (-16)
  4:   58 20          # [3]. nonce=byte[32]
  6:     1111111111111111111111111111111111111111111111111111111111
 35:     111111
 38:   50             # [4]. responderCertHash=byte[16]
 39:     AB2302A2C45A3E3B2AD2EC985FD680D3
 55:   1A 67C4F100    # [5]. producedAt=1740960000:
                      #      2025-03-03T00:00:00Z
 60:   80             # [6]. extensions=array[0]
 61:   86             # [7]. responses=array[6]
                        #---PerIssuerResponses[0]---
 62:     50             # [0]. issuerCertHash=byte[16]
 63:       0ADD7E90492F2355877BC3DB7FE81D00
 79:     80             # [1]. extensions=array[0]
 80:     8F             # [2]. singleResponses=array[15]
                          #---SingleCertResponses[0]---
 81:       50             # [0]. serialNumber=byte[16]
 82:         12341234123412341234123412341234
 98:       00             # [1]. certStatus=good (0)
 99:       39 707F        # [2]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
102:       19 6270        # [3]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
105:       80             # [4]. extensions=array[0]
                          #---SingleCertResponses[1]---
106:       50             # [5]. serialNumber=byte[16]
107:         34563456345634563456345634563456
123:       01             # [6]. certStatus=not-issued (1)
124:       39 707F        # [7]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
127:       19 6270        # [8]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
130:       80             # [9]. extensions=array[0]
                          #---SingleCertResponses[2]---
131:       50             # [10]. serialNumber=byte[16]
132:         56785678567856785678567856785678
148:       82             # [11]. certStatus=array[2]
149:         1A 67C32F00    # [0]. revocationTime=1740844800:
                            #      2025-03-01T16:00:00Z
154:         04             # [1]. revocationReason=superseded (4)
155:       39 707F        # [12]. thisUpdate=-28800:
                          #       2025-03-02T16:00:00Z
158:       19 6270        # [13]. nextUpdate=25200:
                          #       2025-03-03T07:00:00Z
161:       80             # [14]. extensions=array[0]
                        #---PerIssuerResponses[1]---
162:     50             # [3]. issuerCertHash=byte[16]
163:       22222222222222222222222222222222
179:     80             # [4]. extensions=array[0]
180:     85             # [5]. singleResponses=array[5]
                          #---SingleCertResponses[0]---
181:       50             # [0]. serialNumber=byte[16]
182:         22332233223322332233223322332233
198:       02             # [1]. certStatus=unknown (2)
199:       39 707F        # [2]. thisUpdate=-28800:
                          #      2025-03-02T16:00:00Z
202:       19 6270        # [3]. nextUpdate=25200:
                          #      2025-03-03T07:00:00Z
205:       80             # [4]. extensions=array[0]
206:   82             # [8]. responderCerts=array[2]
207:     04             # Type=C509 (4)
208:     82             # Chain(COSE_C509)=array[2]
209:       58 C5          # [0]. C509CertData=byte[197]
211:         8B024212350C6F746573742063726C6F6373702D63611A6775D700
238:         1A69570A806E6F6373702D726573706F6E6465720C582081947BBC
265:         248AAC79738211A8D75BF92CB777D994073DF23AE06380EF2C5739
292:         76880154A50FFCF44AF6195ACBE3B639C47B93183FD7372E210107
319:         540AC586DCD9A3D33D0544FF821DC1556BA7E7E35D270958409B74
346:         07F5733D741DF65297A5D42ADE6D84A25CA32D1B2126D427E68ABC
373:         9D8BC7E49C3F99D2D40EE5EFFA3B82C2035194E927E9D175A3763E
400:         78BDCF173FAAE00B
408:       58 CA          # [1]. C509CertData=byte[202]
410:         8B0241010C73746573742063726C6F6373702D726F6F7463611A67
437:         7485801A6B36EC7F6F746573742063726C6F6373702D63610C5820
464:         5EF8A355A001A7C50D23494701208131A4BB2AB920D40BFB0EE1F6
491:         AB28FF74008801540AC586DCD9A3D33D0544FF821DC1556BA7E7E3
518:         5D21186023010754751723545622D4FC0C86E1F53578993F996535
545:         7858404DD5D4AD3B4BF601D737AEE348A428999A8FF59DFDE58383
572:         23E94FFEF40846D70C0D93A6A8883E8CF48B8F71CEF874985D2BEB
599:         BA073F3D66409EBC3EC36BB809
612:   58 40          # [9]. signature value=byte[64]
614:     229137624B9AC5AFD342D815E7BBC3A00C9A300214D9D9458E516DC297
643:     173773BB9107D1D4E0034CFA9158CA484A3C28CD0426807D3B25261480
672:     746CBBB5320B
~~~~~

# Document Updates # {#sec-document-updates}
{:removeinrfc}

## Version -01 to -02 ## {#sec-01-02}

* Replaced `serialNumberHash` in OCSP requests and responses with the plain serial number (`serialNumber`).

* Replaced `HashId8` with `HashedId`, the leading 8 to 64 bytes of the hash value, for the certificate hashes `issuerCertHash`, `requestorCertHash`, and `responderCertHash`, and discussed the collision probability in the Security Considerations.

* Merged `C509UnsignedOCSPRequest` and `C509SignedOCSPRequest` into `C509BasicOCSPRequest` (type 1).

* Renamed `C509CRL` to `C509CertificateList`, aligned with `CertificateList` in {{RFC5280}}, and named CRL type 0 "Basic".

* Introduced `NameVariant` for the CRL fields `authoritySubject` and `issuer`, replacing `Name / #6.121(bytes)`.  The name type is taken from the "TLS Certificate Types" registry.

* Introduced `CertChainVariant` for the OCSP fields `requestorCerts` and `responderCerts`, replacing `COSE_C509 / #6.121(COSE_X509)`.

* Added the section "Conformance Requirements" for C509 OCSP clients and responders.

* Restricted TLS OCSP stapling to `C509SimpleOCSPResponse`.

* Increased the maximum length of the OCSP nonce from 32 to 128 bytes, aligned with {{RFC9654}}.

* Specified rules for extensions: only the integer form of `extensionID` is supported, an extension appears at most once in one `IntExtensions` value, an occurrence at a lower level takes precedence over one at a higher level, and a critical extension that cannot be processed causes the whole CRL, OCSP request, or OCSP response to be rejected.  Listed for each X.509 CRL and CRL entry extension whether it is represented by a field, carried as an extension, or not supported, and added the `freshestCRL` and `issuingDistributionPoint` CRL extensions.

* Specified ordering and uniqueness rules for C509 CRLs: when bit 0 of `flags` is set, both `revokedCerts` and `removedFromCRLCerts` are sorted in strictly ascending order; an issuer appears in at most one `PerIssuerRevokedCerts` entry; a serial number appears at most once in an entry; and `removedFromCRLCerts` is permitted only in delta CRLs.  The CRL issuer ensures the ordering and uniqueness requirements; a receiver is not required to verify them and uses the first `PerIssuerRevokedCerts` entry that matches the certificate's issuer.

* Defined the revocation date in C509 CRLs and the `revocationTime` in C509 OCSP responses as the time from which the certificate is to be considered revoked: the invalidity date when it is known and precedes the date on which the revocation was processed, otherwise the processing date.  This differs from {{RFC5280}} and {{RFC6960}}; the `invalidityDate` extension is not supported, and translating X.509 revocation information is therefore not reversible.

* Removed the request to register PEM labels in the "Textual Encoding Label" registry.

## Version -00 to -01 ## {#sec-00-01}

* Added the section "Alternative Certificate Status Checking Mechanisms".

* Constrained the value ranges of integer fields in the CDDL.

* Replaced the "C509 Hash Algorithms" registry with the "COSE Algorithms" registry.

* Specified the PEM representation of C509 CRL and C509 OCSP messages.

* Added the registries for C509 CRL types and C509 OCSP request and response types.

* Added the section "Implementation Status".

* Added the section "Security Considerations".

* Clarifications and editorial improvements.

# Acknowledgments # {#acknowledgments}
{:numbered="false"}

The authors thank Gefei Li for reviewing and commenting on intermediate versions of the draft.
