# c509rev

A Rust implementation of **C509 Certificate Revocation Management**
([`draft-liao-cose-c509-revocation`](../draft-liao-cose-c509-revocation.md)):
C509 CRL and C509 OCSP, the CBOR encodings of X.509 CRLs (RFC 5280, Section 5)
and OCSP messages (RFC 6960).

The crate builds standalone. Its dependencies are `serde_cbor`, `sha2`, `hex`,
`ed25519-dalek`, and `p256`. The deterministic CBOR encoder (`src/lcbor.rs`) is
taken from the C509 certificate implementation in
[cose-wg/CBOR-certificates](https://github.com/cose-wg/CBOR-certificates)
(BSD-3-Clause).

> **Test and reference tooling. Not for production use.**

## Build and test

```sh
cargo build
cargo test     # known-answer tests against the draft examples, plus unit tests
```

## Supported

| Feature | Module | Notes |
|---------|--------|-------|
| C509 CRL (`C509CertificateList`): encode, decode, sign, verify | `crl` | full and delta CRLs, indirect CRLs, `revokedCertsControl` fixed-width entries, `removedFromCRLCerts`; `NameVariant` names for X.509 (`[0, DER name]`) and C509 (`[4, Name]`) |
| CRL contents rules | `crl` | `RevokedCertsControl::for_entries` derives the control fields from the entries; `validate` checks a CRL against the rules for a sender, and `sign` refuses a CRL that fails it |
| C509 OCSP request: encode, decode, verify | `ocsp_req` | Basic (1), unsigned or signed; Simple (2) |
| C509 OCSP response: encode, decode, verify | `ocsp_resp` | Error (0), Basic (1), Simple (2) |
| Certificate chains | `common` | `CertChainVariant` for X.509 (`[0, COSE_X509]`) and C509 (`[4, COSE_C509]`); `certificates()` splits a chain into its certificates |
| Checks on received OCSP messages | `check` | the first carried certificate is the one `requestorCertHash` / `responderCertHash` identifies; a response answers a given request (`hashAlgorithm`, `issuerCertHash`, nonce) |
| Signature algorithms | `registry`, `sign` | Ed25519 (12), ECDSA with SHA-256 on secp256r1 (0) |
| Hash algorithms | `hashalg` | SHA-256 (-16), SHA-384 (-43), SHA-512 (-44) |
| Certificate identification | `certhash`, `hashalg` | `HashedId`: the leading 8 to 64 bytes of the hash of a certificate, of a length the caller chooses; matching of a received `HashedId` of any length; `serialNumber` from the DER INTEGER of an X.509 serial number |
| Time encoding | `time` | absolute `~time`, and the CRL and OCSP relative fields |
| Textual representation | `pem` | PEM (RFC 7468) for `C509 CRL`, `C509 OCSP REQUEST`, `C509 OCSP RESPONSE` |
| Command-line tool | `bin/c509rev` | `decode`, `verify`, `pem` |

Encoding is deterministic, and decoding then re-encoding reproduces the input
bytes, including the signature. The tests check every example of the draft
this way, verify every example signature with the public key of the
corresponding helper certificate, and reproduce the signature of the CRL
example that is signed with the published CA key. An OCSP message is signed by
passing its `encode_tbs()` output to `sign::sign`.

## Not supported

- SHAKE128 (-18), SHAKE256 (-45), SHA3-256/384/512, and SM3. `digest()` returns
  `UnsupportedAlg` for them.
- C509 `Name` values other than a single common name carried as a text string.
  A DER-encoded X.509 name is carried as bytes and not parsed.
- Certificate types other than X.509 (0) and C509 (4) in `NameVariant` and
  `CertChainVariant`.
- Parsing of the certificates in `requestorCerts` / `responderCerts`. A chain
  is split into its certificates, which are carried as bytes.
- The certificate hash of a CBOR re-encoded X.509 certificate
  (`c509CertificateType` 3) in a C509 chain. It is computed over the DER-encoded
  X.509 certificate, which is not reconstructed; `check_requestor_certs` and
  `check_responder_certs` return `ReencodedCertificate` for it.
- Certificate path validation and responder authorization. `verify` checks only
  the signature against the public key it is given.
- Interpretation of extensions. An extension is carried as its identifier and
  encoded value, also when it is critical.
- Conversion between X.509 DER CRLs/OCSP messages and their C509 encodings.
- Encoding from a source format in the command-line tool. It decodes, verifies,
  and converts to PEM.

## Input validation

Decoding is intended to be safe on untrusted input:

- The crate contains no `unsafe` code. Malformed or truncated CBOR returns an
  error, not a panic.
- Input that is not deterministically encoded is rejected: an integer or a
  length in more bytes than needed, an indefinite-length item, or map keys out
  of order in an extension value. The check is that the decoded object encodes
  back to the input, so the signature, which is computed over the encoding of
  the decoded fields, is verified over the bytes as received.
- `serialNumberLength` (1..=20) and `dateLength` (0..=8) are checked before they
  size the fixed-width CRL entries, and entry lists whose length is not a multiple
  of the entry width are rejected.
- `baseDate + offset` and `thisUpdate + nextUpdate` are computed with overflow
  checks, and an integer outside the 64-bit range is rejected.
- A non-null OCSP `nonce` must be 16 to 128 bytes, a `HashedId` 8 to 64 bytes
  and a `serialNumber` 1 to 20 bytes without a leading zero byte. The encoders
  do not check this: the caller supplies such values, and a nonce from a
  cryptographically strong RNG.
- A basic OCSP request must have either a `null` `signatureAlgorithm` and no
  signature fields, or a `signatureAlgorithm` and all three signature fields.
- A `signatureAlgorithm` that does not identify a signature algorithm
  (`id-alg-unsigned`, 5, and the proof-of-possession algorithms 14, 15 and 16)
  is rejected.
- An extension that appears more than once in one extensions field, critical or
  not, is rejected.
- A CRL is rejected when `revokedCertsList`, `revokedCerts` or
  `removedFromCRLCerts` is empty and not `null`, when it has entries but no
  `revokedCertsControl`, when an issuer appears in more than one
  `PerIssuerRevokedCerts`, when a serial number appears more than once for an
  issuer, in either list or in both, and when entries that are flagged as
  sorted are not in strictly ascending order of serial number.
- Signatures are verified with `ed25519-dalek` (Ed25519) and `p256` (ECDSA). Key
  and signature lengths are checked, and the algorithm is taken from the object.

A decoded CRL is not necessarily one a sender may produce. The decoder ignores
the reserved bits of `flags` and a `baseDate` that comes with a `dateLength` of
0 (the dates are then 0), and it accepts lengths in `revokedCertsControl` that
are larger than needed, an `issuer` that repeats `authoritySubject`, removed
entries in a full CRL, and any reason code. `validate` reports these, except an
unrecognized reason code, which a sender may use.

Left to the caller:

- Rejecting a CRL or an OCSP response with a critical extension it does not
  recognize, and answering a request that has one with `malformedRequest`.
- Checking `thisUpdate`, `nextUpdate` and `producedAt` against the current time.
- Checking that the `issuerCertHash` values and serial numbers of a response are
  those of the certificates it asked about, with hashes it computed itself.
  `check_against_request` compares a response with the request as sent, and
  does not compare serial numbers.
- Treating a certificate whose reason code is not recognized, or is
  `removeFromCRL` (8), as revoked. The decoder returns the reason code as it is.
- The rules for the contents of an OCSP message it creates. `validate` covers
  CRLs only.

Known gaps:

- These CDDL value ranges are parsed but not enforced: `crlType` and the OCSP
  type fields (`uint15`), `crlNumber` and `baseCrlNumber` (`uint63 .ge 1`),
  `nextUpdate` and `baseDate` (`uint63`), `revocationReason` (`uint8`). None of
  them sizes a buffer or an index.
- Ed25519 verification uses `VerifyingKey::verify`, which rejects non-canonical
  signatures but, unlike `verify_strict`, accepts small-order public keys.
- `serde_cbor` is unmaintained (RUSTSEC-2021-0127).
- `lcbor::cbor_item_end` panics on unsupported additional-information values and
  recurses without a bound. It is not called by this crate.
- A `HashedId` of L bytes gives about 8L-bit second-preimage and 4L-bit
  collision resistance (64 and 32 bits for 8 bytes). It selects a certificate
  and does not authenticate it. See the draft's Security Considerations.

## Usage

### Command-line tool

`c509rev <object> <action> <infile> [pubkey-hex]`, where `object` is
`crl`, `ocsp-req`, or `ocsp-resp`, and `action` is `decode`, `verify`, or `pem`.
The input file holds hex (whitespace ignored) or PEM; the format is detected
automatically.

```sh
cargo run -- crl       decode path/to/crl.hex
cargo run -- ocsp-req  decode path/to/req.hex
cargo run -- ocsp-resp decode path/to/resp.hex

# pubkey-hex: Ed25519 (32 bytes) or secp256r1 SEC1 uncompressed (04|x|y)
cargo run -- crl verify path/to/crl.hex <pubkey-hex>

cargo run -- crl pem path/to/crl.hex       # -> -----BEGIN C509 CRL----- ...
```

### Examples

| Command | Output |
|---------|--------|
| `cargo run --example ecdsa_crl_vector` | a deterministic secp256r1-signed CRL (`crl_hex=...`) and its public key (`pubkey_hex=...`) |
| `cargo run --example crl_payload <R>` | hex of a signed CRL with `R` revoked entries |
| `cargo run --example sizes` | CSV of encoded sizes by number of certificates and revoked entries, for three combinations of `HashedId` and serial number length |

To check a signature end to end, run the `ecdsa_crl_vector` example, write the
`crl_hex` value to `crl.hex`, and run `cargo run -- crl verify crl.hex <pubkey_hex>`.

### Library

```rust
use c509rev::crl::{C509CertificateList, CrlInfo};
use c509rev::common::{Name, NameVariant};
use c509rev::registry::SIG_ED25519;

let mut crl = C509CertificateList {
    info: CrlInfo {
        crl_type: 0,
        signature_algorithm: SIG_ED25519,
        authority_subject: NameVariant::C509(Name::Text("crlocsp-ca".into())),
        authority_key_identifier: vec![0u8; 20],
        crl_number: 1,
        this_update: 1_735_776_000,
        next_update: Some(1_736_380_800),
        base_crl_number: None,
        crl_extensions: vec![],
    },
    revoked_certs_list: None,
    signature_value: vec![],
};
crl.sign(private_key_pem)?;         // PKCS#8 PEM, Ed25519 or P-256
let bytes = crl.encode();

let parsed = C509CertificateList::decode(&bytes)?;
parsed.verify(&public_key_bytes)?;  // Ed25519 32-byte, or secp256r1 SEC1
```

A CRL with revoked certificates takes its `revokedCertsControl` from the
entries:

```rust
use c509rev::crl::{PerIssuerRevokedCerts, RevokedCert, RevokedCertsControl};

let revoked = vec![RevokedCert {
    serial: vec![0x12, 0x34],
    revocation_date: 1_735_690_354,
    reason: Some(1),                // keyCompromise
}];
crl.revoked_certs_list = Some(vec![PerIssuerRevokedCerts {
    issuer: None,                   // authoritySubject
    control: RevokedCertsControl::for_entries(&revoked, &[], true),
    extensions: vec![],
    revoked,
    removed: vec![],
}]);
crl.validate()?;                    // also done by sign()
```

`ocsp_req::C509OcspRequest` and `ocsp_resp::C509OcspResponse` have `encode`,
`encode_tbs`, `decode`, and `verify` methods. A client that has sent `request`
checks a received response with:

```rust
let response = C509OcspResponse::decode(&bytes)?;
response.check_against_request(&request)?;   // not an error, same hash algorithm,
                                             // issuers and nonce as the request
response.check_responder_certs()?;           // the carried certificate is the signer's
response.verify(&responder_public_key)?;
```

## Layout

```
src/
  lib.rs          crate root, type discriminators
  lcbor.rs        deterministic CBOR encoder
  registry.rs     signature algorithm identifiers
  hashalg.rs      hash algorithm identifiers, hashing, HashedId
  time.rs         time encoding
  common.rs       Name, NameVariant, CertChainVariant, Extension, shared CBOR helpers
  crl.rs          C509 CRL
  ocsp_req.rs     C509 OCSP request
  ocsp_resp.rs    C509 OCSP response
  certhash.rs     certificate hashes and serial numbers
  decode.rs       decoding for all objects
  check.rs        checks on received OCSP messages
  sign.rs         signing and verification
  pem.rs          PEM textual representation
  bin/c509rev.rs  command-line tool
examples/
  ecdsa_crl_vector.rs
  crl_payload.rs
  sizes.rs
```
