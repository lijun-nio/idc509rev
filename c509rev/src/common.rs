//! Types shared across the CRL and OCSP structures.

use crate::lcbor;

/// CBOR `null` (the simple value `0xf6`), used for the many optional fields.
pub const CBOR_NULL: [u8; 1] = [0xf6];

/// Encode CBOR `null`.
pub fn null() -> Vec<u8> {
    CBOR_NULL.to_vec()
}

/// A C509 `Name`. v1 supports the single-CN UTF-8 text form (draft §7.1
/// singleton optimisation) used by every CRL/OCSP example.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Name {
    /// A Name that is a single `CN` attribute carrying a UTF-8 string, encoded
    /// directly as a CBOR text string.
    Text(String),
}

impl Name {
    /// Encode this Name to its CBOR item.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Name::Text(s) => lcbor::lcbor_text(s.as_bytes()),
        }
    }
}

/// Certificate types from the IANA "TLS Certificate Types" registry, as used
/// in `NameVariant` and `CertChainVariant`.
pub mod cert_type {
    /// X.509.
    pub const X509: u64 = 0;
    /// C509.
    pub const C509: u64 = 4;
}

/// A `NameVariant`: the name of a CA together with the type of the certificate
/// the name is taken from, `[type, name]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameVariant {
    /// `[0, bytes]`: the DER-encoded X.500 `Name` of an X.509 certificate.
    X509(Vec<u8>),
    /// `[4, Name]`: the `Name` of a C509 certificate.
    C509(Name),
}

impl NameVariant {
    /// Encode this NameVariant to its CBOR item.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            NameVariant::X509(der) => lcbor::lcbor_array(&[
                lcbor::lcbor_uint(cert_type::X509),
                lcbor::lcbor_bytes(der),
            ]),
            NameVariant::C509(name) => lcbor::lcbor_array(&[
                lcbor::lcbor_uint(cert_type::C509),
                name.encode(),
            ]),
        }
    }
}

/// A `CertChainVariant`: the certificate chain of a signer together with the
/// type of its certificates, `[type, chain]`. The chain is carried as its
/// already-encoded CBOR item; [`CertChainVariant::certificates`] splits it into
/// its certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertChainVariant {
    /// `[0, COSE_X509]`.
    X509(Vec<u8>),
    /// `[4, COSE_C509]`.
    C509(Vec<u8>),
}

/// The chain of a [`CertChainVariant`] is not a `COSE_X509` / `COSE_C509`
/// value: one byte string, or an array of two or more byte strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MalformedChain;

impl std::fmt::Display for MalformedChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "certificate chain is not one byte string or an array of two or more")
    }
}

impl std::error::Error for MalformedChain {}

impl CertChainVariant {
    /// The certificates of the chain, the signer's certificate first: the
    /// DER-encoded certificates of a `COSE_X509`, or the CBOR-encoded
    /// certificates of a `COSE_C509`. The certificates are not parsed.
    pub fn certificates(&self) -> Result<Vec<Vec<u8>>, MalformedChain> {
        use serde_cbor::Value;
        let (CertChainVariant::X509(chain) | CertChainVariant::C509(chain)) = self;
        match serde_cbor::from_slice::<Value>(chain).map_err(|_| MalformedChain)? {
            Value::Bytes(cert) => Ok(vec![cert]),
            Value::Array(items) if items.len() >= 2 => items
                .into_iter()
                .map(|item| match item {
                    Value::Bytes(cert) => Ok(cert),
                    _ => Err(MalformedChain),
                })
                .collect(),
            _ => Err(MalformedChain),
        }
    }

    /// Encode this CertChainVariant to its CBOR item.
    pub fn encode(&self) -> Vec<u8> {
        let (t, chain) = match self {
            CertChainVariant::X509(chain) => (cert_type::X509, chain),
            CertChainVariant::C509(chain) => (cert_type::C509, chain),
        };
        lcbor::lcbor_array(&[lcbor::lcbor_uint(t), chain.clone()])
    }
}

/// Encode an optional certificate chain field (`CertChainVariant / null`).
pub fn encode_opt_chain(c: &Option<CertChainVariant>) -> Vec<u8> {
    match c {
        Some(chain) => chain.encode(),
        None => null(),
    }
}

/// Smallest and largest length of a nonce, in bytes.
pub const NONCE_MIN: usize = 16;
pub const NONCE_MAX: usize = 128;

/// One extension as the `(extensionID: int, extensionValue: Defined)` group.
/// `value` is the already-encoded CBOR of the extension value.
#[derive(Clone, Debug)]
pub struct Extension {
    pub id: i64,
    pub value: Vec<u8>,
}

/// Encode a list of extensions as a CBOR array, each flattening to two elements
/// `(id, value)`. An empty list encodes as `array[0]` (`0x80`), as the draft
/// requires for the various `extensions` fields.
pub fn encode_extensions(exts: &[Extension]) -> Vec<u8> {
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(exts.len() * 2);
    for e in exts {
        items.push(lcbor::lcbor_int(e.id));
        items.push(e.value.clone());
    }
    lcbor::lcbor_array(&items)
}

/// The `id` of the first extension that repeats an earlier one of `exts`.
/// The absolute value of `extensionID` identifies the extension (its sign is
/// the criticality) and MUST be unique within one extensions field.
pub fn duplicate_extension(exts: &[Extension]) -> Option<i64> {
    let mut seen = std::collections::HashSet::new();
    exts.iter().find(|e| !seen.insert(e.id.unsigned_abs())).map(|e| e.id)
}

/// Encode an optional byte string field (`bytes / null`).
pub fn encode_opt_bytes(b: &Option<Vec<u8>>) -> Vec<u8> {
    match b {
        Some(v) => lcbor::lcbor_bytes(v),
        None => null(),
    }
}
