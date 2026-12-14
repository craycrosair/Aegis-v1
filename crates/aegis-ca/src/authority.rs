// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex, PoisonError},
};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::CaError;

/// Root validity: 10 years (master plan, CA key lifecycle). Shown in the UI.
const ROOT_DAYS: i64 = 3650;
/// Leaf validity: under the 398 days browsers accept for server certificates.
const LEAF_DAYS: i64 = 397;
/// Leaves kept in memory before the oldest is dropped.
const LEAF_CACHE: usize = 1024;

/// The name a leaf is issued for: the CONNECT host, exactly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LeafName {
    Dns(String),
    Ip(IpAddr),
}

/// A leaf certificate chain (leaf first, then the root) and its key.
pub struct Leaf {
    pub chain: Vec<Vec<u8>>,
    pub key_pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Leaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leaf")
            .field("chain_len", &self.chain.len())
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct LeafCache {
    map: HashMap<LeafName, Arc<Leaf>>,
    order: VecDeque<LeafName>,
}

/// An unlocked CA.
pub struct CertificateAuthority {
    root_der: Vec<u8>,
    root_pem: String,
    fingerprint: String,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    subject: String,
    issuer: Issuer<'static, KeyPair>,
    leaves: Mutex<LeafCache>,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// SHA-256 of DER bytes as colon-separated upper-case hex.
#[must_use]
pub(crate) fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn random_serial() -> Result<SerialNumber, CaError> {
    let mut bytes = [0u8; 16];
    getrandom(&mut bytes)?;
    // Positive and non-zero.
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

pub(crate) fn getrandom(bytes: &mut [u8]) -> Result<(), CaError> {
    use rand_core::{OsRng, RngCore};
    OsRng
        .try_fill_bytes(bytes)
        .map_err(|e| CaError::Io(format!("no system randomness: {e}")))
}

fn whole_seconds(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0).unwrap_or(t)
}

impl CertificateAuthority {
    /// Makes a new ECDSA P-256 root. `label` names the machine in the subject
    /// so the operator can find it in a certificate list. Returns the
    /// authority and its private key as PKCS#8, for sealing.
    pub fn generate(label: &str) -> Result<(Self, Zeroizing<Vec<u8>>), CaError> {
        let key = KeyPair::generate()?;
        let now = whole_seconds(OffsetDateTime::now_utc());
        let mut suffix = [0u8; 4];
        getrandom(&mut suffix)?;
        let subject = format!(
            "Aegis Interception CA {} {} {:02x}{:02x}{:02x}{:02x}",
            label
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(40)
                .collect::<String>(),
            now.date(),
            suffix[0],
            suffix[1],
            suffix[2],
            suffix[3]
        );
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, subject.clone());
        name.push(DnType::OrganizationName, "Aegis local interception");
        params.distinguished_name = name;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.serial_number = Some(random_serial()?);
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(ROOT_DAYS);
        let certificate = params.self_signed(&key)?;
        let root_pem = certificate.pem();
        let pkcs8 = Zeroizing::new(key.serialize_der());
        let authority = Self::load(&root_pem, &pkcs8)?;
        Ok((authority, pkcs8))
    }

    /// An authority from its certificate and PKCS#8 key. Fails if the key does
    /// not belong to the certificate.
    pub fn load(root_pem: &str, key_pkcs8: &[u8]) -> Result<Self, CaError> {
        let key = KeyPair::try_from(key_pkcs8)
            .map_err(|_| CaError::Corrupt("unreadable key".to_owned()))?;
        let der = pem_to_der(root_pem)?;
        let parsed = parse_root(&der)?;
        if parsed.public_key != key.public_key_raw() {
            return Err(CaError::Corrupt(
                "the key does not match the root certificate".to_owned(),
            ));
        }
        let (subject, not_before, not_after) =
            (parsed.subject, parsed.not_before, parsed.not_after);
        let issuer = Issuer::from_ca_cert_der(&der.clone().into(), key)?;
        Ok(Self {
            fingerprint: fingerprint(&der),
            root_der: der,
            root_pem: root_pem.to_owned(),
            not_before,
            not_after,
            subject,
            issuer,
            leaves: Mutex::new(LeafCache::default()),
        })
    }

    #[must_use]
    pub fn root_der(&self) -> &[u8] {
        &self.root_der
    }

    #[must_use]
    pub fn root_pem(&self) -> &str {
        &self.root_pem
    }

    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    #[must_use]
    pub fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    #[must_use]
    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// The leaf for exactly this name, from the cache or newly issued.
    pub fn leaf(&self, name: &LeafName) -> Result<Arc<Leaf>, CaError> {
        if let Some(leaf) = self
            .leaves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .get(name)
        {
            return Ok(leaf.clone());
        }
        let leaf = Arc::new(self.issue(name)?);
        let mut cache = self.leaves.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = cache.map.get(name) {
            return Ok(existing.clone());
        }
        if cache.order.len() >= LEAF_CACHE
            && let Some(oldest) = cache.order.pop_front()
        {
            cache.map.remove(&oldest);
        }
        cache.order.push_back(name.clone());
        cache.map.insert(name.clone(), leaf.clone());
        Ok(leaf)
    }

    fn issue(&self, name: &LeafName) -> Result<Leaf, CaError> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let (san, common) = match name {
            LeafName::Dns(host) if !is_dns_name(host) => {
                return Err(CaError::Certificate(
                    "the host is not a valid certificate name".to_owned(),
                ));
            }
            LeafName::Dns(host) => (
                SanType::DnsName(host.clone().try_into().map_err(|_| {
                    CaError::Certificate("the host is not a valid certificate name".to_owned())
                })?),
                host.clone(),
            ),
            LeafName::Ip(ip) => (SanType::IpAddress(*ip), ip.to_string()),
        };
        params.subject_alt_names = vec![san];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common);
        params.distinguished_name = dn;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial()?);
        let now = whole_seconds(OffsetDateTime::now_utc());
        params.not_before = now - Duration::days(1);
        params.not_after = (now + Duration::days(LEAF_DAYS)).min(self.not_after);
        let certificate = params.signed_by(&key, &self.issuer)?;
        Ok(Leaf {
            chain: vec![certificate.der().to_vec(), self.root_der.clone()],
            key_pkcs8: Zeroizing::new(key.serialize_der()),
        })
    }
}

/// A host name as the proxy passes it: lower-case ASCII labels of letters,
/// digits, hyphens and underscores, at most 253 characters.
fn is_dns_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

pub(crate) fn pem_to_der(pem: &str) -> Result<Vec<u8>, CaError> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .concat();
    base64_decode(body.trim()).ok_or_else(|| CaError::Corrupt("unreadable PEM".to_owned()))
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0;
    for c in input.bytes() {
        if c == b'=' {
            break;
        }
        let value = u32::try_from(ALPHABET.iter().position(|&a| a == c)?).ok()?;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

pub(crate) struct ParsedRoot {
    pub public_key: Vec<u8>,
    pub subject: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

pub(crate) fn parse_root(der: &[u8]) -> Result<ParsedRoot, CaError> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let corrupt = || CaError::Corrupt("unreadable root certificate".to_owned());
    let (_, parsed) = X509Certificate::from_der(der).map_err(|_| corrupt())?;
    if !parsed.is_ca() {
        return Err(CaError::Corrupt(
            "the root certificate is not a CA".to_owned(),
        ));
    }
    let subject = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or_default()
        .to_owned();
    Ok(ParsedRoot {
        public_key: parsed.public_key().subject_public_key.data.to_vec(),
        subject,
        not_before: parsed.validity().not_before.to_datetime(),
        not_after: parsed.validity().not_after.to_datetime(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_root_reloads_from_its_parts_and_rejects_a_foreign_key() {
        let (root, key) = CertificateAuthority::generate("host").unwrap();
        let again = CertificateAuthority::load(root.root_pem(), &key).unwrap();
        assert_eq!(again.fingerprint(), root.fingerprint());
        assert!(again.subject().starts_with("Aegis Interception CA host "));
        let (_, other) = CertificateAuthority::generate("other").unwrap();
        assert!(matches!(
            CertificateAuthority::load(root.root_pem(), &other),
            Err(CaError::Corrupt(_))
        ));
        let days = (root.not_after() - root.not_before()).whole_days();
        assert_eq!(days, ROOT_DAYS + 1);
    }

    #[test]
    fn leaves_are_cached_per_name_and_carry_only_that_name() {
        let (root, _) = CertificateAuthority::generate("host").unwrap();
        let a = root.leaf(&LeafName::Dns("a.test".to_owned())).unwrap();
        let again = root.leaf(&LeafName::Dns("a.test".to_owned())).unwrap();
        assert!(Arc::ptr_eq(&a, &again));
        let ip = root
            .leaf(&LeafName::Ip("127.0.0.1".parse().unwrap()))
            .unwrap();
        assert!(!Arc::ptr_eq(&a, &ip));
        assert_eq!(a.chain[1], root.root_der());

        use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
        let (_, leaf) = X509Certificate::from_der(&a.chain[0]).unwrap();
        let sans: Vec<String> = leaf
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .map(|n| match n {
                GeneralName::DNSName(d) => (*d).to_owned(),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(sans, vec!["a.test".to_owned()]);
        assert!(!leaf.is_ca());
        let (_, root_parsed) = X509Certificate::from_der(root.root_der()).unwrap();
        assert_eq!(leaf.issuer(), root_parsed.subject());
        assert!(
            leaf.verify_signature(Some(root_parsed.public_key()))
                .is_ok()
        );
    }

    #[test]
    fn bad_names_are_refused() {
        let (root, _) = CertificateAuthority::generate("host").unwrap();
        for bad in ["bad name", "", "a..b", "UPPER.test", "x\u{0}.test"] {
            assert!(
                root.leaf(&LeafName::Dns(bad.to_owned())).is_err(),
                "{bad:?}"
            );
        }
    }
}
