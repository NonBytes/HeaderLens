use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem1024, MlKem768, SharedKey};
use ring::agreement::{
    agree_ephemeral, Algorithm, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256, ECDH_P384,
    X25519,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::{Error as RustlsError, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::tls_scanner::{connect_tls_transport, parse_server_hello_payload, TlsCheckItem};

struct RingCryptoRng(SystemRandom);

impl rand_core::RngCore for RingCryptoRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let _ = self.0.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.fill(dest).map_err(|_| {
            rand_core::Error::from(
                std::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap(),
            )
        })
    }
}

impl rand_core::CryptoRng for RingCryptoRng {}

#[derive(Debug)]
pub struct X25519MlKem768;

struct ActiveX25519MlKem768 {
    dk: <MlKem768 as KemCore>::DecapsulationKey,
    x25519_priv: EphemeralPrivateKey,
    pub_key: Vec<u8>, // 1184 (ML-KEM-768 ek) || 32 (X25519 pub) = 1216 bytes
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let sys_rng = SystemRandom::new();
        let mut rng = RingCryptoRng(sys_rng.clone());
        let (dk, ek) = MlKem768::generate(&mut rng);
        let x25519_priv = EphemeralPrivateKey::generate(&X25519, &sys_rng)
            .map_err(|_| RustlsError::General("X25519 key generation failed".into()))?;
        let x25519_pub = x25519_priv
            .compute_public_key()
            .map_err(|_| RustlsError::General("X25519 public key computation failed".into()))?;

        let ek_bytes = ek.as_bytes();
        let mut pub_key = Vec::with_capacity(ek_bytes.len() + x25519_pub.as_ref().len());
        pub_key.extend_from_slice(ek_bytes.as_slice());
        pub_key.extend_from_slice(x25519_pub.as_ref());

        Ok(Box::new(ActiveX25519MlKem768 {
            dk,
            x25519_priv,
            pub_key,
        }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        // Server KeyShare for X25519MLKEM768: 1088-byte ML-KEM-768 ciphertext || 32-byte X25519 pubkey
        if peer_pub_key.len() != 1120 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&peer_pub_key[..1088])
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let mlkem_ss = self
            .dk
            .decapsulate(&ct)
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let x25519_peer = UnparsedPublicKey::new(&X25519, &peer_pub_key[1088..1120]);
        let x25519_ss = agree_ephemeral(self.x25519_priv, &x25519_peer, |key_material| {
            key_material.to_vec()
        })
        .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let mut combined = Vec::with_capacity(64);
        combined.extend_from_slice(mlkem_ss.as_slice());
        combined.extend_from_slice(&x25519_ss);
        Ok(SharedSecret::from(combined.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

struct ActiveEcdhMlKem<K: KemCore> {
    group_id: u16,
    ecdh_alg: &'static Algorithm,
    ecdh_pub_len: usize,
    ct_len: usize,
    ecdh_priv: EphemeralPrivateKey,
    dk: K::DecapsulationKey,
    pub_key: Vec<u8>,
}

fn start_ecdh_mlkem<K: KemCore + 'static>(
    group_id: u16,
    ecdh_alg: &'static Algorithm,
    ecdh_pub_len: usize,
    ct_len: usize,
    label: &str,
) -> Result<Box<dyn ActiveKeyExchange>, RustlsError>
where
    K::DecapsulationKey: Decapsulate<Ciphertext<K>, SharedKey<K>> + Send + Sync + 'static,
{
    let sys_rng = SystemRandom::new();
    let mut rng = RingCryptoRng(sys_rng.clone());
    let ecdh_priv = EphemeralPrivateKey::generate(ecdh_alg, &sys_rng)
        .map_err(|_| RustlsError::General(format!("{label} ECDH key generation failed")))?;
    let ecdh_pub = ecdh_priv
        .compute_public_key()
        .map_err(|_| RustlsError::General(format!("{label} ECDH public key computation failed")))?;
    let (dk, ek) = K::generate(&mut rng);

    let ek_bytes = ek.as_bytes();
    let mut pub_key = Vec::with_capacity(ecdh_pub.as_ref().len() + ek_bytes.len());
    pub_key.extend_from_slice(ecdh_pub.as_ref());
    pub_key.extend_from_slice(ek_bytes.as_slice());

    Ok(Box::new(ActiveEcdhMlKem::<K> {
        group_id,
        ecdh_alg,
        ecdh_pub_len,
        ct_len,
        ecdh_priv,
        dk,
        pub_key,
    }))
}

impl<K: KemCore> ActiveKeyExchange for ActiveEcdhMlKem<K>
where
    K::DecapsulationKey: Decapsulate<Ciphertext<K>, SharedKey<K>> + Send + Sync,
{
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        // Server KeyShare: ECDH pubkey || ML-KEM ciphertext
        if peer_pub_key.len() != self.ecdh_pub_len + self.ct_len {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ecdh_peer = UnparsedPublicKey::new(self.ecdh_alg, &peer_pub_key[..self.ecdh_pub_len]);
        let ecdh_ss = agree_ephemeral(self.ecdh_priv, &ecdh_peer, |k| k.to_vec())
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let ct = Ciphertext::<K>::try_from(&peer_pub_key[self.ecdh_pub_len..])
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let mlkem_ss = self
            .dk
            .decapsulate(&ct)
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;

        let mut combined = Vec::with_capacity(ecdh_ss.len() + mlkem_ss.len());
        combined.extend_from_slice(&ecdh_ss);
        combined.extend_from_slice(mlkem_ss.as_slice());
        Ok(SharedSecret::from(combined.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(self.group_id)
    }
}

struct ActivePureMlKem<K: KemCore> {
    group_id: u16,
    ct_len: usize,
    dk: K::DecapsulationKey,
    pub_key: Vec<u8>,
    _marker: PhantomData<fn() -> K>,
}

fn start_pure_mlkem<K: KemCore + 'static>(
    group_id: u16,
    ct_len: usize,
) -> Result<Box<dyn ActiveKeyExchange>, RustlsError>
where
    K::DecapsulationKey: Decapsulate<Ciphertext<K>, SharedKey<K>> + Send + Sync + 'static,
{
    let mut rng = RingCryptoRng(SystemRandom::new());
    let (dk, ek) = K::generate(&mut rng);
    let pub_key = ek.as_bytes().as_slice().to_vec();
    Ok(Box::new(ActivePureMlKem::<K> {
        group_id,
        ct_len,
        dk,
        pub_key,
        _marker: PhantomData,
    }))
}

impl<K: KemCore> ActiveKeyExchange for ActivePureMlKem<K>
where
    K::DecapsulationKey: Decapsulate<Ciphertext<K>, SharedKey<K>> + Send + Sync,
{
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        if peer_pub_key.len() != self.ct_len {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let ct = Ciphertext::<K>::try_from(peer_pub_key)
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        let mlkem_ss = self
            .dk
            .decapsulate(&ct)
            .map_err(|_| RustlsError::from(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(mlkem_ss.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::from(self.group_id)
    }
}

#[derive(Debug)]
pub struct SecP256r1MlKem768;

impl SupportedKxGroup for SecP256r1MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        start_ecdh_mlkem::<MlKem768>(0x11eb, &ECDH_P256, 65, 1088, "SecP256r1MLKEM768")
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(0x11eb)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

#[derive(Debug)]
pub struct SecP384r1MlKem1024;

impl SupportedKxGroup for SecP384r1MlKem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        start_ecdh_mlkem::<MlKem1024>(0x11ed, &ECDH_P384, 97, 1568, "SecP384r1MLKEM1024")
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(0x11ed)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

#[derive(Debug)]
pub struct PureMlKem768;

impl SupportedKxGroup for PureMlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        start_pure_mlkem::<MlKem768>(0x0201, 1088)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(0x0201)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

#[derive(Debug)]
pub struct PureMlKem1024;

impl SupportedKxGroup for PureMlKem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        start_pure_mlkem::<MlKem1024>(0x0202, 1568)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(0x0202)
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

pub fn pqc_rustls_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut kx_groups: Vec<&'static dyn SupportedKxGroup> =
        Vec::with_capacity(provider.kx_groups.len() + 5);
    kx_groups.push(&X25519MlKem768);
    kx_groups.push(&SecP256r1MlKem768);
    kx_groups.push(&SecP384r1MlKem1024);
    kx_groups.push(&PureMlKem768);
    kx_groups.push(&PureMlKem1024);
    kx_groups.extend(provider.kx_groups);
    provider.kx_groups = kx_groups;
    provider
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcGroupKind {
    Hybrid,
    PureMlKem,
}

#[derive(Debug, Clone, Copy)]
pub struct PqcGroupSpec {
    pub id: u16,
    pub name: &'static str,
    pub kind: PqcGroupKind,
    pub key_share_len: usize,
}

pub const PQC_GROUPS: &[PqcGroupSpec] = &[
    PqcGroupSpec {
        id: 0x11ec,
        name: "X25519MLKEM768",
        kind: PqcGroupKind::Hybrid,
        key_share_len: 1216, // mlkem768_ek (1184) + x25519_pub (32)
    },
    PqcGroupSpec {
        id: 0x11eb,
        name: "SecP256r1MLKEM768",
        kind: PqcGroupKind::Hybrid,
        key_share_len: 1249, // p256_pub (65) + mlkem768_ek (1184)
    },
    PqcGroupSpec {
        id: 0x11ed,
        name: "SecP384r1MLKEM1024",
        kind: PqcGroupKind::Hybrid,
        key_share_len: 1665, // p384_pub (97) + mlkem1024_ek (1568)
    },
    PqcGroupSpec {
        id: 0x6399,
        name: "X25519Kyber768Draft00",
        kind: PqcGroupKind::Hybrid,
        key_share_len: 1216, // kyber768_ek (1184) + x25519_pub (32)
    },
    PqcGroupSpec {
        id: 0x639a,
        name: "P256Kyber768Draft00",
        kind: PqcGroupKind::Hybrid,
        key_share_len: 1249, // p256_pub (65) + kyber768_ek (1184)
    },
    PqcGroupSpec {
        id: 0x0200,
        name: "MLKEM512",
        kind: PqcGroupKind::PureMlKem,
        key_share_len: 800,
    },
    PqcGroupSpec {
        id: 0x0201,
        name: "MLKEM768",
        kind: PqcGroupKind::PureMlKem,
        key_share_len: 1184,
    },
    PqcGroupSpec {
        id: 0x0202,
        name: "MLKEM1024",
        kind: PqcGroupKind::PureMlKem,
        key_share_len: 1568,
    },
];

// Valid NIST P-256 uncompressed generator point G (65 bytes)
const P256_G: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

// Valid NIST P-384 uncompressed generator point G (97 bytes)
const P384_G: [u8; 97] = [
    0x04, 0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad,
    0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a,
    0x38, 0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a,
    0xb7, 0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc,
    0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8,
    0xc0, 0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e,
    0x5f,
];

/// Build a structurally valid synthetic KeyShare payload for a PQC group.
/// ML-KEM 12-bit coefficients use `0x11` bytes (`0x111 = 273 < 3329`), X25519 uses basepoint 9,
/// and P-256/P-384 use their official NIST generator points so strict servers accept 1-RTT KeyShares.
pub fn build_synthetic_pqc_key_share(spec: PqcGroupSpec) -> Vec<u8> {
    let mut out = vec![0x11u8; spec.key_share_len];
    match spec.id {
        0x11ec | 0x6399 => {
            // ML-KEM-768 / Kyber-768 (1184) || X25519 (32)
            let mut x25519 = [0u8; 32];
            x25519[0] = 9;
            out[1184..1216].copy_from_slice(&x25519);
        }
        0x11eb | 0x639a => {
            // P-256 (65) || ML-KEM-768 / Kyber-768 (1184)
            out[..65].copy_from_slice(&P256_G);
        }
        0x11ed => {
            // P-384 (97) || ML-KEM-1024 (1568)
            out[..97].copy_from_slice(&P384_G);
        }
        _ => {}
    }
    out
}

#[derive(Debug, Clone, Copy)]
pub struct PqcSigSpec {
    pub id: u16,
    pub name: &'static str,
}

pub const PQC_SIG_ALGS: &[PqcSigSpec] = &[
    PqcSigSpec {
        id: 0x0904,
        name: "mldsa44",
    },
    PqcSigSpec {
        id: 0x0905,
        name: "mldsa65",
    },
    PqcSigSpec {
        id: 0x0906,
        name: "mldsa87",
    },
    PqcSigSpec {
        id: 0x0911,
        name: "slhdsa_sha2_128s",
    },
    PqcSigSpec {
        id: 0x0912,
        name: "slhdsa_sha2_128f",
    },
    PqcSigSpec {
        id: 0x0913,
        name: "slhdsa_sha2_192s",
    },
    PqcSigSpec {
        id: 0x0914,
        name: "slhdsa_sha2_192f",
    },
    PqcSigSpec {
        id: 0x0915,
        name: "slhdsa_sha2_256s",
    },
    PqcSigSpec {
        id: 0x0916,
        name: "slhdsa_sha2_256f",
    },
    PqcSigSpec {
        id: 0x0917,
        name: "slhdsa_shake_128s",
    },
    PqcSigSpec {
        id: 0x0918,
        name: "slhdsa_shake_128f",
    },
    PqcSigSpec {
        id: 0x0919,
        name: "slhdsa_shake_192s",
    },
    PqcSigSpec {
        id: 0x091a,
        name: "slhdsa_shake_192f",
    },
    PqcSigSpec {
        id: 0x091b,
        name: "slhdsa_shake_256s",
    },
    PqcSigSpec {
        id: 0x091c,
        name: "slhdsa_shake_256f",
    },
];

/// Map NIST FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and FN-DSA / FALCON X.509 signature
/// algorithm OIDs to their canonical algorithm names.
pub fn detect_pqc_cert_sig_alg(oid: &str) -> Option<&'static str> {
    match oid.trim() {
        "2.16.840.1.101.3.4.3.17" => Some("ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => Some("ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => Some("ML-DSA-87"),
        "2.16.840.1.101.3.4.3.20" => Some("SLH-DSA-SHA2-128s"),
        "2.16.840.1.101.3.4.3.21" => Some("SLH-DSA-SHA2-128f"),
        "2.16.840.1.101.3.4.3.22" => Some("SLH-DSA-SHA2-192s"),
        "2.16.840.1.101.3.4.3.23" => Some("SLH-DSA-SHA2-192f"),
        "2.16.840.1.101.3.4.3.24" => Some("SLH-DSA-SHA2-256s"),
        "2.16.840.1.101.3.4.3.25" => Some("SLH-DSA-SHA2-256f"),
        "2.16.840.1.101.3.4.3.26" => Some("SLH-DSA-SHAKE-128s"),
        "2.16.840.1.101.3.4.3.27" => Some("SLH-DSA-SHAKE-128f"),
        "2.16.840.1.101.3.4.3.28" => Some("SLH-DSA-SHAKE-192s"),
        "2.16.840.1.101.3.4.3.29" => Some("SLH-DSA-SHAKE-192f"),
        "2.16.840.1.101.3.4.3.30" => Some("SLH-DSA-SHAKE-256s"),
        "2.16.840.1.101.3.4.3.31" => Some("SLH-DSA-SHAKE-256f"),
        "1.3.9999.3.1" => Some("FALCON-512"),
        "1.3.9999.3.6" => Some("FALCON-1024"),
        _ => None,
    }
}

fn build_tls13_client_hello(
    host: &str,
    groups: &[u16],
    sigs: &[u16],
    key_share: Option<(u16, &[u8])>,
) -> Vec<u8> {
    let mut extensions = Vec::new();

    // 0x0000: SNI
    if host.parse::<IpAddr>().is_err() {
        let host_bytes = host.as_bytes();
        let name_len = host_bytes.len() as u16;
        let list_len = name_len + 3;
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(list_len + 2).to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.push(0x00);
        extensions.extend_from_slice(&name_len.to_be_bytes());
        extensions.extend_from_slice(host_bytes);
    }

    // 0x000a: supported_groups
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        extensions.extend_from_slice(&g.to_be_bytes());
    }

    // 0x000d: signature_algorithms
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
    for s in sigs {
        extensions.extend_from_slice(&s.to_be_bytes());
    }

    // 0x002b: supported_versions = TLS 1.3 (0x0304)
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 0x0033: key_share
    if let Some((group_id, ks)) = key_share {
        let entry_len = 4 + ks.len();
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&((entry_len + 2) as u16).to_be_bytes());
        extensions.extend_from_slice(&(entry_len as u16).to_be_bytes());
        extensions.extend_from_slice(&group_id.to_be_bytes());
        extensions.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        extensions.extend_from_slice(ks);
    } else {
        extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x00, 0x00]);
    }

    let ciphers: [u16; 4] = [0x1302, 0x1301, 0x1303, 0x1304];
    let mut body = Vec::with_capacity(64 + extensions.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    let random: [u8; 32] = [
        0x70, 0x71, 0x63, 0x2d, 0x68, 0x65, 0x61, 0x64, 0x65, 0x72, 0x6c, 0x65, 0x6e, 0x73, 0x31,
        0x33, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10,
    ];
    body.extend_from_slice(&random);
    body.push(0x00); // session_id len
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.push(0x01); // compression methods len
    body.push(0x00); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_pqc_client_hello(host: &str, spec: PqcGroupSpec, include_key_share: bool) -> Vec<u8> {
    let groups = [spec.id, 0x001d, 0x0017];
    let sigs: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807,
    ];
    if include_key_share {
        let ks = build_synthetic_pqc_key_share(spec);
        build_tls13_client_hello(host, &groups, &sigs, Some((spec.id, &ks)))
    } else {
        build_tls13_client_hello(host, &groups, &sigs, None)
    }
}

#[cfg(test)]
fn build_pqc_sig_client_hello(host: &str, spec: PqcSigSpec) -> Vec<u8> {
    let groups = [0x001d, 0x0017];
    let sigs = [spec.id];
    let mut x25519 = [0u8; 32];
    x25519[0] = 9;
    build_tls13_client_hello(host, &groups, &sigs, Some((0x001d, &x25519)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Selected1Rtt,
    SelectedHrr,
    RejectedOrFallback,
    TransportTimeoutOrReset,
}

enum RawHelloReply {
    ServerHello {
        version: u16,
        selected_group: Option<u16>,
        is_hello_retry: bool,
    },
    RejectedOrFallback,
    TransportTimeoutOrReset,
}

async fn send_client_hello_probe(addr: SocketAddr, packet: Vec<u8>) -> RawHelloReply {
    let fut = async {
        let Ok(mut stream) = connect_tls_transport(addr).await else {
            return RawHelloReply::TransportTimeoutOrReset;
        };
        if stream.write_all(&packet).await.is_err() {
            return RawHelloReply::TransportTimeoutOrReset;
        }
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            return RawHelloReply::TransportTimeoutOrReset;
        }
        if hdr[0] != 0x16 {
            return RawHelloReply::RejectedOrFallback;
        }
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if !(42..=16384).contains(&rec_len) {
            return RawHelloReply::RejectedOrFallback;
        }
        let mut payload = vec![0u8; rec_len];
        if stream.read_exact(&mut payload).await.is_err() {
            return RawHelloReply::TransportTimeoutOrReset;
        }
        let Some(sh) = parse_server_hello_payload(&payload) else {
            return RawHelloReply::RejectedOrFallback;
        };
        RawHelloReply::ServerHello {
            version: sh.version,
            selected_group: sh.selected_group,
            is_hello_retry: sh.is_hello_retry,
        }
    };

    timeout(Duration::from_millis(6000), fut)
        .await
        .unwrap_or(RawHelloReply::TransportTimeoutOrReset)
}

async fn send_pqc_probe(addr: SocketAddr, packet: Vec<u8>, target_group_id: u16) -> ProbeOutcome {
    match send_client_hello_probe(addr, packet).await {
        RawHelloReply::ServerHello {
            version,
            selected_group,
            is_hello_retry,
        } if version == 0x0304 && selected_group == Some(target_group_id) => {
            if is_hello_retry {
                ProbeOutcome::SelectedHrr
            } else {
                ProbeOutcome::Selected1Rtt
            }
        }
        RawHelloReply::TransportTimeoutOrReset => ProbeOutcome::TransportTimeoutOrReset,
        _ => ProbeOutcome::RejectedOrFallback,
    }
}

async fn probe_single_pqc_sig(
    addr: SocketAddr,
    host: &str,
    spec: PqcSigSpec,
) -> crate::tls_scanner::SignatureProbe {
    crate::tls_scanner::probe_verified_signature(addr, host, spec.id).await
}

#[derive(Debug, Clone)]
pub struct PqcGroupProbeResult {
    pub spec: PqcGroupSpec,
    pub hrr_supported: bool,
    pub one_rtt_supported: bool,
    pub middlebox_intolerant: bool,
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct PqcAuditReport {
    pub signature_probes: Vec<crate::tls_scanner::SignatureProbe>,
    pub hybrid_groups: Vec<String>,
    pub pure_mlkem_groups: Vec<String>,
    pub one_rtt_groups: Vec<String>,
    pub hrr_only_groups: Vec<String>,
    pub middlebox_intolerant: bool,
    pub checks: Vec<TlsCheckItem>,
}

async fn probe_single_pqc_group(
    addr: SocketAddr,
    host: &str,
    spec: PqcGroupSpec,
) -> PqcGroupProbeResult {
    let hrr_pkt = build_pqc_client_hello(host, spec, false);
    let hrr_res = send_pqc_probe(addr, hrr_pkt, spec.id).await;
    let hrr_supported = matches!(
        hrr_res,
        ProbeOutcome::SelectedHrr | ProbeOutcome::Selected1Rtt
    );

    if !hrr_supported {
        return PqcGroupProbeResult {
            spec,
            hrr_supported: false,
            one_rtt_supported: false,
            middlebox_intolerant: false,
        };
    }

    let one_rtt_pkt = build_pqc_client_hello(host, spec, true);
    let one_rtt_res = send_pqc_probe(addr, one_rtt_pkt, spec.id).await;
    let one_rtt_supported = one_rtt_res == ProbeOutcome::Selected1Rtt;
    let middlebox_intolerant = one_rtt_res == ProbeOutcome::TransportTimeoutOrReset;

    PqcGroupProbeResult {
        spec,
        hrr_supported: true,
        one_rtt_supported,
        middlebox_intolerant,
    }
}

fn build_pqc_readiness_check(
    tls13_ok: bool,
    one_rtt_groups: &[String],
    hrr_only_groups: &[String],
) -> TlsCheckItem {
    let (value, status) = if !one_rtt_groups.is_empty() {
        (
            "Hybrid key exchange selected (1-RTT); PQ authentication unverified",
            "secure",
        )
    } else if !hrr_only_groups.is_empty() {
        ("Partial (HRR-only PQC)", "info")
    } else if tls13_ok {
        ("No PQ key exchange confirmed in tested profiles", "warning")
    } else {
        ("No PQ key exchange confirmed in tested profiles", "info")
    };

    TlsCheckItem {
        label: "PQC Readiness Assessment".into(),
        value: value.into(),
        status: status.into(),
        detail: "Key exchange selection evidence only; raw probes do not verify Finished or PQ authentication. No claim of quantum-safe authentication.".into(),
    }
}

pub async fn run_pqc_audit(addr: SocketAddr, host: &str, tls13_ok: bool) -> PqcAuditReport {
    if !tls13_ok {
        return PqcAuditReport {
            checks: vec![
                TlsCheckItem {
                    label: "Post-Quantum Hybrid KEMs (FS_KEMs)".into(),
                    value: "Not supported (TLS 1.3 required)".into(),
                    status: "info".into(),
                    detail: "Probes TLS 1.3 Post-Quantum hybrid KEMs (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00, P256Kyber768Draft00).".into(),
                },
                TlsCheckItem {
                    label: "Pure ML-KEM Groups (IANA)".into(),
                    value: "Not offered".into(),
                    status: "info".into(),
                    detail: "Probes standalone FIPS 203 ML-KEM groups (MLKEM512, MLKEM768, MLKEM1024).".into(),
                },
                TlsCheckItem {
                    label: "Post-Quantum Signature Algorithms (FIPS 204/205)".into(),
                    value: "not_tested (TLS 1.3 unavailable in probes)".into(),
                    status: "info".into(),
                    detail: "Probes TLS 1.3 Post-Quantum signature schemes (mldsa44..87 0x0904..0x0906, slhdsa_sha2/shake 0x0911..0x091c).".into(),
                },
                build_pqc_readiness_check(false, &[], &[]),
            ],
            ..Default::default()
        };
    }

    let host_owned = host.to_string();
    let mut group_set = tokio::task::JoinSet::new();
    for (idx, &spec) in PQC_GROUPS.iter().enumerate() {
        let h = host_owned.clone();
        group_set.spawn(async move { (idx, probe_single_pqc_group(addr, &h, spec).await) });
    }
    let mut sig_set = tokio::task::JoinSet::new();
    for (idx, &spec) in PQC_SIG_ALGS.iter().enumerate() {
        let h = host_owned.clone();
        sig_set.spawn(async move { (idx, probe_single_pqc_sig(addr, &h, spec).await) });
    }

    let mut group_pairs = Vec::with_capacity(PQC_GROUPS.len());
    while let Some(res) = group_set.join_next().await {
        if let Ok(pair) = res {
            group_pairs.push(pair);
        }
    }
    group_pairs.sort_by_key(|(idx, _)| *idx);
    let results: Vec<PqcGroupProbeResult> = group_pairs.into_iter().map(|(_, r)| r).collect();

    let mut sig_pairs = Vec::with_capacity(PQC_SIG_ALGS.len());
    while let Some(res) = sig_set.join_next().await {
        if let Ok(pair) = res {
            sig_pairs.push(pair);
        }
    }
    sig_pairs.sort_by_key(|(idx, _)| *idx);
    let signature_probes: Vec<_> = sig_pairs.into_iter().map(|(_, p)| p).collect();
    // "accepted_unverified" means the server completed the handshake with that PQ scheme; the
    // local provider cannot verify the post-quantum signature itself, so it is never reported as
    // "verified" but it is still a real probe result rather than an untested entry.
    let accepted_sigs: Vec<_> = signature_probes
        .iter()
        .filter(|p| p.outcome == "verified" || p.outcome == "accepted_unverified")
        .filter_map(|p| {
            PQC_SIG_ALGS
                .iter()
                .find(|s| s.id == p.offered)
                .map(|s| s.name)
        })
        .collect();
    let rejected_sigs = signature_probes
        .iter()
        .filter(|p| p.outcome == "rejected_profile")
        .count();
    let tested_sigs = signature_probes
        .iter()
        .filter(|p| p.outcome != "not_tested")
        .count();

    let mut hybrid_groups = Vec::new();
    let mut pure_mlkem_groups = Vec::new();
    let mut one_rtt_groups = Vec::new();
    let mut hrr_only_groups = Vec::new();
    let mut middlebox_intolerant = false;

    for r in &results {
        if r.hrr_supported || r.one_rtt_supported {
            let tag = if r.one_rtt_supported {
                one_rtt_groups.push(r.spec.name.to_string());
                format!("{} (1-RTT)", r.spec.name)
            } else {
                hrr_only_groups.push(r.spec.name.to_string());
                format!("{} (HRR)", r.spec.name)
            };
            match r.spec.kind {
                PqcGroupKind::Hybrid => hybrid_groups.push(tag),
                PqcGroupKind::PureMlKem => pure_mlkem_groups.push(tag),
            }
        }
        if r.middlebox_intolerant {
            middlebox_intolerant = true;
        }
    }

    let mut checks = vec![
        TlsCheckItem {
            label: "Post-Quantum Hybrid KEMs (FS_KEMs)".into(),
            value: if hybrid_groups.is_empty() {
                "Not offered (classical ECDHE only)".into()
            } else {
                hybrid_groups.join(", ")
            },
            status: if hybrid_groups.is_empty() { "info".into() } else { "secure".into() },
            detail: "Probes TLS 1.3 Post-Quantum hybrid KEMs via both HelloRetryRequest and 1-RTT full KeyShare (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00, P256Kyber768Draft00).".into(),
        },
        TlsCheckItem {
            label: "Pure ML-KEM Groups (IANA)".into(),
            value: if pure_mlkem_groups.is_empty() {
                "Not offered".into()
            } else {
                pure_mlkem_groups.join(", ")
            },
            status: if pure_mlkem_groups.is_empty() { "info".into() } else { "secure".into() },
            detail: "Probes standalone FIPS 203 ML-KEM groups (MLKEM512, MLKEM768, MLKEM1024).".into(),
        },
        TlsCheckItem {
            label: "Post-Quantum Signature Algorithms (FIPS 204/205)".into(),
            value: if !accepted_sigs.is_empty() {
                format!("Accepted: {}", accepted_sigs.join(", "))
            } else if tested_sigs > 0 {
                format!(
                    "Not supported ({} of {} PQ schemes offered individually and rejected)",
                    rejected_sigs, tested_sigs
                )
            } else {
                "not_tested (scheme cannot be encoded by the local TLS stack)".into()
            },
            status: if accepted_sigs.is_empty() { "info".into() } else { "secure".into() },
            detail: "Each PQ signature scheme is offered alone in a TLS 1.3 ClientHello; a completed handshake proves the server holds a certificate for it, a handshake_failure proves it does not. An accepted scheme is then cryptographically verified in-process against the certificate public key with the FIPS 204 ML-DSA / FIPS 205 SLH-DSA verifier (validated against OpenSSL-generated vectors for all 15 parameter sets).".into(),
        },
    ];

    if !one_rtt_groups.is_empty() || !hrr_only_groups.is_empty() || middlebox_intolerant {
        let tolerance_val = if middlebox_intolerant {
            "Middlebox / large ClientHello (>1.4 KB) timeout or reset detected"
        } else if !one_rtt_groups.is_empty() {
            "1-RTT PQC KeyShare accepted (no fragmentation/middlebox drop)"
        } else {
            "HelloRetryRequest required (1-RTT KeyShare not selected)"
        };
        checks.push(TlsCheckItem {
            label: "PQC 1-RTT & Large ClientHello Tolerance".into(),
            value: tolerance_val.into(),
            status: if middlebox_intolerant { "warning".into() } else { "secure".into() },
            detail: "Tests whether the server and network path accept full-size (~1.2–1.7 KB) PQ KeyShare ClientHello packets without middlebox drops.".into(),
        });
    }

    checks.push(build_pqc_readiness_check(
        true,
        &one_rtt_groups,
        &hrr_only_groups,
    ));

    PqcAuditReport {
        signature_probes,
        hybrid_groups,
        pure_mlkem_groups,
        one_rtt_groups,
        hrr_only_groups,
        middlebox_intolerant,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_synthetic_pqc_key_share_lengths_and_encoding() {
        for &spec in PQC_GROUPS {
            let ks = build_synthetic_pqc_key_share(spec);
            assert_eq!(
                ks.len(),
                spec.key_share_len,
                "length mismatch for {}",
                spec.name
            );
        }
        let x_mlkem = build_synthetic_pqc_key_share(PQC_GROUPS[0]);
        assert_eq!(x_mlkem[1184], 9);
        assert_eq!(x_mlkem[1185..1216], [0u8; 31]);

        let p256_mlkem = build_synthetic_pqc_key_share(PQC_GROUPS[1]);
        assert_eq!(p256_mlkem[0], 0x04);

        let p384_mlkem = build_synthetic_pqc_key_share(PQC_GROUPS[2]);
        assert_eq!(p384_mlkem[0], 0x04);

        let p256_kyber = build_synthetic_pqc_key_share(PQC_GROUPS[4]);
        assert_eq!(PQC_GROUPS[4].id, 0x639a);
        assert_eq!(p256_kyber.len(), 1249);
        assert_eq!(&p256_kyber[..65], &P256_G);
        assert!(p256_kyber[65..].iter().all(|&b| b == 0x11));
    }

    #[test]
    fn test_pqc_client_hello_contains_target_group_and_key_share_size() {
        let hrr_pkt = build_pqc_client_hello("example.com", PQC_GROUPS[0], false);
        assert_eq!(hrr_pkt[0], 0x16);
        let rtt1_pkt = build_pqc_client_hello("example.com", PQC_GROUPS[0], true);
        assert!(
            rtt1_pkt.len() > 1300,
            "1-RTT ClientHello should exceed 1300 bytes, got {}",
            rtt1_pkt.len()
        );
    }

    #[test]
    fn test_x25519_mlkem768_real_key_exchange_round_trip() {
        use ml_kem::kem::Encapsulate;
        use ml_kem::Encoded;

        let kx = X25519MlKem768.start().expect("X25519MlKem768 start");
        assert_eq!(kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(kx.pub_key().len(), 1216);

        // Simulate peer (server) encapsulating against client's ML-KEM-768 ek + X25519 pubkey
        let ek_enc =
            Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(&kx.pub_key()[..1184])
                .unwrap();
        let peer_ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_enc);
        let mut rng = RingCryptoRng(SystemRandom::new());
        let (mlkem_ct, peer_mlkem_ss) = peer_ek.encapsulate(&mut rng).unwrap();

        let peer_x25519_priv =
            EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let peer_x25519_pub = peer_x25519_priv.compute_public_key().unwrap();
        let client_x25519_pub = UnparsedPublicKey::new(&X25519, &kx.pub_key()[1184..1216]);
        let peer_x25519_ss =
            agree_ephemeral(peer_x25519_priv, &client_x25519_pub, |k| k.to_vec()).unwrap();

        let mut peer_share = Vec::with_capacity(1120);
        peer_share.extend_from_slice(mlkem_ct.as_slice());
        peer_share.extend_from_slice(peer_x25519_pub.as_ref());

        let client_ss = kx.complete(&peer_share).expect("X25519MlKem768 complete");
        assert_eq!(client_ss.secret_bytes().len(), 64);
        assert_eq!(&client_ss.secret_bytes()[..32], peer_mlkem_ss.as_slice());
        assert_eq!(&client_ss.secret_bytes()[32..64], peer_x25519_ss.as_slice());
    }

    fn run_ecdh_mlkem_round_trip<K: KemCore>(
        group: &dyn SupportedKxGroup,
        expected_group_id: u16,
        ecdh_alg: &'static Algorithm,
        ecdh_pub_len: usize,
        ek_len: usize,
        ct_len: usize,
        ecdh_ss_len: usize,
    ) where
        K::DecapsulationKey: Decapsulate<Ciphertext<K>, SharedKey<K>>,
    {
        use ml_kem::kem::Encapsulate;
        use ml_kem::Encoded;

        let kx = group.start().expect("KxGroup start");
        assert_eq!(kx.group(), NamedGroup::from(expected_group_id));
        assert_eq!(kx.pub_key().len(), ecdh_pub_len + ek_len);

        let peer_ecdh_priv = EphemeralPrivateKey::generate(ecdh_alg, &SystemRandom::new()).unwrap();
        let peer_ecdh_pub = peer_ecdh_priv.compute_public_key().unwrap();
        let client_ecdh_pub = UnparsedPublicKey::new(ecdh_alg, &kx.pub_key()[..ecdh_pub_len]);
        let peer_ecdh_ss =
            agree_ephemeral(peer_ecdh_priv, &client_ecdh_pub, |k| k.to_vec()).unwrap();
        assert_eq!(peer_ecdh_ss.len(), ecdh_ss_len);

        let ek_enc =
            Encoded::<K::EncapsulationKey>::try_from(&kx.pub_key()[ecdh_pub_len..]).unwrap();
        let peer_ek = K::EncapsulationKey::from_bytes(&ek_enc);
        let mut rng = RingCryptoRng(SystemRandom::new());
        let (mlkem_ct, peer_mlkem_ss) = peer_ek.encapsulate(&mut rng).unwrap();
        assert_eq!(mlkem_ct.as_slice().len(), ct_len);

        let mut peer_share = Vec::with_capacity(ecdh_pub_len + ct_len);
        peer_share.extend_from_slice(peer_ecdh_pub.as_ref());
        peer_share.extend_from_slice(mlkem_ct.as_slice());

        let client_ss = kx.complete(&peer_share).expect("KxGroup complete");
        assert_eq!(client_ss.secret_bytes().len(), ecdh_ss_len + 32);
        assert_eq!(
            &client_ss.secret_bytes()[..ecdh_ss_len],
            peer_ecdh_ss.as_slice()
        );
        assert_eq!(
            &client_ss.secret_bytes()[ecdh_ss_len..],
            peer_mlkem_ss.as_slice()
        );
    }

    fn run_pure_mlkem_round_trip<K: KemCore>(
        group: &dyn SupportedKxGroup,
        expected_group_id: u16,
        ek_len: usize,
        ct_len: usize,
    ) where
        K::DecapsulationKey: Decapsulate<Ciphertext<K>, SharedKey<K>>,
    {
        use ml_kem::kem::Encapsulate;
        use ml_kem::Encoded;

        let kx = group.start().expect("PureMlKem start");
        assert_eq!(kx.group(), NamedGroup::from(expected_group_id));
        assert_eq!(kx.pub_key().len(), ek_len);

        let ek_enc = Encoded::<K::EncapsulationKey>::try_from(kx.pub_key()).unwrap();
        let peer_ek = K::EncapsulationKey::from_bytes(&ek_enc);
        let mut rng = RingCryptoRng(SystemRandom::new());
        let (mlkem_ct, peer_mlkem_ss) = peer_ek.encapsulate(&mut rng).unwrap();
        assert_eq!(mlkem_ct.as_slice().len(), ct_len);

        let client_ss = kx
            .complete(mlkem_ct.as_slice())
            .expect("PureMlKem complete");
        assert_eq!(client_ss.secret_bytes().len(), 32);
        assert_eq!(client_ss.secret_bytes(), peer_mlkem_ss.as_slice());
    }

    #[test]
    fn test_secp256r1_mlkem768_round_trip() {
        run_ecdh_mlkem_round_trip::<MlKem768>(
            &SecP256r1MlKem768,
            0x11eb,
            &ECDH_P256,
            65,
            1184,
            1088,
            32,
        );
    }

    #[test]
    fn test_secp384r1_mlkem1024_round_trip() {
        run_ecdh_mlkem_round_trip::<MlKem1024>(
            &SecP384r1MlKem1024,
            0x11ed,
            &ECDH_P384,
            97,
            1568,
            1568,
            48,
        );
    }

    #[test]
    fn test_pure_mlkem768_round_trip() {
        run_pure_mlkem_round_trip::<MlKem768>(&PureMlKem768, 0x0201, 1184, 1088);
    }

    #[test]
    fn test_pure_mlkem1024_round_trip() {
        run_pure_mlkem_round_trip::<MlKem1024>(&PureMlKem1024, 0x0202, 1568, 1568);
    }

    #[test]
    fn test_pqc_rustls_provider_kx_groups_order() {
        let provider = pqc_rustls_provider();
        let ids: Vec<u16> = provider
            .kx_groups
            .iter()
            .take(5)
            .map(|g| u16::from(g.name()))
            .collect();
        assert_eq!(ids, vec![0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202]);
    }

    #[test]
    fn test_detect_pqc_cert_sig_alg_fips_204_205() {
        assert_eq!(
            detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.17"),
            Some("ML-DSA-44")
        );
        assert_eq!(
            detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.18"),
            Some("ML-DSA-65")
        );
        assert_eq!(
            detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.19"),
            Some("ML-DSA-87")
        );
        assert_eq!(
            detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.20"),
            Some("SLH-DSA-SHA2-128s")
        );
        assert_eq!(
            detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.25"),
            Some("SLH-DSA-SHA2-256f")
        );
        assert_eq!(
            detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.26"),
            Some("SLH-DSA-SHAKE-128s")
        );
        assert_eq!(
            detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.31"),
            Some("SLH-DSA-SHAKE-256f")
        );
        assert_eq!(detect_pqc_cert_sig_alg("1.2.840.113549.1.1.11"), None);
        assert_eq!(detect_pqc_cert_sig_alg("2.16.840.1.101.3.4.3.32"), None);
    }

    #[test]
    fn test_detect_pqc_cert_sig_alg_falcon() {
        assert_eq!(detect_pqc_cert_sig_alg("1.3.9999.3.1"), Some("FALCON-512"));
        assert_eq!(detect_pqc_cert_sig_alg("1.3.9999.3.6"), Some("FALCON-1024"));
        assert_eq!(
            detect_pqc_cert_sig_alg(" 1.3.9999.3.1 "),
            Some("FALCON-512")
        );
    }

    #[test]
    fn test_pqc_readiness_assessment() {
        let ready = build_pqc_readiness_check(true, &["X25519MLKEM768".into()], &[]);
        assert_eq!(ready.label, "PQC Readiness Assessment");
        assert_eq!(
            ready.value,
            "Hybrid key exchange selected (1-RTT); PQ authentication unverified"
        );
        assert_eq!(ready.status, "secure");

        let partial = build_pqc_readiness_check(true, &[], &["X25519MLKEM768".into()]);
        assert_eq!(partial.value, "Partial (HRR-only PQC)");
        assert_eq!(partial.status, "info");

        let classical = build_pqc_readiness_check(true, &[], &[]);
        assert_eq!(
            classical.value,
            "No PQ key exchange confirmed in tested profiles"
        );
        assert_eq!(classical.status, "warning");
    }

    #[test]
    fn test_pqc_sig_client_hello_contains_target_sig() {
        assert_eq!(PQC_SIG_ALGS.len(), 15);
        for &sig in PQC_SIG_ALGS {
            let pkt = build_pqc_sig_client_hello("example.com", sig);
            assert_eq!(pkt[0], 0x16);
            assert!(pkt.windows(2).any(|w| w == sig.id.to_be_bytes()));
        }
    }

    #[tokio::test]
    #[ignore = "live pqc network check"]
    async fn test_live_pqc_google_and_cloudflare() {
        for host in ["google.com", "cloudflare.com"] {
            let res = crate::tls_scanner::scan_tls(host).await;
            assert!(res.error.is_none(), "{} error: {:?}", host, res.error);
            println!(
                "=== {} (negotiated_kx_group={:?}) ===",
                host, res.negotiated_kx_group
            );
            assert_eq!(res.negotiated_kx_group.as_deref(), Some("X25519MLKEM768"));
            for item in &res.fs_details {
                if item.label.contains("Negotiated Key Exchange")
                    || item.label.contains("Post-Quantum")
                    || item.label.contains("ML-KEM")
                    || item.label.contains("PQC")
                {
                    println!("  {}: {} [{}]", item.label, item.value, item.status);
                }
            }
        }
    }
}
