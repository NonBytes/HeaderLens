use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use ml_kem::kem::Decapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::{Error as RustlsError, NamedGroup, PeerMisbehaved, ProtocolVersion};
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
        self.0
            .fill(dest)
            .map_err(|_| rand_core::Error::from(std::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap()))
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

pub fn pqc_rustls_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut kx_groups: Vec<&'static dyn SupportedKxGroup> = Vec::with_capacity(provider.kx_groups.len() + 1);
    kx_groups.push(&X25519MlKem768);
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
    0x04,
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
    0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
    0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
    0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
    0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

// Valid NIST P-384 uncompressed generator point G (97 bytes)
const P384_G: [u8; 97] = [
    0x04,
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37,
    0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98,
    0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c,
    0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f,
    0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c,
    0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d,
    0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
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
        0x11eb => {
            // P-256 (65) || ML-KEM-768 (1184)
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

fn build_pqc_client_hello(host: &str, spec: PqcGroupSpec, include_key_share: bool) -> Vec<u8> {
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

    // 0x000a: supported_groups (target PQ group + classical fallback so server doesn't abort early)
    let groups = [spec.id, 0x001d, 0x0017];
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        extensions.extend_from_slice(&g.to_be_bytes());
    }

    // 0x000d: signature_algorithms
    let sigs: [u16; 9] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807];
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
    for s in sigs {
        extensions.extend_from_slice(&s.to_be_bytes());
    }

    // 0x002b: supported_versions = TLS 1.3 (0x0304)
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 0x0033: key_share (either empty for HRR probe, or full synthetic PQ KeyShare for 1-RTT probe)
    if include_key_share {
        let ks = build_synthetic_pqc_key_share(spec);
        let entry_len = 4 + ks.len();
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&((entry_len + 2) as u16).to_be_bytes());
        extensions.extend_from_slice(&(entry_len as u16).to_be_bytes());
        extensions.extend_from_slice(&spec.id.to_be_bytes());
        extensions.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&ks);
    } else {
        extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x00, 0x00]);
    }

    let ciphers: [u16; 4] = [0x1302, 0x1301, 0x1303, 0x1304];
    let mut body = Vec::with_capacity(64 + extensions.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    let random: [u8; 32] = [
        0x70, 0x71, 0x63, 0x2d, 0x68, 0x65, 0x61, 0x64,
        0x65, 0x72, 0x6c, 0x65, 0x6e, 0x73, 0x31, 0x33,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Selected1Rtt,
    SelectedHrr,
    RejectedOrFallback,
    TransportTimeoutOrReset,
}

async fn send_pqc_probe(addr: SocketAddr, packet: Vec<u8>, target_group_id: u16) -> ProbeOutcome {
    let fut = async {
        let Ok(mut stream) = connect_tls_transport(addr).await else {
            return ProbeOutcome::TransportTimeoutOrReset;
        };
        if stream.write_all(&packet).await.is_err() {
            return ProbeOutcome::TransportTimeoutOrReset;
        }
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() {
            return ProbeOutcome::TransportTimeoutOrReset;
        }
        if hdr[0] != 0x16 {
            return ProbeOutcome::RejectedOrFallback;
        }
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len < 42 || rec_len > 16384 {
            return ProbeOutcome::RejectedOrFallback;
        }
        let mut payload = vec![0u8; rec_len];
        if stream.read_exact(&mut payload).await.is_err() {
            return ProbeOutcome::TransportTimeoutOrReset;
        }
        let Some(sh) = parse_server_hello_payload(&payload) else {
            return ProbeOutcome::RejectedOrFallback;
        };
        if sh.version == 0x0304 && sh.selected_group == Some(target_group_id) {
            if sh.is_hello_retry {
                ProbeOutcome::SelectedHrr
            } else {
                ProbeOutcome::Selected1Rtt
            }
        } else {
            ProbeOutcome::RejectedOrFallback
        }
    };

    timeout(Duration::from_millis(6000), fut)
        .await
        .unwrap_or(ProbeOutcome::TransportTimeoutOrReset)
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
    pub hybrid_groups: Vec<String>,
    pub pure_mlkem_groups: Vec<String>,
    pub one_rtt_groups: Vec<String>,
    pub hrr_only_groups: Vec<String>,
    pub middlebox_intolerant: bool,
    pub checks: Vec<TlsCheckItem>,
}

async fn probe_single_pqc_group(addr: SocketAddr, host: &str, spec: PqcGroupSpec) -> PqcGroupProbeResult {
    let hrr_pkt = build_pqc_client_hello(host, spec, false);
    let hrr_res = send_pqc_probe(addr, hrr_pkt, spec.id).await;
    let hrr_supported = matches!(hrr_res, ProbeOutcome::SelectedHrr | ProbeOutcome::Selected1Rtt);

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

pub async fn run_pqc_audit(addr: SocketAddr, host: &str, tls13_ok: bool) -> PqcAuditReport {
    if !tls13_ok {
        return PqcAuditReport {
            checks: vec![
                TlsCheckItem {
                    label: "Post-Quantum Hybrid KEMs (FS_KEMs)".into(),
                    value: "Not supported (TLS 1.3 required)".into(),
                    status: "info".into(),
                    detail: "Probes TLS 1.3 Post-Quantum hybrid KEMs (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00).".into(),
                },
                TlsCheckItem {
                    label: "Pure ML-KEM Groups (IANA)".into(),
                    value: "Not offered".into(),
                    status: "info".into(),
                    detail: "Probes standalone FIPS 203 ML-KEM groups (MLKEM512, MLKEM768, MLKEM1024).".into(),
                },
            ],
            ..Default::default()
        };
    }

    let (r0, r1, r2, r3, r4, r5, r6) = tokio::join!(
        probe_single_pqc_group(addr, host, PQC_GROUPS[0]),
        probe_single_pqc_group(addr, host, PQC_GROUPS[1]),
        probe_single_pqc_group(addr, host, PQC_GROUPS[2]),
        probe_single_pqc_group(addr, host, PQC_GROUPS[3]),
        probe_single_pqc_group(addr, host, PQC_GROUPS[4]),
        probe_single_pqc_group(addr, host, PQC_GROUPS[5]),
        probe_single_pqc_group(addr, host, PQC_GROUPS[6]),
    );

    let results = [r0, r1, r2, r3, r4, r5, r6];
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
            detail: "Probes TLS 1.3 Post-Quantum hybrid KEMs via both HelloRetryRequest and 1-RTT full KeyShare (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00).".into(),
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

    PqcAuditReport {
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
            assert_eq!(ks.len(), spec.key_share_len, "length mismatch for {}", spec.name);
        }
        let x_mlkem = build_synthetic_pqc_key_share(PQC_GROUPS[0]);
        assert_eq!(x_mlkem[1184], 9);
        assert_eq!(x_mlkem[1185..1216], [0u8; 31]);

        let p256_mlkem = build_synthetic_pqc_key_share(PQC_GROUPS[1]);
        assert_eq!(p256_mlkem[0], 0x04);

        let p384_mlkem = build_synthetic_pqc_key_share(PQC_GROUPS[2]);
        assert_eq!(p384_mlkem[0], 0x04);
    }

    #[test]
    fn test_pqc_client_hello_contains_target_group_and_key_share_size() {
        let hrr_pkt = build_pqc_client_hello("example.com", PQC_GROUPS[0], false);
        assert_eq!(hrr_pkt[0], 0x16);
        let rtt1_pkt = build_pqc_client_hello("example.com", PQC_GROUPS[0], true);
        assert!(rtt1_pkt.len() > 1300, "1-RTT ClientHello should exceed 1300 bytes, got {}", rtt1_pkt.len());
    }

    #[test]
    fn test_x25519_mlkem768_real_key_exchange_round_trip() {
        use ml_kem::kem::Encapsulate;
        use ml_kem::Encoded;

        let kx = X25519MlKem768.start().expect("X25519MlKem768 start");
        assert_eq!(kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(kx.pub_key().len(), 1216);

        // Simulate peer (server) encapsulating against client's ML-KEM-768 ek + X25519 pubkey
        let ek_enc = Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(&kx.pub_key()[..1184]).unwrap();
        let peer_ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_enc);
        let mut rng = RingCryptoRng(SystemRandom::new());
        let (mlkem_ct, peer_mlkem_ss) = peer_ek.encapsulate(&mut rng).unwrap();

        let peer_x25519_priv = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let peer_x25519_pub = peer_x25519_priv.compute_public_key().unwrap();
        let client_x25519_pub = UnparsedPublicKey::new(&X25519, &kx.pub_key()[1184..1216]);
        let peer_x25519_ss = agree_ephemeral(peer_x25519_priv, &client_x25519_pub, |k| k.to_vec()).unwrap();

        let mut peer_share = Vec::with_capacity(1120);
        peer_share.extend_from_slice(mlkem_ct.as_slice());
        peer_share.extend_from_slice(peer_x25519_pub.as_ref());

        let client_ss = kx.complete(&peer_share).expect("X25519MlKem768 complete");
        assert_eq!(client_ss.secret_bytes().len(), 64);
        assert_eq!(&client_ss.secret_bytes()[..32], peer_mlkem_ss.as_slice());
        assert_eq!(&client_ss.secret_bytes()[32..64], peer_x25519_ss.as_slice());
    }

    #[tokio::test]
    #[ignore = "live pqc network check"]
    async fn test_live_pqc_google_and_cloudflare() {
        for host in ["google.com", "cloudflare.com"] {
            let res = crate::tls_scanner::scan_tls(host).await;
            assert!(res.error.is_none(), "{} error: {:?}", host, res.error);
            println!("=== {} (negotiated_kx_group={:?}) ===", host, res.negotiated_kx_group);
            assert_eq!(res.negotiated_kx_group.as_deref(), Some("X25519MLKEM768"));
            for item in &res.fs_details {
                if item.label.contains("Negotiated Key Exchange") || item.label.contains("Post-Quantum") || item.label.contains("ML-KEM") || item.label.contains("PQC") {
                    println!("  {}: {} [{}]", item.label, item.value, item.status);
                }
            }
        }
    }
}
