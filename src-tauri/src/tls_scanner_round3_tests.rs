use super::*;

#[derive(Debug)]
struct CorruptKey(Arc<dyn rustls::sign::SigningKey>);
#[derive(Debug)]
struct CorruptSigner(Box<dyn rustls::sign::Signer>);
impl rustls::sign::SigningKey for CorruptKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        self.0
            .choose_scheme(offered)
            .map(|s| Box::new(CorruptSigner(s)) as Box<dyn rustls::sign::Signer>)
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.0.algorithm()
    }
}
impl rustls::sign::Signer for CorruptSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut sig = self.0.sign(message)?;
        sig[0] ^= 1;
        Ok(sig)
    }
    fn scheme(&self) -> rustls::SignatureScheme {
        self.0.scheme()
    }
}
#[derive(Debug)]
struct FixtureResolver(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for FixtureResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if hello.signature_schemes().len() == 1 {
            Some(self.0.clone())
        } else {
            None
        }
    }
}
#[derive(Debug)]
struct ForgetSessions;
impl rustls::server::StoresServerSessions for ForgetSessions {
    fn put(&self, _: Vec<u8>, _: Vec<u8>) -> bool {
        true
    }
    fn get(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn take(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn can_cache(&self) -> bool {
        true
    }
}
async fn controlled_tls_server(
    version: &'static rustls::SupportedProtocolVersion,
    cache: bool,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    controlled_tls_server_options(version, cache, false, false, false).await
}
async fn controlled_tls_server_options(
    version: &'static rustls::SupportedProtocolVersion,
    cache: bool,
    ec: bool,
    corrupt: bool,
    forget: bool,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let cert = rustls::pki_types::CertificateDer::from(
        include_bytes!("../../tests/fixtures/tls/cert.der").to_vec(),
    );
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        include_bytes!("../../tests/fixtures/tls/key.der").to_vec(),
    ));
    let (cert, key) = if ec {
        (
            rustls::pki_types::CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls/ec-cert.der").to_vec(),
            ),
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../../tests/fixtures/tls/ec-key.der").to_vec(),
            )),
        )
    } else {
        (cert, key)
    };
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let cert_copy = cert.clone();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[version])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    if cache {
        cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(32);
    } else {
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    }
    if forget {
        cfg.session_storage = Arc::new(ForgetSessions);
    }
    if corrupt {
        cfg.cert_resolver = Arc::new(FixtureResolver(Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert_copy],
            Arc::new(CorruptKey(signing_key)),
        ))));
    }
    // Default ticketer is disabled; positive TLS 1.2 fixture is stateful cache only.
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let a = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = a.accept(tcp).await {
                    let mut buf = [0; 128];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (addr, task)
}

#[tokio::test]
async fn session_id_cache_positive_negative_and_protocol_error() {
    let (addr, server) = controlled_tls_server(&rustls::version::TLS12, true).await;
    let p = probe_tls12_session_id_resumption(addr, "localhost", &[]).await;
    // Failure messages must not dump the probe struct: it carries the TLS session IDs, which
    // CodeQL (rightly) treats as sensitive material in a log line.
    assert_eq!(p.id_assigned, Some(true), "server must assign a session ID");
    assert!(p.resumption_attempted);
    assert_eq!(p.resumed, Some(true), "second handshake must resume");
    assert_eq!(p.abbreviated_handshake, Some(true));
    assert!(p.tickets_disabled);
    assert_eq!(p.assigned_id, p.echoed_id);
    server.abort();
    let (addr, server) = controlled_tls_server(&rustls::version::TLS12, false).await;
    let p = probe_tls12_session_id_resumption(addr, "localhost", &[]).await;
    assert_eq!(
        p.id_assigned,
        Some(false),
        "server must not assign a session ID"
    );
    assert_ne!(
        p.resumed,
        Some(true),
        "must not claim resumption without an assigned ID"
    );
    // The probe result carries TLS session IDs; even a single field of it must not reach a log
    // line (rust/cleartext-logging taints the whole struct).
    assert!(p.error.is_none(), "probe must not error");
    server.abort();
    let (addr, server) = controlled_tls_server(&rustls::version::TLS13, true).await;
    let p = probe_tls12_session_id_resumption(addr, "localhost", &[]).await;
    assert_eq!(p.id_assigned, None);
    assert_eq!(p.resumed, None);
    assert!(p.error.is_some());
    assert_eq!(p.summary(), "inconclusive");
    server.abort();
}

#[tokio::test]
async fn signature_proofs_require_selected_verified_completed_handshake() {
    let (addr, server) = controlled_tls_server(&rustls::version::TLS13, true).await;
    for scheme in [0x0804, 0x0805, 0x0806] {
        let p = probe_verified_signature(addr, "localhost", scheme).await;
        assert_eq!(p.outcome, "verified", "{p:?}");
        assert_eq!(p.selected, Some(scheme));
        assert!(p.signature_verified && p.handshake_completed);
        assert_eq!(p.certificate_sha256.len(), 64);
        assert_eq!(p.certificate_key, "1.2.840.113549.1.1.1");
    }
    let rejected = probe_verified_signature(addr, "localhost", 0x0403).await;
    assert!(!rejected.signature_verified && !rejected.handshake_completed);
    assert_ne!(rejected.outcome, "verified");
    assert!(rejected.error.is_some());
    // Post-quantum schemes are no longer skipped: the probe offers them on the wire even though
    // the local provider cannot verify the signature. This fixture server has no ML-DSA
    // certificate, so the probe must record a real rejection instead of "not_tested".
    let pq = probe_verified_signature(addr, "localhost", 0x0904).await;
    assert_eq!(pq.outcome, "rejected_profile", "{pq:?}");
    assert!(!pq.signature_verified && !pq.handshake_completed);
    assert_ne!(pq.outcome, "verified");
    assert_ne!(pq.outcome, "not_tested");
    server.abort();
    let (addr, server) = controlled_tls_server(&rustls::version::TLS12, true).await;
    let fallback = probe_verified_signature(addr, "localhost", 0x0804).await;
    assert!(!fallback.handshake_completed);
    assert_ne!(fallback.outcome, "verified");
    server.abort();
}

#[tokio::test]
async fn malformed_transport_is_unknown_not_negative() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0; 4096];
                let _ = sock.read(&mut b).await;
                let _ = sock.write_all(b"not a TLS record").await;
            });
        }
    });
    let p = probe_tls12_session_id_resumption(addr, "localhost", &[]).await;
    assert_eq!(p.id_assigned, None);
    assert_eq!(p.resumed, None);
    assert!(p.error.is_some());
    let p = probe_verified_signature(addr, "localhost", 0x0804).await;
    assert!(!p.handshake_completed);
    assert_eq!(p.outcome, "inconclusive");
    assert!(p.error.is_some());
    server.abort();
}

#[tokio::test]
async fn assigned_id_is_not_resumption_and_invalid_signature_is_not_support() {
    let (addr, server) =
        controlled_tls_server_options(&rustls::version::TLS12, true, false, false, true).await;
    let p = probe_tls12_session_id_resumption(addr, "localhost", &[]).await;
    assert_eq!(p.id_assigned, Some(true));
    assert!(p.resumption_attempted);
    assert_eq!(p.resumed, Some(false));
    assert_eq!(p.abbreviated_handshake, Some(false));
    assert_eq!(p.offered_id, p.assigned_id);
    server.abort();
    let (addr, server) =
        controlled_tls_server_options(&rustls::version::TLS13, true, true, false, false).await;
    let p = probe_verified_signature(addr, "localhost", 0x0403).await;
    assert_eq!(p.outcome, "verified");
    assert_eq!(p.selected, Some(0x0403));
    assert_eq!(p.certificate_key, "1.2.840.10045.2.1");
    server.abort();
    let (addr, server) =
        controlled_tls_server_options(&rustls::version::TLS13, true, false, true, false).await;
    let p = probe_verified_signature(addr, "localhost", 0x0804).await;
    assert_eq!(p.selected, Some(0x0804));
    assert!(!p.signature_verified && !p.handshake_completed);
    assert_eq!(p.outcome, "inconclusive");
    assert!(p.error.is_some());
    server.abort();
}

#[tokio::test]
#[ignore = "live pinned endpoint verification; never a golden test"]
async fn live_round3_pinned_probe_evidence() {
    let addr = "104.16.133.229:443".parse().unwrap();
    let sid = probe_tls12_session_id_resumption(addr, "cloudflare.com", &[]).await;
    let mut signatures = Vec::new();
    for scheme in [0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0807, 0x0904] {
        signatures.push(probe_verified_signature(addr, "cloudflare.com", scheme).await);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"session_id_probe":sid,"signature_probes":signatures})
        )
        .unwrap()
    );
}

#[test]
fn round3_scoring_and_certificate_regression_from_fixture() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/round3-reference.json")).unwrap();
    let report: TlsScanResult = serde_json::from_value(fixture["headerlens"].clone()).unwrap();
    assert_eq!(
        compute_2009r_protocol_score(true, true, true, true, false, false),
        95
    );
    assert_eq!(compute_2009r_cipher_score(&report.accepted_ciphers), 90);
    assert_eq!(compute_2009r_weighted_scores(95, 90, 90), (28, 27, 36, 91));
    assert_eq!(report.certificates.len(), 2);
    assert_eq!(report.cert_chains.len(), 2);
    for (cert, chain) in report.certificates.iter().zip(report.cert_chains.iter()) {
        assert!(!cert.sha256_fingerprint.is_empty());
        assert_eq!(chain.len(), 3);
    }
    assert!(report
        .vulnerabilities
        .iter()
        .all(|v| match v.status.as_str() {
            "vulnerable" => v.vulnerable == Some(true),
            "not_vulnerable" => v.vulnerable == Some(false),
            _ => v.vulnerable.is_none(),
        }));
}

async fn wire_reply_server(reply: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut header = [0; 5];
        sock.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut ch = vec![0; len];
        sock.read_exact(&mut ch).await.unwrap();
        assert!(ch.windows(2).any(|x| x == [0x56, 0x00]));
        // Fragment at a record boundary and within alert payload.
        for byte in reply {
            sock.write_all(&[byte]).await.unwrap();
            tokio::task::yield_now().await;
        }
    });
    (addr, task)
}
#[tokio::test]
async fn fallback_requires_exact_alert_and_distinguishes_error() {
    let (addr, server) = wire_reply_server(vec![21, 3, 3, 0, 2, 2, 86]).await;
    assert_eq!(
        probe_fallback_scsv_supported(addr, "localhost", 0x0303).await,
        Ok(true)
    );
    server.await.unwrap();
    let mut body = vec![2, 0, 0, 38, 3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0xc0, 0x2f, 0]);
    let mut reply = vec![22, 3, 3, 0, body.len() as u8];
    reply.extend(body);
    let (addr, server) = wire_reply_server(reply).await;
    assert_eq!(
        probe_fallback_scsv_supported(addr, "localhost", 0x0303).await,
        Ok(false)
    );
    server.await.unwrap();
    let (addr, server) = wire_reply_server(vec![21, 3, 3, 0, 2, 2, 40]).await;
    assert!(probe_fallback_scsv_supported(addr, "localhost", 0x0303)
        .await
        .is_err());
    server.await.unwrap();
    let (addr, server) = wire_reply_server(vec![]).await;
    assert!(probe_fallback_scsv_supported(addr, "localhost", 0x0303)
        .await
        .is_err());
    server.await.unwrap();
}
#[tokio::test]
async fn stalled_probes_keep_timeout_as_unknown() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(8)).await;
                drop(sock);
            });
        }
    });
    let (id, sig, fallback) = tokio::join!(
        probe_tls12_session_id_resumption(addr, "localhost", &[]),
        probe_verified_signature(addr, "localhost", 0x0804),
        probe_fallback_scsv_supported(addr, "localhost", 0x0303)
    );
    assert_eq!(id.id_assigned, None);
    assert_eq!(id.resumed, None);
    assert!(id.error.unwrap().contains("timeout"));
    assert!(!sig.signature_verified && !sig.handshake_completed);
    assert!(sig.error.unwrap().contains("timeout"));
    assert!(fallback.unwrap_err().contains("timeout"));
    server.abort();
}

#[tokio::test]
async fn cipher_inventory_uses_rejection_and_preserves_transport_errors() {
    let (addr, server) = controlled_tls_server(&rustls::version::TLS12, true).await;
    let p = peel_accepted_ciphers(
        addr,
        "localhost",
        0x0301,
        0x0303,
        0x0303,
        false,
        &[0xc02f, 0xc030],
    )
    .await;
    assert!(p.complete, "{p:?}");
    let mut accepted = p.accepted;
    accepted.sort();
    assert_eq!(accepted, vec![0xc02f, 0xc030]);
    let p =
        peel_accepted_ciphers(addr, "localhost", 0x0301, 0x0303, 0x0303, false, &[0x000a]).await;
    assert!(p.complete && p.accepted.is_empty());
    assert_eq!(p.outcome, "remaining_candidates_rejected");
    server.abort();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut b = [0; 4096];
        let _ = sock.read(&mut b).await;
        let _ = sock.write_all(b"bad record").await;
    });
    let p =
        peel_accepted_ciphers(addr, "localhost", 0x0301, 0x0303, 0x0303, false, &[0xc02f]).await;
    assert!(!p.complete);
    assert!(p.error.is_some());
    server.await.unwrap();
}

#[test]
fn four_disputed_client_profiles_are_explicitly_incomparable() {
    let simulations = build_client_simulations(
        &[0x1301, 0x1302, 0x1303],
        &[0xc02f, 0xc02b],
        &[],
        &[0xc013, 0x002f],
        false,
        true,
    );
    for id in ["android_x", "ie_8_win7", "java_11", "libressl_336"] {
        let p = simulations.iter().find(|p| p.id == id).unwrap();
        assert_eq!(p.comparison_status, "not_comparable");
        assert_eq!(p.profile_version, "headerlens-intersection-v1");
        assert!(p.comparison_reason.contains("not modeled or sent"));
        assert!(!p.offered_ciphers.is_empty());
    }
}

#[test]
fn verdict_migration_preserves_unknown_and_potential() {
    let original = build_robot_vuln(&["TLS_RSA_WITH_AES_128_CBC_SHA".into()]);
    let mut legacy = serde_json::to_value(&original).unwrap();
    legacy.as_object_mut().unwrap().remove("status");
    legacy["vulnerable"] = true.into();
    legacy["summary"] = "Potential surface — static RSA suites".into();
    let migrated: TlsVulnItem = serde_json::from_value(legacy).unwrap();
    assert_eq!(migrated.status, "potentially_vulnerable");
    assert_eq!(migrated.vulnerable, None);

    // A status-less record produced by the current ROBOT builder must migrate to the verdict its
    // own summary states (inconclusive), not to the historical potentially_vulnerable default.
    let mut current =
        serde_json::to_value(build_robot_vuln(&["TLS_RSA_WITH_AES_128_CBC_SHA".into()])).unwrap();
    current.as_object_mut().unwrap().remove("status");
    let migrated: TlsVulnItem = serde_json::from_value(current).unwrap();
    assert_eq!(migrated.status, "inconclusive");
    assert_eq!(migrated.vulnerable, None);

    let original = build_robot_vuln(&["TLS_RSA_WITH_AES_128_CBC_SHA".into()]);
    for status in ["potentially_vulnerable", "inconclusive", "not_tested"] {
        let mut json = serde_json::to_value(&original).unwrap();
        json["status"] = status.into();
        json["vulnerable"] = false.into();
        let migrated: TlsVulnItem = serde_json::from_value(json).unwrap();
        assert_eq!(migrated.vulnerable, None);
        assert_eq!(migrated.status, status);
        assert!(serde_json::to_value(migrated).unwrap()["vulnerable"].is_null());
    }
}

#[tokio::test]
async fn server_hello_can_span_tls_records() {
    let mut hello = vec![2, 0, 0, 38, 3, 3];
    hello.extend_from_slice(&[0; 32]);
    hello.extend_from_slice(&[0, 0xc0, 0x2f, 0]);
    let mut reply = Vec::new();
    for chunk in [&hello[..10], &hello[10..]] {
        reply.extend_from_slice(&[22, 3, 3, 0, chunk.len() as u8]);
        reply.extend_from_slice(chunk);
    }
    let (addr, server) = wire_reply_server(reply).await;
    let packet = build_client_hello(
        "localhost",
        0x0301,
        0x0303,
        &[0xc02f, 0x5600],
        false,
        false,
        false,
    );
    let parsed = send_client_hello_probe_result(addr, packet)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parsed.version, 0x0303);
    assert_eq!(parsed.cipher_suite, 0xc02f);
    server.await.unwrap();
}

// --- Round 4 fixes: SSLv2/DROWN evidence, client model prediction contract, HTTP/BREACH scope ---

/// A valid SSLv2 SERVER-HELLO body for a full handshake (session_id_hit=0): msg_type=0x04,
/// cert_type=1 (SSL_X509_CERTIFICATE) with a *nonzero* certificate_length -- cert_type=1 with
/// certificate_length=0 is a semantic contradiction, not a valid handshake, since cert_type=1
/// asserts a certificate is actually present -- server_version=0x0002, cipher_specs_len=3 (one
/// cipher spec), conn_id_len=16 (the protocol's minimum valid connection-id length).
fn valid_server_hello_body() -> Vec<u8> {
    let cert = vec![0xAAu8; 5];
    let mut body = vec![
        0x04,
        0x00,
        0x01,
        0x00,
        0x02,
        0x00,
        cert.len() as u8,
        0x00,
        0x03,
        0x00,
        0x10,
    ];
    body.extend_from_slice(&cert);
    body.extend_from_slice(&[0x01, 0x00, 0x80]);
    body.extend_from_slice(&[0u8; 16]);
    body
}

/// A valid SSLv2 SERVER-HELLO body for a session-id *hit* (session_id_hit=1): per the
/// protocol, certificate_type/certificate_length/cipher_specs_length must all be zero in this
/// case (no new certificate or cipher list is sent), but the connection-id is still present.
fn valid_server_hello_body_session_hit() -> Vec<u8> {
    let mut body = vec![
        0x04, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ];
    body.extend_from_slice(&[0u8; 16]);
    body
}

/// Frame `body` under the SSLv2 2-byte record header: "If the most significant bit is set ...
/// the record has no padding" (Hickman draft §1.1).
fn frame_sslv2_record(body: &[u8]) -> Vec<u8> {
    let len = body.len() as u16;
    let mut record = vec![0x80 | ((len >> 8) as u8), (len & 0xff) as u8];
    record.extend_from_slice(body);
    record
}

/// Frame `body` under the SSLv2 3-byte record header, which declares a padding length as its
/// third byte: "...otherwise the record has padding and the total header length will be 3
/// bytes" (Hickman draft §1.1). `padding_len` is appended as literal trailing bytes so the
/// record's total length is self-consistent.
fn frame_sslv2_record_with_padding(body: &[u8], padding_len: u8) -> Vec<u8> {
    let data_len = body.len() + padding_len as usize;
    let len = data_len as u16;
    let mut record = vec![((len >> 8) as u8) & 0x3f, (len & 0xff) as u8, padding_len];
    record.extend_from_slice(body);
    record.extend_from_slice(&vec![0u8; padding_len as usize]);
    record
}

async fn sslv2_server_sending<F, Fut>(send: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 48];
        let _ = sock.read_exact(&mut req).await;
        send(sock).await;
    });
    (addr, task)
}

#[tokio::test]
async fn sslv2_probe_distinguishes_accept_recognized_reject_and_inconclusive() {
    // 1) Accepted: a valid SSLv2 SERVER-HELLO, sent complete in a single write.
    let record = frame_sslv2_record(&valid_server_hello_body());
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            let _ = sock.write_all(&record).await;
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    match &outcome {
        Sslv2ProbeOutcome::Accepted(ciphers) => assert!(!ciphers.is_empty()),
        other => panic!("expected Accepted, got {other:?}"),
    }
    server.await.unwrap();

    // 2) The identical message, fragmented: header and body split across multiple sends with
    // short delays between them. Healthy TCP fragmentation must produce the SAME result as #1
    // -- a single short read() must never be mistaken for a dropped connection.
    let record = frame_sslv2_record(&valid_server_hello_body());
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            for chunk in record.chunks(3) {
                let _ = sock.write_all(chunk).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    match &outcome {
        Sslv2ProbeOutcome::Accepted(ciphers) => assert!(!ciphers.is_empty()),
        other => {
            panic!("fragmented delivery must classify the same as a single send, got {other:?}")
        }
    }
    server.await.unwrap();

    // 3) The declared record length is long, but the connection closes before the body is
    // complete -- must be Inconclusive, never a confirmed rejection or acceptance.
    let (addr, server) = sslv2_server_sending(|mut sock| async move {
        // Declare a 30-byte record (2-byte header) but send only the first 11 bytes
        // (a syntactically-plausible msg_type=0x04 fixed header) before closing.
        let _ = sock
            .write_all(&[
                0x80, 0x1e, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10,
            ])
            .await;
        drop(sock);
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "truncated record must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();

    // 4) The complete outer record arrives, but the internal cert/cipher/connection-ID lengths
    // declare more than the payload actually holds -- must NOT be accepted and must NOT be a
    // confirmed rejection: a malformed, syntactically-complete record is Inconclusive.
    // (cert_type=0/cert_len=0 here so this exercises the length-overflow check itself, not the
    // separate cert_type/cert_len consistency check covered by its own test.)
    let mut body = vec![
        0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0xff, 0xff,
    ];
    body.extend_from_slice(&[0x01, 0x00, 0x80]); // only 3 bytes of cipher specs actually present
    let record = frame_sslv2_record(&body);
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            let _ = sock.write_all(&record).await;
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "internal lengths exceeding the payload must be Inconclusive (neither accepted nor rejected), got {outcome:?}"
    );
    server.await.unwrap();

    // 5) cipher_specs_len not evenly divisible by 3 -- malformed, must be Inconclusive.
    let body = vec![
        0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
    ];
    let record = frame_sslv2_record(&body);
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            let _ = sock.write_all(&record).await;
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "cipher_specs_len not a multiple of 3 must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();

    // 6) A valid, complete TLS rejection alert, sent fragmented across multiple chunks -- must
    // be correctly classified as RecognizedRejection without ever waiting on the alert's bytes
    // misinterpreted as an oversized SSLv2 declared length.
    let alert = vec![0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28];
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let alert = alert.clone();
        async move {
            for byte in alert {
                let _ = sock.write_all(&[byte]).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::RecognizedRejection(_)),
        "a complete, fragmented TLS alert must be RecognizedRejection, got {outcome:?}"
    );
    server.await.unwrap();

    // 7) None of: truncated TLS alert, unknown bytes, empty response, read error, timeout, may
    // ever be treated as "confirmed safe" (RecognizedRejection) or "accepted".
    // 7a) Truncated TLS alert (declares a 2-byte body, sends none of it).
    let (addr, server) = sslv2_server_sending(|mut sock| async move {
        let _ = sock.write_all(&[0x15, 0x03, 0x01, 0x00, 0x02]).await;
        drop(sock);
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "truncated TLS alert must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();
    // 7b) Unknown/garbage bytes that are not valid SSLv2 or TLS framing.
    let (addr, server) = sslv2_server_sending(|mut sock| async move {
        let _ = sock.write_all(b"not a TLS record").await;
        drop(sock);
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "unrecognized bytes must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();
    // 7c) Empty response: peer accepts the TCP connection but closes without sending anything.
    let (addr, server) = sslv2_server_sending(|sock| async move {
        drop(sock);
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "empty response (EOF) must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();
    // 7d) No listener at all (connection/read error).
    let doomed_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let outcome = probe_sslv2(doomed_addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "connect/read error must be Inconclusive, got {outcome:?}"
    );
    // 7e) Real deadline-exceeded, delayed-EOF, and mid-read-transport-error cases are each
    // their own distinct scenario -- see `sslv2_probe_distinguishes_timeout_from_delayed_eof_and_mid_read_error`
    // below, which exercises the actual production deadline path instead of a short stall that
    // merely precedes a clean close well inside it.
}

#[test]
fn drown_item_never_turns_parser_failure_into_not_vulnerable() {
    // 8) A parser failure (Inconclusive or Sslv2Error) must never be converted by the caller
    // into "not_vulnerable" -- it must stay `vulnerable: None` / status "inconclusive".
    for outcome in [
        Sslv2ProbeOutcome::Inconclusive("truncated SSLv2 record: connection closed (EOF) before the full message arrived (11 of 30 bytes)".into()),
        Sslv2ProbeOutcome::Sslv2Error(0x0001),
    ] {
        let item = build_drown_vuln_item(&outcome);
        assert_eq!(item.vulnerable, None, "{outcome:?} must not resolve vulnerable to Some(_)");
        assert_eq!(item.status, "inconclusive");
        assert_ne!(item.status, "not_vulnerable");
        assert!(item.probe_error.is_some(), "an inconclusive/error outcome must retain its real reason");
    }

    // 9) The SSLv2 protocol row's classification and the DROWN verdict must stay consistent for
    // the same outcome: both "accepted" and both "recognized rejection", never contradicting.
    let accepted = Sslv2ProbeOutcome::Accepted(vec!["SSL2_RC4_128_WITH_MD5".into()]);
    let drown = build_drown_vuln_item(&accepted);
    assert_eq!(drown.vulnerable, Some(true));
    assert_eq!(drown.status, "vulnerable");
    assert!(matches!(accepted, Sslv2ProbeOutcome::Accepted(_)));

    let rejected =
        Sslv2ProbeOutcome::RecognizedRejection("TLS Alert level=2 description=40".into());
    let drown = build_drown_vuln_item(&rejected);
    assert_eq!(drown.vulnerable, Some(false));
    assert_eq!(drown.status, "not_vulnerable");
    assert!(matches!(
        rejected,
        Sslv2ProbeOutcome::RecognizedRejection(_)
    ));

    // An SSLv2 ERROR response is positive evidence of partial SSLv2 understanding -- it must
    // never collapse into "does not support SSLv2" / not_vulnerable.
    let sslv2_error = Sslv2ProbeOutcome::Sslv2Error(0x0001);
    let drown = build_drown_vuln_item(&sslv2_error);
    assert_ne!(drown.status, "not_vulnerable");
    assert_eq!(drown.vulnerable, None);
}

// --- Round 7 fixes: TLS-alert rejection validation; SSLv2 framing/padding/SERVER-HELLO field
// semantics; real deadline vs delayed-EOF vs mid-read transport error ---

#[tokio::test]
async fn sslv2_alert_rejection_requires_recognized_fatal_description() {
    // Valid, recognized fatal alerts (handshake_failure=40, protocol_version=70), both sent
    // complete in one write and fragmented byte-by-byte -- same classification either way.
    for description in [40u8, 70u8] {
        for fragmented in [false, true] {
            let alert = vec![0x15, 0x03, 0x01, 0x00, 0x02, 0x02, description];
            let (addr, server) = sslv2_server_sending(move |mut sock| {
                let alert = alert.clone();
                async move {
                    if fragmented {
                        for byte in alert {
                            let _ = sock.write_all(&[byte]).await;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    } else {
                        let _ = sock.write_all(&alert).await;
                    }
                }
            })
            .await;
            let outcome = probe_sslv2(addr).await;
            assert!(
                matches!(outcome, Sslv2ProbeOutcome::RecognizedRejection(_)),
                "fatal alert description={description} fragmented={fragmented} must be RecognizedRejection, got {outcome:?}"
            );
            server.await.unwrap();
        }
    }

    // Invalid alert level (not warning=1 or fatal=2): must never be confirmed-safe evidence,
    // even though the description byte (40) is on the recognized list.
    let (addr, server) = sslv2_server_sending(|mut sock| async move {
        let _ = sock
            .write_all(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x05, 0x28])
            .await;
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "an invalid alert level must be Inconclusive, not a confirmed rejection, got {outcome:?}"
    );
    server.await.unwrap();

    // Unknown/unlisted fatal description (close_notify=0 at fatal level): fatal level alone is
    // not enough -- the description must be on the documented SSLv2-rejection allow-list.
    let (addr, server) = sslv2_server_sending(|mut sock| async move {
        let _ = sock
            .write_all(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x00])
            .await;
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "an unrecognized fatal alert description must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();

    // Warning-level alert with a description that WOULD be recognized at fatal level: level
    // matters as much as description -- must not be confirmed-safe.
    let (addr, server) = sslv2_server_sending(|mut sock| async move {
        let _ = sock
            .write_all(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x01, 0x28])
            .await;
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "a warning-level alert must be Inconclusive even with a recognized description byte, got {outcome:?}"
    );
    server.await.unwrap();

    // Truncated alert and timeout remain covered by
    // `sslv2_probe_distinguishes_accept_recognized_reject_and_inconclusive` (#7a) and
    // `sslv2_probe_distinguishes_timeout_from_delayed_eof_and_mid_read_error` respectively --
    // neither may ever be treated as a confirmed rejection either.
}

#[tokio::test]
async fn sslv2_server_hello_validates_version_fields_and_padding() {
    // --- Pure-parser reproductions (no network): the exact cases the review's own
    // reproduction against the parser found still returning ServerHello. ---

    // 1) server_version changed to 0xffff -- not SSL 2.0, must not parse as ServerHello.
    let mut body = valid_server_hello_body();
    body[3] = 0xff;
    body[4] = 0xff;
    let record = frame_sslv2_record(&body);
    assert!(
        parse_sslv2_server_hello(&record).is_none(),
        "server_version=0xffff must not be accepted as a valid SERVER-HELLO"
    );

    // 2) An extra trailing byte the declared fields don't account for: the outer record length
    // is patched to match what's actually sent, but no field claims the extra byte.
    let base_body = valid_server_hello_body();
    let new_len = (base_body.len() + 1) as u16;
    let mut record = vec![0x80 | ((new_len >> 8) as u8), (new_len & 0xff) as u8];
    record.extend_from_slice(&base_body);
    record.push(0x99);
    assert!(
        parse_sslv2_server_hello(&record).is_none(),
        "an undeclared trailing byte must not be tolerated as implicit padding"
    );

    // 3) 3-byte record header with padding_len=255 but the record data is only 30 bytes.
    let short_body = vec![0u8; 30];
    let record = frame_sslv2_record_with_padding(&short_body, 255);
    assert!(
        matches!(parse_sslv2_record(&record), Sslv2Message::Malformed(_)),
        "padding_len exceeding the record data must be Malformed, not guessed at"
    );

    // --- Network-path cases through the full probe: the same framing/padding/field rules
    // apply identically whether the bytes arrive off the wire or are handed to the parser
    // directly. ---

    // Invalid server_version via the network path.
    let mut body = valid_server_hello_body();
    body[3] = 0xff;
    body[4] = 0xff;
    let record = frame_sslv2_record(&body);
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            let _ = sock.write_all(&record).await;
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "invalid server_version must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();

    // Valid padding (padding_len=0 under the 3-byte header) on a supported cleartext reply
    // must parse exactly like the 2-byte, no-padding form -- same outcome either way.
    let record = frame_sslv2_record_with_padding(&valid_server_hello_body(), 0);
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            let _ = sock.write_all(&record).await;
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Accepted(_)),
        "a 3-byte header with padding_len=0 must parse the same as the 2-byte form, got {outcome:?}"
    );
    server.await.unwrap();

    // Invalid (nonzero) padding on an actual network response: this probe never negotiates a
    // cipher, so a conformant cleartext reply never carries real padding -- unsupported form,
    // must be Inconclusive, never guessed at as accepted or rejected.
    let record = frame_sslv2_record_with_padding(&valid_server_hello_body(), 4);
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            let _ = sock.write_all(&record).await;
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "nonzero padding on a cleartext reply must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();

    // session_id_hit=1 (resumption) variant: valid, must be Accepted with an empty cipher
    // list (no new cipher specs are sent on a hit) -- fragmented delivery must match too.
    let record = frame_sslv2_record(&valid_server_hello_body_session_hit());
    let (addr, server) = sslv2_server_sending(move |mut sock| {
        let record = record.clone();
        async move {
            for chunk in record.chunks(4) {
                let _ = sock.write_all(chunk).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    match &outcome {
        Sslv2ProbeOutcome::Accepted(ciphers) => {
            assert!(
                ciphers.is_empty(),
                "a session-hit SERVER-HELLO carries no new cipher specs"
            )
        }
        other => {
            panic!("a valid, fragmented session-hit SERVER-HELLO must be Accepted, got {other:?}")
        }
    }
    server.await.unwrap();

    // The review's own flagged fixture problem, as its own explicit malformed case: cert_type=1
    // (X.509) but certificate_length=0 is a semantic contradiction, not a valid handshake.
    let mut contradictory = vec![
        0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10,
    ];
    contradictory.extend_from_slice(&[0x01, 0x00, 0x80]);
    contradictory.extend_from_slice(&[0u8; 16]);
    let record = frame_sslv2_record(&contradictory);
    assert!(
        parse_sslv2_server_hello(&record).is_none(),
        "certificate_type=1 with certificate_length=0 must not be accepted as a valid handshake"
    );

    // session_id_hit=1 but certificate_type is nonzero: must be Malformed, not Accepted.
    let mut hit_with_cert_type = valid_server_hello_body_session_hit();
    hit_with_cert_type[2] = 0x01; // certificate_type must be zero on a session-id hit
    let record = frame_sslv2_record(&hit_with_cert_type);
    assert!(
        parse_sslv2_server_hello(&record).is_none(),
        "session_id_hit set but certificate_type nonzero must not be accepted"
    );

    // connection_id length outside the protocol's defined 16-32 byte range must not be accepted.
    let mut short_conn_id = vec![
        0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x04,
    ];
    short_conn_id.extend_from_slice(&[0x01, 0x00, 0x80]);
    short_conn_id.extend_from_slice(&[0u8; 4]); // conn_id_len=4, below the 16-byte minimum
    let record = frame_sslv2_record(&short_conn_id);
    assert!(
        parse_sslv2_server_hello(&record).is_none(),
        "connection_id length below the protocol's 16-byte minimum must not be accepted"
    );
}

#[tokio::test]
// `set_linger` is deprecated in favor of an async-safe variant we don't need here: this test
// forces an abrupt RST on a short-lived mock-server socket to exercise a genuine mid-read
// transport error, not a long-lived connection where blocking-on-drop would matter.
#[allow(deprecated)]
async fn sslv2_probe_distinguishes_timeout_from_delayed_eof_and_mid_read_error() {
    // Real deadline-exceeded: the peer accepts the connection, reads the ClientHello, and then
    // never answers and never closes. An injected short deadline exercises this
    // deterministically instead of waiting on the production 4500ms timeout.
    let (addr, server) = sslv2_server_sending(|sock| async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(sock);
    })
    .await;
    let outcome = probe_sslv2_with_deadline(addr, Duration::from_millis(50)).await;
    match &outcome {
        Sslv2ProbeOutcome::Inconclusive(reason) => assert!(
            reason.contains("deadline"),
            "expected a deadline-exceeded reason, got {reason:?}"
        ),
        other => panic!("a stalled peer past the deadline must be Inconclusive, got {other:?}"),
    }
    server.await.unwrap();

    // Delayed EOF: the peer stalls briefly but closes cleanly well before the deadline -- a
    // distinct case from the above (a real EOF, not a timeout).
    let (addr, server) = sslv2_server_sending(|sock| async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(sock);
    })
    .await;
    let outcome = probe_sslv2_with_deadline(addr, Duration::from_millis(500)).await;
    match &outcome {
        Sslv2ProbeOutcome::Inconclusive(reason) => assert!(
            !reason.contains("deadline"),
            "a clean EOF well before the deadline must not be reported as a deadline, got {reason:?}"
        ),
        other => panic!("a peer that stalls then closes cleanly must be Inconclusive, got {other:?}"),
    }
    server.await.unwrap();

    // Mid-read transport error, distinct from both a clean EOF and a connect failure: force an
    // abrupt RST partway through a declared record instead of a clean close.
    let (addr, server) = sslv2_server_sending(|mut sock| async move {
        // Declare a 2-byte-header record of length 5 but only send 3 of those bytes, then force
        // a TCP RST (via SO_LINGER=0) instead of a clean FIN.
        let _ = sock.write_all(&[0x80, 0x05, 0x04, 0x00, 0x01]).await;
        let _ = sock.set_linger(Some(Duration::from_secs(0)));
        drop(sock);
    })
    .await;
    let outcome = probe_sslv2(addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "a mid-read transport error must be Inconclusive, got {outcome:?}"
    );
    server.await.unwrap();

    // Connect failure (no listener at all) is a different branch from the mid-read error above
    // -- nothing ever accepts a TCP connection in the first place.
    let doomed_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let outcome = probe_sslv2(doomed_addr).await;
    assert!(
        matches!(outcome, Sslv2ProbeOutcome::Inconclusive(_)),
        "connect failure must be Inconclusive, got {outcome:?}"
    );
}

#[test]
fn client_simulations_are_explicitly_model_predictions_not_actual_connections() {
    let simulations = build_client_simulations(
        &[0x1301, 0x1302, 0x1303],
        &[0xc02f, 0xc02b],
        &[],
        &[0xc013, 0x002f],
        false,
        true,
    );
    // No per-profile simulation ever opens a real connection: `connected` must always be false,
    // and every item must self-declare as a model prediction so consumers cannot mistake this
    // for an actual per-profile wire handshake.
    for sim in &simulations {
        assert!(
            !sim.connected,
            "profile {} must not claim an actual connection",
            sim.id
        );
        assert_eq!(sim.result_type, "model_prediction");
    }
    let matched = simulations
        .iter()
        .find(|p| p.id == "chrome_101_win10")
        .unwrap();
    assert!(matched.model_matched);
    assert!(!matched.predicted_protocol.is_empty());
    assert!(!matched.predicted_cipher.is_empty());
    // Deprecated aliases still mirror the predicted fields for older consumers.
    assert_eq!(matched.protocol, matched.predicted_protocol);
    assert_eq!(matched.cipher, matched.predicted_cipher);

    // With nothing accepted on any protocol, every profile must report no modeled match --
    // and still never claim `connected`.
    let none_matched = build_client_simulations(&[], &[], &[], &[], false, false);
    for sim in &none_matched {
        assert!(
            !sim.model_matched,
            "profile {} should have no modeled match when nothing was accepted",
            sim.id
        );
        assert!(sim.predicted_protocol.is_empty());
        assert_eq!(sim.result_type, "model_prediction");
        assert!(!sim.connected);
    }
}

#[test]
fn client_simulation_json_migrates_legacy_connected_field_to_model_matched() {
    // A report written before the contract fix only had `connected`/`protocol`/`cipher`/
    // `openssl_cipher` and no `result_type`/`model_matched`/`predicted_*`.
    let legacy = serde_json::json!({
        "comparison_status": "not_comparable",
        "comparison_reason": "legacy report",
        "profile_version": "headerlens-intersection-v1",
        "offered_ciphers": [0x1301],
        "offered_protocols": [0x0304],
        "id": "chrome_101_win10",
        "client": "Chrome 101 (Win 10)",
        "connected": true,
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "openssl_cipher": "TLS_AES_256_GCM_SHA384",
        "status": "secure"
    });
    let migrated: TlsClientSimItem = serde_json::from_value(legacy).unwrap();
    assert_eq!(migrated.result_type, "model_prediction");
    assert!(migrated.model_matched);
    assert!(
        !migrated.connected,
        "migrated reports must not keep claiming an actual connection"
    );
    assert_eq!(migrated.predicted_protocol, "TLSv1.3");
    assert_eq!(migrated.predicted_cipher, "TLS_AES_256_GCM_SHA384");

    let legacy_no_match = serde_json::json!({
        "id": "java_11", "client": "Java 11 LTS", "connected": false,
        "protocol": "", "cipher": "No connection", "openssl_cipher": "No connection",
        "status": "info"
    });
    let migrated: TlsClientSimItem = serde_json::from_value(legacy_no_match).unwrap();
    assert!(!migrated.model_matched);
    assert_eq!(migrated.result_type, "model_prediction");
}

#[tokio::test]
async fn breach_http_probe_never_claims_a_decided_peer_without_a_response() {
    // Nothing is listening: the HTTP probe cannot complete a request, so it must not report a
    // peer/URL/encoding as if a response had actually decided the BREACH evidence.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener); // free the port so the connection is refused
    let outcome = probe_http_and_hsts(addr, "localhost", addr.port()).await;
    assert!(outcome.evaluated_url.is_empty());
    assert!(outcome.compression_encoding.is_empty());
}

#[test]
fn protocol_row_cipher_never_contradicts_the_negotiated_suite() {
    // Cloudflare-shaped inventory: TLS 1.3 negotiated TLS_AES_256_GCM_SHA384 while the 1.3 list
    // is ordered 0x1301 first. The TLS 1.3 row must echo the negotiated suite, not break ties by
    // list order (that produced "TLS 1.3 / TLS_AES_128_GCM_SHA256" next to a 1.3 negotiated cipher).
    let tls13 = [0x1301u16, 0x1302, 0x1303];
    assert_eq!(
        protocol_row_cipher("TLS 1.3", "TLS_AES_256_GCM_SHA384", "TLS 1.3", &tls13),
        "TLS_AES_256_GCM_SHA384"
    );
    // Non-negotiated rows still show the server's first preference for that protocol.
    let tls12 = [0xc02bu16, 0xc02f];
    assert_eq!(
        protocol_row_cipher("TLS 1.3", "TLS_AES_256_GCM_SHA384", "TLS 1.2", &tls12),
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
    );
    // Unknown/empty negotiation results must not leak into a row.
    assert_eq!(
        protocol_row_cipher("Unknown", "Unknown", "TLS 1.3", &tls13),
        "TLS_AES_128_GCM_SHA256"
    );
    assert_eq!(protocol_row_cipher("TLS 1.3", "", "TLS 1.3", &[]), "");
}

#[test]
fn robot_without_an_oracle_probe_is_inconclusive_not_potentially_vulnerable() {
    // Static RSA suites only prove the surface exists. Claiming "potentially_vulnerable" without
    // the Bleichenbacher oracle probe asserts an unproven weakness; testssl.sh can only say
    // "not vulnerable" because it runs the oracle probes.
    let with_surface = build_robot_vuln(&["TLS_RSA_WITH_AES_128_GCM_SHA256".into()]);
    assert_eq!(with_surface.status, "inconclusive");
    assert_eq!(with_surface.severity, "info");
    assert_eq!(with_surface.vulnerable, None);
    assert!(with_surface.summary.contains("oracle probe was not run"));
    assert_eq!(with_surface.evidence.len(), 1);

    let without_surface = build_robot_vuln(&[]);
    assert_eq!(without_surface.status, "not_vulnerable");
    assert_eq!(without_surface.vulnerable, Some(false));
}

#[test]
fn beast_reports_the_cbc_suite_list_as_a_separate_finding() {
    // testssl.sh emits BEAST (LOW) plus BEAST_CBC_TLS1 (MEDIUM). Collapsing both into one entry
    // silently dropped the MEDIUM finding and the concrete CBC suite list.
    let cbc = vec![
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string(),
        "TLS_RSA_WITH_AES_128_CBC_SHA".to_string(),
    ];
    let attack = build_beast_vuln(true, true, cbc.clone());
    assert_eq!(attack.id, "BEAST");
    assert_eq!(attack.severity, "low");

    let suites = build_beast_cbc_vuln(true, cbc.clone());
    assert_eq!(suites.id, "BEAST_CBC_TLS1");
    assert_eq!(suites.status, "potentially_vulnerable");
    assert_eq!(suites.severity, "warning");
    assert_eq!(suites.vulnerable, None);
    assert_eq!(suites.evidence, cbc);

    let clean = build_beast_cbc_vuln(false, Vec::new());
    assert_eq!(clean.status, "not_vulnerable");
    assert_eq!(clean.vulnerable, Some(false));
}

#[test]
fn modelled_ie8_and_libressl_handshakes_match_reference_results() {
    // Reference (testssl.sh wire results on cloudflare.com): IE 8 (Win 7) negotiates
    // TLSv1.0 / ECDHE-RSA-AES128-SHA and LibreSSL 3.3.6 negotiates
    // TLSv1.3 / TLS_CHACHA20_POLY1305_SHA256.
    let sims = build_client_simulations(
        &[0x1301, 0x1302, 0x1303],
        &[
            0xc02b, 0xcca9, 0xc009, 0xc02c, 0xc00a, 0xc023, 0xc024, 0xc02f, 0xcca8, 0xc013, 0x009c,
            0x002f, 0xc030, 0xc014, 0x009d, 0x0035, 0xc027, 0x003c, 0xc028, 0x003d,
        ],
        &[0xc013, 0x002f, 0xc014, 0x0035],
        &[0xc013, 0x002f, 0xc014, 0x0035, 0x000a],
        false,
        true,
    );
    let ie8 = sims.iter().find(|p| p.id == "ie_8_win7").unwrap();
    assert_eq!(ie8.predicted_protocol, "TLSv1.0");
    assert_eq!(ie8.predicted_cipher, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA");

    let libressl = sims.iter().find(|p| p.id == "libressl_336").unwrap();
    assert_eq!(libressl.predicted_protocol, "TLSv1.3");
    assert_eq!(libressl.predicted_cipher, "TLS_CHACHA20_POLY1305_SHA256");
}

#[test]
fn ticketbleed_parses_a_tls12_session_ticket_out_of_a_handshake_stream() {
    // ServerHello-less stream: just a NewSessionTicket with a 6-byte ticket.
    let mut hs = vec![0x04, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x1c, 0x20, 0x00, 0x06];
    hs.extend_from_slice(b"TICKET");
    assert_eq!(find_tls12_session_ticket(&hs), Some(b"TICKET".to_vec()));

    // A truncated message must not be reported as a ticket.
    let truncated = &hs[..hs.len() - 1];
    assert_eq!(find_tls12_session_ticket(truncated), None);

    // A stream with no NewSessionTicket at all.
    assert_eq!(
        find_tls12_session_ticket(&[0x02, 0x00, 0x00, 0x02, 0x03, 0x03]),
        None
    );
}

#[test]
fn ticketbleed_client_hello_carries_the_fake_sid_and_the_real_ticket() {
    let sid = TICKETBLEED_FAKE_SID;
    let ticket = b"REAL-TICKET-BYTES";
    let ciphers = [0xc02f, 0xc02b, 0x002f];
    let record = build_ticketbleed_client_hello("example.com", 0x0303, &ciphers, &sid, ticket);

    assert_eq!(record[0], 0x16, "handshake record");
    assert_eq!(&record[1..3], &[0x03, 0x01], "record-layer version");
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    assert_eq!(
        record.len(),
        5 + record_len,
        "record length must match the payload"
    );
    assert_eq!(record[5], 0x01, "ClientHello");
    // body: version(2) random(32) sid_len(1) sid(6) ...
    assert_eq!(&record[9..11], &[0x03, 0x03], "client version");
    assert_eq!(record[9 + 34] as usize, sid.len(), "session ID length");
    assert_eq!(
        &record[9 + 35..9 + 35 + sid.len()],
        &sid,
        "fake session ID echoed into the hello"
    );
    assert!(
        record.windows(ticket.len()).any(|w| w == ticket),
        "the captured session ticket must be offered back"
    );
}

fn winshock_fp<'a>(
    tls13: bool,
    ciphers: &'a [u16],
    curves: &'a [&'a str],
    exts: &'a [u16],
    banner: &'a str,
) -> WinshockFingerprint<'a> {
    WinshockFingerprint {
        tls13,
        cipher_ids: ciphers,
        curves,
        extensions: exts,
        is_http: true,
        server_banner: banner,
    }
}

#[test]
fn winshock_fingerprint_clears_every_modern_tls_stack() {
    let modern: [u16; 4] = [0xc02f, 0xc02b, 0xcca9, 0x002f];
    let allowed_curves: [&str; 2] = ["prime256v1", "secp384r1"];

    // TLS 1.3 alone rules out every vulnerable Schannel build.
    let (vuln, status, _, summary, _) =
        evaluate_winshock(winshock_fp(true, &modern, &allowed_curves, &[], ""));
    assert_eq!(vuln, Some(false));
    assert_eq!(status, "not_vulnerable");
    assert!(summary.contains("TLS 1.3"));

    // A CHACHA20 cipher is a post-MS14-066 marker.
    let (vuln, status, _, summary, _) = evaluate_winshock(winshock_fp(
        false,
        &[0xcca9, 0x002f],
        &allowed_curves,
        &[],
        "Microsoft-IIS/8.5",
    ));
    assert_eq!(vuln, Some(false));
    assert_eq!(status, "not_vulnerable");
    assert!(summary.contains("CHACHA20"));

    // A curve beyond P-256/P-384/P-521 is a post-MS14-066 marker.
    let extra_curves: [&str; 2] = ["prime256v1", "X448"];
    let (vuln, status, _, summary, _) = evaluate_winshock(winshock_fp(
        false,
        &[0x002f],
        &extra_curves,
        &[],
        "Microsoft-IIS/8.5",
    ));
    assert_eq!(vuln, Some(false));
    assert_eq!(status, "not_vulnerable");
    assert!(summary.contains("X448"));

    // encrypt-then-MAC (#22) is another marker.
    let (vuln, status, _, summary, _) = evaluate_winshock(winshock_fp(
        false,
        &[0x002f],
        &allowed_curves,
        &[22u16],
        "Microsoft-IIS/8.5",
    ));
    assert_eq!(vuln, Some(false));
    assert_eq!(status, "not_vulnerable");
    assert!(summary.contains("encrypt-then-MAC"));
}

#[test]
fn winshock_falls_back_to_the_iis_banner_only_for_a_legacy_fingerprint() {
    let legacy: [u16; 2] = [0x002f, 0x0035];
    let curves: [&str; 2] = ["prime256v1", "secp384r1"];

    let (vuln, status, severity, summary, evidence) = evaluate_winshock(winshock_fp(
        false,
        &legacy,
        &curves,
        &[],
        "Microsoft-IIS/8.5",
    ));
    assert_eq!(vuln, None);
    assert_eq!(status, "potentially_vulnerable");
    assert_eq!(severity, "warning");
    assert!(summary.contains("Probably vulnerable"));
    assert_eq!(evidence, vec!["Server: Microsoft-IIS/8.5".to_string()]);

    // Legacy fingerprint but not IIS 8.x: testssl.sh reports not vulnerable.
    let (vuln, status, _, summary, _) =
        evaluate_winshock(winshock_fp(false, &legacy, &curves, &[], "nginx/1.25"));
    assert_eq!(vuln, Some(false));
    assert_eq!(status, "not_vulnerable");
    assert!(summary.contains("no IIS 8.x"));
}

#[test]
fn tls12_handshake_walker_detects_server_hello_done() {
    // ServerHello(4+2) + ServerHelloDone(4+0)
    let sh = [0x02u8, 0x00, 0x00, 0x02, 0x03, 0x03];
    let done = [0x0eu8, 0x00, 0x00, 0x00];
    let mut hs = Vec::new();
    hs.extend_from_slice(&sh);
    assert!(!tls12_handshake_has(&hs, 0x0e));
    hs.extend_from_slice(&done);
    assert!(tls12_handshake_has(&hs, 0x0e));
    assert!(!tls12_handshake_has(&hs, 0x04));
    // A truncated trailing message must not be reported as present.
    let partial = [0x04u8, 0x00, 0x00, 0x10, 0x00];
    let mut hs2 = hs.clone();
    hs2.extend_from_slice(&partial);
    assert!(!tls12_handshake_has(&hs2, 0x04));
}

/// Cross-tool validation of the FIPS 204 / FIPS 205 verifiers.
///
/// Every fixture under tests/fixtures/pq/ was produced by OpenSSL 4.1.1 (genpkey + pkeyutl
/// -sign -rawin) over the exact 130-byte TLS 1.3 VerifyMessage shape: 64 spaces ||
/// "TLS 1.3, server CertificateVerify" || 0x00 || 32-byte transcript hash. If the scheme ->
/// parameter-set mapping were wrong (for example 0x0917 wired to Sha2_128s instead of Shake128s)
/// the signature would not verify, so this also pins the IANA scheme ids.
fn pq_fixtures() -> Vec<(u16, &'static [u8], &'static [u8])> {
    vec![
        (
            0x0904,
            &include_bytes!("../../tests/fixtures/pq/0904.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0904.sig")[..],
        ),
        (
            0x0905,
            &include_bytes!("../../tests/fixtures/pq/0905.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0905.sig")[..],
        ),
        (
            0x0906,
            &include_bytes!("../../tests/fixtures/pq/0906.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0906.sig")[..],
        ),
        (
            0x0911,
            &include_bytes!("../../tests/fixtures/pq/0911.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0911.sig")[..],
        ),
        (
            0x0912,
            &include_bytes!("../../tests/fixtures/pq/0912.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0912.sig")[..],
        ),
        (
            0x0913,
            &include_bytes!("../../tests/fixtures/pq/0913.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0913.sig")[..],
        ),
        (
            0x0914,
            &include_bytes!("../../tests/fixtures/pq/0914.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0914.sig")[..],
        ),
        (
            0x0915,
            &include_bytes!("../../tests/fixtures/pq/0915.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0915.sig")[..],
        ),
        (
            0x0916,
            &include_bytes!("../../tests/fixtures/pq/0916.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0916.sig")[..],
        ),
        (
            0x0917,
            &include_bytes!("../../tests/fixtures/pq/0917.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0917.sig")[..],
        ),
        (
            0x0918,
            &include_bytes!("../../tests/fixtures/pq/0918.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0918.sig")[..],
        ),
        (
            0x0919,
            &include_bytes!("../../tests/fixtures/pq/0919.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/0919.sig")[..],
        ),
        (
            0x091a,
            &include_bytes!("../../tests/fixtures/pq/091a.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/091a.sig")[..],
        ),
        (
            0x091b,
            &include_bytes!("../../tests/fixtures/pq/091b.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/091b.sig")[..],
        ),
        (
            0x091c,
            &include_bytes!("../../tests/fixtures/pq/091c.pk")[..],
            &include_bytes!("../../tests/fixtures/pq/091c.sig")[..],
        ),
    ]
}

const PQ_MSG: &[u8] = include_bytes!("../../tests/fixtures/pq/msg.bin");

#[test]
fn pq_signature_verification_matches_openssl_for_all_fifteen_schemes() {
    assert_eq!(
        PQ_MSG.len(),
        130,
        "fixture message must be the TLS 1.3 VerifyMessage shape"
    );
    let fixtures = pq_fixtures();
    assert_eq!(fixtures.len(), 15);
    for (scheme, pk, sig) in &fixtures {
        verify_pq_signature(*scheme, PQ_MSG, pk, sig)
            .unwrap_or_else(|e| panic!("scheme 0x{scheme:04x} must verify: {e}"));
    }
}

#[test]
fn pq_signature_verification_rejects_tampering_and_mismatched_schemes() {
    let fixtures = pq_fixtures();

    // 1. A flipped message byte must fail for every scheme.
    let mut bad_msg = PQ_MSG.to_vec();
    bad_msg[0] ^= 0x01;
    for (scheme, pk, sig) in &fixtures {
        assert!(
            verify_pq_signature(*scheme, &bad_msg, pk, sig).is_err(),
            "scheme 0x{scheme:04x} must reject a tampered message"
        );
    }

    // 2. A flipped signature byte must fail.
    for (scheme, pk, sig) in &fixtures {
        let mut bad_sig = sig.to_vec();
        let idx = bad_sig.len() / 2;
        bad_sig[idx] ^= 0x01;
        assert!(
            verify_pq_signature(*scheme, PQ_MSG, pk, &bad_sig).is_err(),
            "scheme 0x{scheme:04x} must reject a tampered signature"
        );
    }

    // 3. A SHAKE-128s signature must not verify as SHA2-128s (same key/signature sizes), which
    //    proves the scheme ids are mapped to the right parameter sets rather than just decoded.
    let shake = fixtures.iter().find(|(s, _, _)| *s == 0x0917).unwrap();
    assert!(
        verify_pq_signature(0x0911, PQ_MSG, shake.1, shake.2).is_err(),
        "a SHAKE-128s signature must not verify as SHA2-128s"
    );

    // 4. Unknown schemes must be refused rather than guessed.
    let first = &fixtures[0];
    assert!(verify_pq_signature(0x0999, PQ_MSG, first.1, first.2).is_err());
}

/// Key schedule vector computed independently with Python's hmac/hashlib from a live
/// cloudflare.com TLS 1.2 handshake. Guards the P_hash label handling used by the
/// client-initiated renegotiation probe.
fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn tls12_key_block_matches_independent_reference() {
    let cr = from_hex("49438ae97e8807aeafd6d95492b4580e213fa64025b3acca0eef57b64ab2e0f8");
    let sr = from_hex("6b147b1bd12131a31206165cd65648eed1daf302bd1bdfe5444f574e47524401");
    let master = from_hex(
        "d2ce6d5750b9eaa3bde35ab2a82efb9b124afea595b1af99d8e94075ada01cce7f17073c49c4cb3313df8511f85eaea2",
    );
    let (key, iv) = tls12_traffic_keys(&master, &cr, &sr, 16, 4, false);
    assert_eq!(key, from_hex("26cc6f57f68872b5288e7414470cea26"));
    assert_eq!(iv, from_hex("f30f1999"));
}

/// Every branch of the renegotiation verdict, including the vulnerable path that no public
/// server can exercise any more (all badssl.com hosts refuse client-initiated renegotiation).
#[test]
fn client_renegotiation_reply_classification() {
    let vulnerable = classify_renegotiation_reply(RenegoReply::Handshake);
    assert_eq!(vulnerable.outcome, "vulnerable");
    assert_eq!(vulnerable.vulnerable, Some(true));
    assert!(vulnerable.detail.contains("VULNERABLE"));

    for reply in [
        RenegoReply::Alert,
        RenegoReply::Closed,
        RenegoReply::Timeout,
    ] {
        let probe = classify_renegotiation_reply(reply);
        assert_eq!(probe.outcome, "not_vulnerable", "{reply:?}");
        assert_eq!(probe.vulnerable, Some(false), "{reply:?}");
        assert!(probe
            .evidence
            .iter()
            .any(|e| e.contains("control record accepted")));
    }

    let unexpected = classify_renegotiation_reply(RenegoReply::Other(0x17));
    assert_eq!(unexpected.outcome, "inconclusive");
    assert_eq!(unexpected.vulnerable, None);
}
