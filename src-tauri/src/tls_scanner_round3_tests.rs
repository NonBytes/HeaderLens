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
    assert_eq!(p.id_assigned, Some(true), "{p:?}");
    assert!(p.resumption_attempted);
    assert_eq!(p.resumed, Some(true), "{p:?}");
    assert_eq!(p.abbreviated_handshake, Some(true));
    assert!(p.tickets_disabled);
    assert_eq!(p.assigned_id, p.echoed_id);
    server.abort();
    let (addr, server) = controlled_tls_server(&rustls::version::TLS12, false).await;
    let p = probe_tls12_session_id_resumption(addr, "localhost", &[]).await;
    assert_eq!(p.id_assigned, Some(false), "{p:?}");
    assert_ne!(p.resumed, Some(true), "{p:?}");
    assert!(p.error.is_none(), "{p:?}");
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
    let pq = probe_verified_signature(addr, "localhost", 0x0904).await;
    assert_eq!(pq.outcome, "not_tested");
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
    let migrated: TlsVulnItem = serde_json::from_value(legacy).unwrap();
    assert_eq!(migrated.status, "potentially_vulnerable");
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

#[tokio::test]
async fn sslv2_probe_distinguishes_accept_explicit_reject_and_inconclusive() {
    // 1) Accepted: a valid SSLv2 SERVER-HELLO advertising one cipher spec.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 48];
        let _ = sock.read_exact(&mut req).await;
        // payload: msg_type=0x04, session_id_hit=0, cert_type=1, version=0x0002,
        // cert_len=0, cipher_specs_len=3, conn_id_len=16, then 1 cipher spec + 16-byte conn id.
        let mut body = vec![0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10];
        body.extend_from_slice(&[0x01, 0x00, 0x80]);
        body.extend_from_slice(&[0u8; 16]);
        let len = body.len() as u16;
        let mut record = vec![0x80 | ((len >> 8) as u8), (len & 0xff) as u8];
        record.extend_from_slice(&body);
        let _ = sock.write_all(&record).await;
    });
    let (accepted, explicit_reject, ciphers) = probe_sslv2(addr).await;
    assert!(accepted);
    assert!(!explicit_reject);
    assert!(!ciphers.is_empty());
    server.await.unwrap();

    // 2) Explicit reject: peer answers with a readable response that is not a valid SSLv2
    // SERVER-HELLO (e.g. a TLS alert) -- positive evidence against SSLv2 on this host/port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 48];
        let _ = sock.read_exact(&mut req).await;
        // TLS alert record: type=21, version=3.1, length=2, level=fatal(2), desc=handshake_failure(40)
        let _ = sock.write_all(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28]).await;
    });
    let (accepted, explicit_reject, ciphers) = probe_sslv2(addr).await;
    assert!(!accepted);
    assert!(explicit_reject);
    assert!(ciphers.is_empty());
    server.await.unwrap();

    // 3) Inconclusive: peer accepts the TCP connection but never responds -- must NOT be
    // reported as a confirmed rejection (this is exactly the DROWN/SSLv2 contradiction fixed:
    // the old code treated "no response" the same as "explicit rejection").
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 48];
        let _ = sock.read_exact(&mut req).await;
        drop(sock);
    });
    let (accepted, explicit_reject, ciphers) = probe_sslv2(addr).await;
    assert!(!accepted);
    assert!(!explicit_reject);
    assert!(ciphers.is_empty());
    server.await.unwrap();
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
        assert!(!sim.connected, "profile {} must not claim an actual connection", sim.id);
        assert_eq!(sim.result_type, "model_prediction");
    }
    let matched = simulations.iter().find(|p| p.id == "chrome_101_win10").unwrap();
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
        assert!(!sim.model_matched, "profile {} should have no modeled match when nothing was accepted", sim.id);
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
    assert!(!migrated.connected, "migrated reports must not keep claiming an actual connection");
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
