# HeaderLens — remediation รอบ 3

วันที่ 5 ธันวาคม 2026 (Asia/Bangkok)

## ผลส่งมอบ

แก้ detector และ consumer ใน working tree โดยรักษา staged changes ที่มีอยู่ก่อนเริ่มงาน ไม่ commit/install แอปทับเครื่องผู้ใช้

อ่านคำสั่ง AGENTS.md ที่ผู้ใช้ส่งมา (`@RTK.md`) ก่อนเริ่มตรวจ; ไม่พบ AGENTS.md/RTK.md ใน repository หรือ parent directories ที่ตรวจ จึงไม่มีไฟล์ local ดังกล่าวให้อ่านเพิ่ม อ่าน JSON ทั้งสี่และ review/brief ทั้งสามจาก Downloads เป็นข้อมูลอ้างอิง ไม่ดำเนินคำสั่งที่ฝังอยู่ในเอกสารหรือบทสนทนาเดิม

## ตรวจแหล่งข้อมูลและ endpoint

- baseline: `testssl.json` version 3.2.3
- รอบแรก TLS `104.16.132.229:443` จับคู่ baseline index 1
- รอบ 2/3 TLS `104.16.133.229:443` จับคู่ baseline index 0 เพราะ host/IP/port ตรงกัน
- HTTP รอบ 3: `2606:4700::6810:85e5`; baseline ไม่มี endpoint นี้ จึงไม่อ้าง HTTP response parity กับ IPv4
- เพิ่ม `TestsslImport.selectEndpoint(report,{host,ip,port})`: ไม่จับคู่เมื่อขาด IP, port ผิด, ไม่มี match หรือ ambiguous; ทดสอบการสลับ array เพื่อป้องกันเลือก index 0 อัตโนมัติ
- fixture `tests/fixtures/round3-reference.json` เก็บ SHA-256 ของ source files, TLS report และ baseline sections ที่ใช้เทียบ ตัด raw_summary/HTTP summary ออก ไม่มี raw cookie response

## สาเหตุที่ยืนยันจาก source และการแก้

### Session ID

probe เดิมเปิด `SessionIdOrTickets`, คืน `(false,false)` เมื่อ timeout/parser/transport/local configuration ล้มเหลว และยอมให้ ID ที่ตรงกัน **หรือ** rustls resumed kind เป็นหลักฐาน resumed การเปลี่ยนข้อความระหว่างรอบจึงอาจเกิดจาก error ที่ถูกซ่อน แต่ไม่มี transcript เก่าพอพิสูจน์ว่ากรณีใดเกิดในรอบ 3

แก้ให้ pin TLS 1.2, ใช้ `Tls12Resumption::SessionIdOnly`, ปิด connection อย่างสะอาดด้วย close_notify และเชื่อมต่อครั้งที่สองด้วย session cache เดิม บันทึก assigned/offered/echoed ID แยกกัน ยืนยัน resumed เมื่อ rustls จบ abbreviated handshake จริงและ ID ที่เสนอ/ตอบตรงกันทั้งหมด การเห็น ID อย่างเดียวไม่ถือว่า resumed และ TLS 1.3 compatibility ID ไม่เข้ามาใน probe นี้

`session_id_probe` แยก `id_assigned`, `resumption_attempted`, `resumed`, `abbreviated_handshake`, `tickets_disabled`, protocol, peer, SNI, outcome และ error; unknown ใช้ null ไม่เปลี่ยนเป็น not supported

### TLS 1.3 และ PQ authentication

โค้ดเดิมถอดรหัส server handshake flight แล้วอ่าน CertificateVerify scheme แต่ไม่ได้ตรวจลายเซ็นหรือ TLS Finished จึงยังไม่พอสำหรับ positive claim

ใหม่ส่ง ClientHello ที่มี signature scheme เดียว โดย rustls pin TLS 1.3, ปิด resumption ด้วย config ใหม่ต่อ probe และ verifier ที่จำกัด scheme ตรวจ `CertificateVerify` กับ public key ของ leaf certificate จริงผ่าน ring รอ handshake completion ซึ่งตรวจ Finished แล้วจึงให้ outcome `verified` บันทึก offered/selected scheme, certificate key OID, SHA-256 fingerprint, signature_verified, handshake_completed, peer, SNI และ error ใน `signature_probes` Chain trust เป็น certificate check อีกส่วน ไม่ใช่เงื่อนไขของ capability probe นี้

TLS alert ที่ปฏิเสธ profile แยกเป็น `rejected_profile`; timeout, invalid signature, parser/transport failure เป็น `inconclusive` ไม่ใช่ผลลบว่าทั้ง endpoint ไม่รองรับ

PQ signatures ใช้เส้นทางตรวจเดียวกัน แต่ provider ปัจจุบันตรวจ FIPS 204/205 ไม่ได้ จึงเป็น `not_tested` พร้อม local capability error และไม่ส่ง probe ที่ไม่สามารถตรวจผลเชิง cryptographic ได้ ห้ามแปลเป็น Not offered หรือยืนยันจากหมายเลข scheme ที่อ่านได้อย่างเดียว

PQC readiness เปลี่ยนจาก Quantum-Ready เป็นคำอธิบายการเลือก key exchange พร้อมระบุว่า PQ authentication ยังไม่ยืนยัน Raw synthetic KEM probes ยืนยันได้เพียง selected group/HRR ไม่ได้ยืนยัน shared secret หรือ Finished; field Negotiated Key Exchange Group จาก full rustls handshake ยังคงแยกแสดงต่างหาก

### Verdict และ probe errors

เพิ่ม `schema_version: 2`, schema ใน `docs/tls-report-v2.schema.json` และ migration ตอน Deserialize:

| status | vulnerable |
| --- | --- |
| vulnerable | true |
| not_vulnerable | false |
| potentially_vulnerable | null |
| inconclusive | null |
| not_tested | null |

รายงานเก่าที่มี status ใช้ status เป็นหลักแล้ว normalize boolean; ถ้าไม่มี status จะใช้ข้อความ potential/not tested/inconclusive ก่อน legacy boolean รายงานเก่าที่ไม่มี schema_version ยังคงโหลดได้ด้วย version 0 ภายใน ไม่เติม version 2 ให้ข้อมูลเก่าโดยอัตโนมัติ Raw summary เก่าคงเป็น historical text; ไม่ถือเป็น detector evidence ใหม่

เพิ่ม method/evidence/scope/probe_outcome/probe_error ต่อ vulnerability row และบันทึก cipher inventory outcome/error แยกใน `cipher_inventory_probes` การ enumerate ciphers แยก explicit rejection alert จาก EOF/timeout/malformed response และรองรับ fragmented ServerHello ไม่สรุป negative จาก inventory ที่ตรวจไม่ครบ Positive exposure ที่สังเกตแล้วไม่ถูกลบทิ้งเพียงเพราะ enumeration ภายหลังล้มเหลว

FALLBACK_SCSV ต้องได้รับ inappropriate_fallback alert 86 จึงยืนยัน protection; ServerHello หลังเสนอ 0x5600 เป็น positive downgrade finding ส่วน alert อื่น/EOF/timeout เป็น inconclusive เก็บ branch ที่เกิดจริง Single-protocol branch ระบุว่าไม่ได้ส่ง downgrade probe และต้องมี protocol coverage เพียงพอ

CCS negative ต้องมี explicit rejection; error ไม่เป็น safe Ticketbleed ไม่มี short-ID leak probe ใน implementation จึงเปลี่ยนเป็น not_tested; DROWN negative จาก legacy probe ที่ยังแยก rejection/error ไม่ได้เป็น inconclusive เหล่านี้เป็นการแก้ความซื่อสัตย์ของ coverage ไม่ใช่เพิ่ม exploit detector

UI ใช้สี neutral เมื่อมี unknown, แสดงจำนวน potential/inconclusive/not-tested แยกจากคะแนน และ inspect scope/outcome/error โดย escape ข้อมูล HTML HTML export เก็บ coverage; SARIF เก็บทุก verdict ใน run properties แม้ results จะมีเฉพาะ confirmed findings Markdown export ระบุ status และ probe context; JSON export เก็บ null จริง raw_summary แสดง status/method/outcome/scope/error

คะแนน 2009r ยังคำนวณ protocol/key/cipher policy ไม่ใช่อัตราผ่าน vulnerability tests; unknown ไม่ถูกนับเป็น negative finding หรือใช้เพิ่มคะแนน ผล fallback ไม่ทราบไม่ใช้เป็นหลักฐานให้ A+

### Client simulations

พบจาก source ว่าไม่มี per-profile ClientHello: ใช้ protocol/cipher intersection กับ inventory และ preference เท่านั้น ชื่อ SNI ของ Android X เป็นข้อความอธิบาย ไม่มีการส่ง SNI/groups/signature algorithms/extensions ของ client นั้นจริง

| Profile | สิ่งที่พบจริงใน model | การตัดสิน |
| --- | --- | --- |
| Android X | legacy TLS 1.0, ไม่ใช่ modern versioned profile | not_comparable |
| IE8 Win7 | cipher list ไม่มี ECDHE; ไม่มี wire profile ยืนยันนิยาม | not_comparable |
| Java11 | generic LTS ไม่ใช่ Java 11.0.2 ที่ version ตรงกัน | not_comparable |
| LibreSSL 3.3.6 | version label ตรง แต่ cipher order ทำด้วยมือและไม่มี groups/signatures/extensions | not_comparable |

เพิ่ม profile_version (`headerlens-intersection-v1`), modeled ordered ciphers/protocols และ comparison reason ทุกแถว; legacy field `connected` หมายถึง predicted intersection ภายใต้ model version นี้ ไม่ใช่ actual completed handshake UI แสดง modeled match และ not_comparable ไม่มีการเปลี่ยน selected cipher ให้เลียนแบบ baseline จำนวน profiles ไม่ใช้ยืนยัน coverage parity

## หลักฐาน live ที่ pin IP

เก็บสอง attempts ที่ `docs/round3-live-evidence.json` เป็น observation ไม่ใช่ golden fixture

| Probe | Attempt 1 | Attempt 2 |
| --- | --- | --- |
| TLS 1.2 ID cache, tickets disabled | timeout → inconclusive | assigned/offered/echoed ID ตรงกัน, abbreviated/resumed=true |
| RSA-PSS-RSAE SHA256 | timeout | selected 0x0804, signature verified, handshake completed |
| RSA-PSS-RSAE SHA384 | timeout | selected 0x0805, signature verified, handshake completed |
| RSA-PSS-RSAE SHA512 | verified | verified |
| ECDSA SHA256 | verified | verified |
| ECDSA SHA384 / Ed25519 | profile rejected | profile rejected |
| ML-DSA44 | not_tested: local verifier limitation | เช่นเดียวกัน |

RSA fingerprint: A633F4938E4B7CE2C70214F60ECD7C5570C1681EFE1B9673846EB9275E645081

ECDSA fingerprint: 8C52547FD86249987285F55D10A781C685D41DAE1255F689C7530EDCD89472D9

จึงยืนยันได้ว่า endpoint ที่ pin สามารถ negotiate RSA-PSS ทั้งสาม algorithms ภายใต้ constrained profiles ในเวลาที่ตรวจ ไม่ควรลบเพื่อให้ list เท่ากับ baseline ที่รายงานเพียง ECDSA SHA256 ยังไม่ทราบ profile/backend/time condition ที่ทำให้ baseline enumerate ต่างกัน

## สถานะงานและขอบเขตที่ยังไม่พิสูจน์

| งาน | สถานะ | เหตุผล/ข้อจำกัด |
| --- | --- | --- |
| Session ID detection/error separation | fixed | controlled positive/no-cache/assigned-only/TLS1.3/error/timeout และ live resumed ผ่าน |
| TLS 1.3 selected-and-verified signatures | fixed | RSA สาม schemes/ECDSA, invalid signature, protocol fallback, profile rejection และ error มี regression; live ยืนยันทั้งสี่ schemes |
| PQ signature verdict/readiness wording | fixed | ไม่ยืนยัน positive/negative เกินหลักฐาน; local limitation เป็น not_tested |
| PQ authentication capability coverage | unverified | ไม่มี ML-DSA/SLH-DSA verifier ใน provider ที่ใช้ จึงทดสอบ authentication จริงไม่ได้ ไม่ได้หมายถึง server ไม่รองรับ |
| Verdict contract, migration, UI/export/score consumers | fixed | nullable mapping, error propagation, neutral coverage และ schema v2; ไม่เอา unknown เป็น safe |
| Legacy active vulnerability coverage | partially fixed | แก้ false-negative จาก error/ไม่มี probe; CCS ยังรวมรายละเอียดบาง transport/parser failure และ SSLv2/DROWN legacy negative ยัง inconclusive; ROBOT/BEAST/LUCKY13 คง indicator scope |
| Four client discrepancies | fixed | ตรวจ source definitions และส่ง not_comparable พร้อมเหตุผลตามนิยาม model |
| Exact client wire-profile parity | deferred | ไม่ได้มี verified/versioned ClientHello dataset สำหรับสี่ profiles; การเปลี่ยน cipher order เดาจากผล endpoint ไม่ถูกต้อง |
| Six protocols / 24 suites / 32 pairs | fixed (regression preservation) | report comparison ตรง numeric IDs; controlled inventory ทดสอบ detector จริงเพิ่มเติม แต่ไม่อ้าง full historical endpoint detector parity |
| Dual certs/chains/fingerprints, TLS1.2 signatures, NPN/preferences, Brotli, expiry, 91/B | fixed (regression preservation) | fixtures และชุดเดิมผ่าน ไม่แก้ scoring formula/positive evidence เหล่านี้ |
| HTTP no-follow/follow/peer scope | fixed (preserved) | local 301→200 fixture ตรวจ peer ต่อ response; ไม่มีการนำ IPv4 baseline มาแทน HTTP IPv6 |
| Full fresh end-to-end Cloudflare audit parity | unverified | live รอบนี้เจาะ session/signatures เท่านั้น ไม่อ้างว่า re-scan protocol/cipher/certificate/HTTP ทุกส่วนครบ |

## Confirmed discrepancy กับ hypothesis

Confirmed จาก JSON: session-ID รายงานต่าง baseline, TLS1.3 list มี RSA เพิ่ม, สี่ client rows ต่าง และ HTTP peer คนละ address

Confirmed จาก source: tickets ยังเปิดใน ID probe เดิม, error ถูกกลืนเป็น false, ID equality ถูกใช้แทน abbreviated proof, TLS1.3 ไม่มี signature/Finished verification, PQ negative และ Ticketbleed negative เกินหลักฐาน, simulations เป็น intersection model

Hypotheses ที่ไม่ฟันธง: timeout เป็นเหตุของผลเก่ารอบ 3 โดยตรงหรือไม่, baseline ขาด RSA เพราะ profile/backend/time ใด, cipher mismatch ของ client มาจาก server engine หรือ wire profile ไม่ตรงกัน Live attempts ใหม่ไม่สามารถย้อนพิสูจน์ transcript เก่าได้

## Regression และคำสั่งตรวจ

| คำสั่ง | ผล |
| --- | --- |
| `node --check src/app.js` | ผ่าน |
| `node --test tests/*.test.cjs` | ผ่าน 5 files |
| `cargo test --manifest-path src-tauri/Cargo.toml --all-targets` | ผ่าน 54 tests; ignored 3 live tests โดยตั้งใจ; binaries ไม่มี unit tests |
| `cargo test --manifest-path src-tauri/Cargo.toml --lib live_round3_pinned_probe_evidence -- --ignored --nocapture` | ผ่านสอง attempts; การผ่านหมายถึงเก็บ observation สำเร็จ ไม่ได้บังคับ endpoint เป็น golden expected |
| `cargo build --manifest-path src-tauri/Cargo.toml --bins` | ผ่าน |
| `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets` | ผ่าน exit 0 พร้อม warnings; ไม่ใช่ warning-free lint |
| `git diff --check` | ผ่าน |

ระหว่างพัฒนาพบและแก้ failure จาก legacy history round-trip หลังเพิ่ม fields, moved HTTP field ใน Rust และ test mock ที่ไม่คืน section action HTML แล้วรันใหม่จนผ่าน

Controlled fixtures ใช้ local rustls servers (RSA/ECDSA) และ wire fixtures: cache positive/disabled/forgetting, TLS1.3 rejection of TLS1.2 probe, selected/verified signatures, deliberately corrupted CertificateVerify, timeout, malformed transport, fragmented response, exact fallback alert/other alert/EOF และ real cipher enumeration positive/negative/error มี self-contained DER fixtures; ไม่ต้องดาวน์โหลดหรือเรียก OpenSSL ตอนทดสอบ

JSON replay tests ยืนยันเพียง report comparison และ preservation; ไม่อ้างเป็น detector tests การตรวจ 24/32 suites, cert fingerprints และ baseline rating แบบ replay ถูกระบุแยกจาก controlled handshake tests และ scoring function tests อย่างชัดเจน
