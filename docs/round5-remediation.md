# HeaderLens — remediation รอบ 5

วันที่ 5 ธันวาคม 2026 (Asia/Bangkok)

## ขอบเขต

`headerlens-round-5-review.md` ยืนยันว่า 3 ประเด็น P1 ของรอบ 4 แก้ที่ระดับ report/export แล้ว แต่ขอ **source diff + targeted test results** แทนการตรวจ JSON อย่างเดียว สำหรับ 5 acceptance items โดยเฉพาะ item แรก: "SSLv2 recognized response vs timeout/empty/truncated/parser error ให้ verdict ต่างกันถูกต้อง"

ตรวจ source ตาม acceptance list ทั้ง 5 ข้อ พบ **bug จริง 1 รายการ** ในจุดที่ 1 (ไม่ใช่แค่ JSON-level concern) ส่วนข้อ 2–5 ตรวจแล้วว่ามี contract/tests รองรับอยู่แล้วจากรอบ 4 ไม่ต้องแก้เพิ่ม

## Bug ที่พบและแก้: truncated SSLv2 record ถูกจัดเป็น accepted ผิด

**Root cause (ยืนยันจาก source, ไม่ใช่เดาจาก review):** `probe_sslv2` ([tls_scanner.rs:4125](../src-tauri/src/tls_scanner.rs)) อ่าน record body ด้วย `stream.read(&mut rest)` เข้า buffer ที่ถูก zero-init ไว้ก่อน (`vec![0u8; to_read]`) แล้ว `.extend_from_slice(&rest)` ทั้ง buffer โดยไม่ตรวจว่าอ่านได้ครบจริงหรือไม่ — ถ้า connection ถูกตัดกลาง record (เช่น network drop), `read()` คืน `Ok(n)` ที่ `n < to_read` ซึ่ง**ไม่ใช่ error** จึงไม่ถูกจับ ผลคือ bytes ที่ไม่ได้รับจริงถูกเติมด้วย zero padding แล้วส่งเข้า `parse_sslv2_server_hello` เสมือนเป็น record ที่สมบูรณ์

ผลที่ตามมา: ถ้า header ส่วนแรก (11 byte แรกของ payload) มาถึงสมบูรณ์พอดีก่อน connection ขาด (`msg_type=0x04` ครบ, `cert_len=0`, `cipher_specs_len=3` ฯลฯ) แต่ cipher spec bytes จริงไม่มาถึง — `parse_sslv2_server_hello` จะ clamp ขอบเขตด้วย `.min(payload.len())` แล้วคืน `Some(vec![])` (ciphers ว่าง) ทำให้ `probe_sslv2` รายงาน **accepted=true** (เข้าใจผิดว่า server รองรับ SSLv2) จาก connection ที่แค่หลุดกลางทาง — นี่คือสิ่งที่ review ข้อ 1 เตือนไว้พอดี: "truncated/malformed response และ parser failure ไม่ถูกเหมารวมเป็น not_vulnerable" (และในทางกลับกัน ไม่ควรถูกเหมารวมเป็น vulnerable ด้วย)

**ลองแก้รอบแรกด้วย `read_exact`** (บังคับอ่านให้ครบ `to_read` byte มิฉะนั้น error) **แต่พบว่าทำให้เคสที่พบจริงบ่อยกว่าพัง**: เมื่อ server ตอบ TLS alert สั้น ๆ (7 byte) กลับมาเพื่อปฏิเสธ SSLv2 ClientHello, byte แรกของ alert (`0x15`) ไม่มี high-bit จึงถูก parse ตาม 3-byte-header convention ได้ `rec_len` ที่ผิดเพี้ยนมาก (เช่น 5379) เพราะ byte เหล่านั้นไม่ใช่ SSLv2 record จริง การบังคับ `read_exact` ให้ครบ 5379 byte (ที่ไม่มีทางมาถึงเพราะ connection ปิดไปแล้ว) ทำให้เคสนี้กลายเป็น Inconclusive ทั้งที่ควรเป็น **explicit_reject** (คำตอบสั้น ๆ ที่ชัดเจนว่าไม่ใช่ SSLv2) — regression ที่ร้ายแรงกว่าเดิมสำหรับการใช้งานจริงกับ cloudflare.com

**แก้ที่ถูกต้อง:** อ่านด้วย `.read()` ตามเดิม แต่ **ไม่ zero-pad ส่วนที่ไม่ได้อ่านจริง** (ใช้ `&rest[..got]` เท่านั้น) แล้วถ้า `got < to_read` (อ่านไม่ครบ) ให้ตรวจ **msg_type byte เดียว** ที่มีอยู่แล้วเสมอในกรณีนี้ (ไม่ต้องรอ record ครบ เพราะ offset ของ msg_type ไม่ขึ้นกับความยาว record ที่เหลือ):
- ถ้า byte นั้นมีและ **ไม่ใช่ `0x04`** → ชี้ชัดว่าไม่ใช่ SSLv2 SERVER-HELLO ไม่ว่า record ที่เหลือจะมาครบหรือไม่ → `explicit_reject=true` (ครอบคลุมเคส TLS alert ที่ byte แรกไม่ตรง)
- ถ้า byte นั้นไม่มี (ยังไม่ได้รับเลย) หรือมีและ **เป็น `0x04`** (ดูเหมือนความพยายามจริงที่ยังไม่ครบ) → `inconclusive` (ไม่ accept, ไม่ reject) ครอบคลุม bug ที่พบ

ผลคือ: timeout (จับโดย outer `timeout()` wrapper), no response เลย (`read_exact(&mut hdr)` fail), truncated record ที่ดูเหมือนพยายามจริง (msg_type=0x04 แต่ไม่ครบ), truncated record ที่ชัดเจนว่าไม่ใช่ SSLv2 (msg_type≠0x04), parser failure บน record ที่ครบสมบูรณ์ (ไม่ใช่ SERVER-HELLO ที่ valid) และ accepted (record ครบและ valid) — ทั้ง 6 กรณีแยกจากกันถูกต้องแล้ว ไม่มีกรณีไหนถูกเหมารวมเป็น "not_vulnerable"/"vulnerable" อย่างผิด ๆ

## Source diff

```
src-tauri/src/tls_scanner.rs              | 25 +++++++++++++++++++++----
src-tauri/src/tls_scanner_round3_tests.rs | 24 ++++++++++++++++++++++++
2 files changed, 45 insertions(+), 4 deletions(-)
```

ดู commit สำหรับ diff เต็ม — เปลี่ยนเฉพาะ body-read logic ภายใน `probe_sslv2` ไม่แก้ `parse_sslv2_server_hello` (ยัง pass `test_parse_sslv2_server_hello_ciphers` เดิมโดยไม่แก้ไข) และไม่แก้ caller ใด ๆ (`sslv2_ok`/`sslv2_explicit_reject` ยัง type/semantics เดิมจากรอบ 4)

## ผล targeted tests

เพิ่ม assertion block ที่ 4 ใน `sslv2_probe_distinguishes_accept_explicit_reject_and_inconclusive` (ไม่สร้าง test function ใหม่ — ต่อยอด regression test เดิมของรอบ 4): mock server ส่ง header ประกาศ record 30 byte แต่ส่งจริงแค่ 11 byte แรก (msg_type=0x04 ครบ) แล้วปิด connection ก่อน cipher spec/conn-id มาถึง — ยืนยันว่าได้ `(false, false, [])` (inconclusive) ไม่ใช่ `(true, false, [])` (accepted) ที่เคยเป็น bug

```
cargo test --lib sslv2
running 2 tests
test tls_scanner::tests::test_parse_sslv2_server_hello_ciphers ... ok
test tls_scanner::round3_tests::sslv2_probe_distinguishes_accept_explicit_reject_and_inconclusive ... ok
test result: ok. 2 passed; 0 failed

cargo test --lib
test result: ok. 58 passed; 0 failed; 3 ignored

cargo build   # full workspace, lib + bin
Finished `dev` profile — only the 2 pre-existing unrelated dead-code warnings

node tests/batch-tls.test.cjs tests/compare-tls.test.cjs tests/round3-reference.test.cjs \
     tests/testssl-import.test.cjs tests/tls-presentation.test.cjs
# all 5 files exit 0
```

ยืนยันระหว่างแก้ว่าถ้าใช้ `read_exact` (รอบแรกที่ลองแล้วทิ้ง) test เดิมของ item #2 (TLS-alert explicit-reject case) จะ **FAILED** — เก็บไว้เป็นหลักฐานว่า approach แรกผิดจริง ไม่ใช่แค่ทฤษฎี

## ตรวจ acceptance items ที่เหลือ (ข้อ 2–5) — ไม่พบจุดที่ต้องแก้เพิ่ม

| Acceptance item | ตรวจแล้ว | หลักฐาน |
| --- | --- | --- |
| 2. Client model ไม่แสดงเป็น actual connection success/failure; legacy aliases/`connected=false` มี contract ชัดเจน | ตรวจ source: `connected` field มี doc comment ระบุชัดว่า "never attempted" ไม่ใช่ "attempted and failed"; UI/raw_summary/markdown ไม่มีข้อความ "connection failed/rejected" หลงเหลือ (ตรวจด้วย `grep` ไม่พบ) | มี migration test `client_simulation_json_migrates_legacy_connected_field_to_model_matched` อยู่แล้วจากรอบ 4 |
| 3. BREACH ใช้ actual peer/URL/headers จาก request ที่ตัดสินจริง แยกจาก `/http_headers`/redirect hops | ตรวจ source: `probe_http_and_hsts` ไม่เคย resolve DNS ใหม่ ใช้ `addr` เดียวกับ TLS เสมอ; `evaluated_url`/`peer_addr`/`accept_encoding_sent` export จริงจากรอบ 4 | มี test `breach_http_probe_never_claims_a_decided_peer_without_a_response` |
| 4. Nullable verdict consumers ไม่ cast null เป็น safe | ตรวจ `cli_report.rs` test `unknown_verdict_export_keeps_null_and_coverage` ครอบ JSON/markdown/HTML/SARIF ทั้ง 4 consumer; `app.js`'s `tlsVulnStatus(null)` คืน `'inconclusive'` | test มีอยู่แล้วจากรอบก่อน ยังผ่าน |
| 5. Regression rating/cipher/session/signature ที่มีอยู่ยังผ่าน | รัน `cargo test --lib` เต็ม | 58 passed, 0 failed |

Review เองระบุไว้ว่า "ไม่จำเป็นต้องเพิ่มข้อกำหนดใหม่ไม่รู้จบเพื่อปิดงานเดิม" — จึงไม่เพิ่ม request/probe-ID field ใหม่สำหรับ BREACH (ข้อจำกัดที่ยกไว้ใน "ข้อที่ต้องประเมินอย่างถูกต้อง" ข้อ 3 ของ review ไม่ใช่ required acceptance item) และไม่สร้าง wire-profile client simulation ใหม่ตามที่ระบุไว้แล้วในรอบ 4
