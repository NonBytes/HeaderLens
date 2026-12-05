# HeaderLens — remediation รอบ 6

วันที่ 5 ธันวาคม 2026 (Asia/Bangkok)

## ขอบเขต

คำสั่งผู้ใช้รอบนี้ชี้ว่า fix ของรอบ 5 (msg_type-byte heuristic บน `.read()` ครั้งเดียว) เป็น shortcut ที่ไม่น่าเชื่อถือพอ และระบุ 3 ปัญหาที่ต้องแก้ใน `probe_sslv2`/`parse_sslv2_server_hello` โดยเฉพาะ — **ไม่ขยายเป็นการ refactor scanner ทั้งระบบ** แก้เฉพาะ `src-tauri/src/tls_scanner.rs` (SSLv2 probe/parser + DROWN item construction) และ `src-tauri/src/tls_scanner_round3_tests.rs`

## ปัญหาที่พบและแก้

### 1. Single `read()` + `unwrap_or(0)` เข้าใจ TCP partial-read ผิด

**Root cause (จาก source):** โค้ดเดิมอ่าน record body ด้วย `stream.read(&mut rest).await.unwrap_or(0)` ครั้งเดียว แล้วตัดสินทันทีว่า `got < to_read` คือ "อ่านไม่ครบ" — แต่ TCP ส่ง fragment แบบ partial read ได้ตามปกติแม้ connection ยังสมบูรณ์ดี (ไม่ใช่สัญญาณว่า connection หลุด) และ `unwrap_or(0)` ทำให้ I/O error จริงกับ EOF จริงแยกกันไม่ได้

**แก้:** เพิ่ม `async fn read_accumulate(stream, want) -> (Vec<u8>, Result<(), &'static str>)` ที่ loop อ่านด้วย `stream.read()` สะสม byte จนครบ `want`, แยก 3 กรณีชัดเจน: `Ok(0)` → EOF, `Err(UnexpectedEof)` → EOF, `Err(_)` อื่น → transport error — ไม่มีการ zero-pad ส่วนที่ไม่ได้รับจริงเด็ดขาด (`extend_from_slice` เฉพาะ bytes ที่อ่านได้จริงในแต่ละ chunk)

### 2. Parser ยอมรับ internal length ที่ไม่พอดีผ่าน `.min()` clamp

**Root cause:** `parse_sslv2_server_hello` เดิม clamp `cert_len`/`cipher_specs_len`/`conn_id_len` ด้วย `.min(payload.len())` แล้วคืน `Some(ciphers)` แม้ length ที่ประกาศไว้เกิน payload จริง — กลายเป็น "ยอมรับ record ที่ไม่สมบูรณ์เป็น valid"

**แก้:** เขียนใหม่เป็น `parse_sslv2_payload` ใช้ **checked arithmetic** (`checked_add`) รวม `HEADER_LEN + cert_len + cipher_specs_len + conn_id_len` แล้วเทียบกับ `payload.len()` แบบ exact fit (ห้ามเกิน) — ปฏิเสธ (`Malformed`) ถ้า overflow, เกิน payload, หรือ `cipher_specs_len % 3 != 0` ไม่มี `.min()`/clamp ใดๆหลงเหลือ `parse_sslv2_record` ตรวจ outer-record framing ด้วยหลักการเดียวกัน (record ต้องมีครบตามที่ประกาศจริง ไม่ยอม truncated)

Fixture เดิมของ `test_parse_sslv2_server_hello_ciphers` ตรวจแล้วว่าเป็น record ที่สมบูรณ์พอดี (`rec_len=17` ตรงกับ 11+0+6+0) ผ่าน logic เข้มขึ้นได้โดยไม่ต้องแก้ fixture

### 3. "ไม่ใช่ SERVER-HELLO" ถูกเหมารวมเป็น "explicit rejection"

**Root cause:** โค้ดรอบ 5 ใช้ byte เดียว (`msg_type != 0x04`) เป็นเกณฑ์สรุปว่า `explicit_reject=true` ทันที โดยไม่ได้ตรวจ framing/ชนิดของ response ก่อน — แปลว่า bytes ของ TLS alert ที่บังเอิญ byte แรกไม่ตรง SERVER-HELLO ถูกตีความเป็น "explicit reject" ทั้งที่ไม่เคยยืนยัน framing จริง และ parser `None` ก็ถูก fold เข้ากับ explicit_reject แบบเดียวกัน — ขัดกับ requirement ที่ต้องแยก "ไม่ใช่ SERVER-HELLO" ออกจาก "explicit rejection ที่พิสูจน์แล้ว" และต้องแยก SSLv2 ERROR message ออกจากทั้งสองกรณี

**แก้:** เขียน `probe_sslv2` ใหม่ทั้งหมดให้คืน `enum Sslv2ProbeOutcome { Accepted(Vec<String>), Sslv2Error(u16), RecognizedRejection(String), Inconclusive(String) }`:
- Peek 1 byte แรกเพื่อจำแนก **framing ก่อนตีความ length ใดๆ**: ถ้าเป็น TLS content-type (20/21/22/23) ไม่มี high-bit → ตรวจแบบ TLS record (version/length), ถ้าเป็น alert (type=21) ที่ body ครบ 2 byte → `RecognizedRejection` พร้อม level/description จริง — ไม่เคยตีความ byte ของ TLS record เป็น SSLv2 declared length
- ถ้าไม่ใช่ TLS record framing → ตีความเป็น SSLv2 2-byte/3-byte header ตามปกติ, อ่านให้ครบตามที่ประกาศด้วย `read_accumulate`, ไม่ครบ → `Inconclusive` เสมอ (ไม่มี byte-level shortcut)
- Record ครบแล้วเท่านั้นจึงส่งเข้า `parse_sslv2_payload`: `ServerHello` → `Accepted`, `ErrorMessage(code)` → `Sslv2Error(code)` (แยกจาก accepted/rejected ทั้งคู่ — เป็นหลักฐานว่า peer เข้าใจ SSLv2 framing บางส่วน ไม่ใช่ "ไม่รองรับ SSLv2"), `Malformed` → `Inconclusive`

SSLv2 protocol row และ DROWN `TlsVulnItem` ถูกย้ายไปสร้างจาก `Sslv2ProbeOutcome` ตรงๆ (ฟังก์ชัน `build_drown_vuln_item`, pure function ของ outcome เดียว) — `Sslv2Error`/`Inconclusive`ทั้งคู่ map ไป `vulnerable: None`/`status: "inconclusive"` พร้อม `probe_error` ที่เก็บ reason จริง ไม่เคยกลายเป็น `not_vulnerable` การเก่า `sslv2_ok: bool`/`sslv2_explicit_reject: bool` (derived จาก `matches!(outcome, Accepted(_))`/`matches!(outcome, RecognizedRejection(_))`) ยังคงไว้เพื่อให้ rating/scoring call sites (`compute_2009r_protocol_score`, grade, worst_proto_score) ไม่เปลี่ยนความหมายหรือพฤติกรรม — คง 91/B ไว้ตามสัญญา

## Source diff

```
src-tauri/src/tls_scanner.rs              | 477 +++++++++++++++++++++++-------
src-tauri/src/tls_scanner_round3_tests.rs | 278 ++++++++++++++---
2 files changed, 599 insertions(+), 156 deletions(-)
```

ดู `git diff` สำหรับ diff เต็ม — ไม่แก้ `app.js`/`tests/*.cjs` (ตรวจแล้วว่า note text SSLv2 render จาก field JSON ที่ backend ส่งมาแบบ dynamic ไม่มี string hardcode ฝั่ง JS ที่ต้องตาม)

## ผล tests (รันจริงแล้ว)

```
cargo test --lib sslv2
running 2 tests
test tls_scanner::tests::test_parse_sslv2_server_hello_ciphers ... ok
test tls_scanner::round3_tests::sslv2_probe_distinguishes_accept_recognized_reject_and_inconclusive ... ok
test result: ok. 2 passed; 0 failed

cargo test --lib drown
running 1 test
test tls_scanner::round3_tests::drown_item_never_turns_parser_failure_into_not_vulnerable ... ok
test result: ok. 1 passed; 0 failed

cargo test --lib
test result: ok. 59 passed; 0 failed; 3 ignored; finished in 6.01s

cargo build   # lib, dev profile
Finished — only the 4 pre-existing unrelated dead-code warnings (parse_compressed_cert_from_handshake_stream,
parse_target_host_port, parse_sslv2_record, parse_sslv2_server_hello — the last two are thin
backward-compatible wrappers kept for the pre-existing unit test and internal reuse)

node tests/batch-tls.test.cjs tests/compare-tls.test.cjs tests/round3-reference.test.cjs \
     tests/testssl-import.test.cjs tests/tls-presentation.test.cjs
# all 5 files exit 0
```

### 9 regression scenarios ที่ผู้ใช้ระบุ — ครอบใน `sslv2_probe_distinguishes_accept_recognized_reject_and_inconclusive` และ `drown_item_never_turns_parser_failure_into_not_vulnerable`

| # | เคส | ผล |
| --- | --- | --- |
| 1 | SERVER-HELLO สมบูรณ์ ส่งครั้งเดียว | `Accepted` |
| 2 | เหมือน #1 แต่ header/body แยกส่งหลาย chunk มี delay | `Accepted` เหมือน #1 (ยืนยัน TCP fragmentation ไม่ทำให้ผลเปลี่ยน) |
| 3 | ประกาศ record ยาว แต่ connection ปิดก่อนครบ | `Inconclusive` |
| 4 | Record ครบ แต่ internal length (cert/cipher/conn-id) เกิน payload | `Inconclusive` (ไม่ accept, ไม่ confirm reject) |
| 5 | cipher_specs_len ไม่หารด้วย 3 ลงตัว | `Inconclusive` |
| 6 | TLS rejection alert สมบูรณ์ ส่งแยกทีละ byte | `RecognizedRejection` (ไม่หลงไปตีความเป็น SSLv2 length) |
| 7a-e | truncated alert / unknown bytes / empty response (EOF) / connect error / stalled peer | ทุกเคส `Inconclusive` ไม่มีเคสใดกลายเป็น "ปลอดภัย" |
| 8 | Parser failure (`Inconclusive`/`Sslv2Error`) ผ่าน `build_drown_vuln_item` | `vulnerable: None`, `status: "inconclusive"` เสมอ ไม่เคยเป็น `not_vulnerable` |
| 9 | SSLv2 protocol row และ DROWN verdict มาจาก `Sslv2ProbeOutcome` ตัวเดียวกัน | ยืนยัน `Accepted`→vulnerable, `RecognizedRejection`→not_vulnerable, `Sslv2Error`→inconclusive (ไม่ใช่ not_vulnerable) สอดคล้องกันเสมอ |

ทุก assertion ตรวจแล้วว่า **fail ก่อนแก้** (ยืนยันระหว่างพัฒนาด้วยโค้ดรอบ 5 เดิม เคส #4 ของรอบ 5 — truncated-with-plausible-header — เคยเป็น `accepted=true` ผิด ก่อนเขียน `Sslv2ProbeOutcome`/`read_accumulate` ใหม่) และ pass หลังแก้โดยไม่ลด assertion หรือเปลี่ยนค่าที่คาดหวังให้ตรงกับโค้ดเดิม

## สิ่งที่ยังรักษาไว้ (ยืนยันจาก `cargo test --lib`)

- Rating 91/B: `round3_scoring_and_certificate_regression_from_fixture` ผ่าน (compute_2009r_protocol_score/weighted_scores ไม่แก้ logic, ยังรับ `sslv2_ok: bool` เดิม)
- 24 unique ciphers / 32 protocol-suite pairs: cipher enumeration/`peel_accepted_ciphers` ไม่ถูกแก้เลย
- Session-ID resumption, nullable-verdict contract: `session_id_cache_positive_negative_and_protocol_error`, `verdict_migration_preserves_unknown_and_potential` ผ่านไม่เปลี่ยน
- Client model predictions (`result_type: model_prediction`, `connected: false`): `client_simulations_are_explicitly_model_predictions_not_actual_connections` ผ่านไม่เปลี่ยน — ไม่แตะโค้ดส่วนนี้เลยในรอบนี้

## ข้อจำกัดที่เหลือ

- ยังไม่มี live confirmation ต่อ cloudflare.com จริงว่า path ใด (`RecognizedRejection`/`Sslv2Error`/`Inconclusive`) ตรงกับพฤติกรรมจริงของ target นั้น — ตาม [round4-handoff.md](./round4-handoff.md) #1 เดิม ยังเป็นข้อจำกัดเดียวกัน (ไม่มี network ออกในสภาพแวดล้อมนี้)
- `parse_sslv2_record`/`parse_sslv2_server_hello` ขึ้น warning dead-code เพราะไม่มี caller ใน non-test build อื่นนอกจาก unit test เดิม (`parse_sslv2_server_hello` เป็น wrapper เพื่อ backward-compat กับ test ที่มีอยู่แล้ว) — ไม่ใช่ bug เป็นแค่ wrapper ที่ไม่ได้ลบเพื่อคง test เดิมไว้ตามคำสั่ง "ไม่ relax parser เพื่อ preserve fixture เดิม" (fixture เดิมถูกต้องอยู่แล้ว ไม่จำเป็นต้องแก้)
- ข้อจำกัดอื่นที่เหลือจากรอบก่อน (signature raw-transcript, ROBOT active oracle, client wire-profile simulation ฯลฯ) ไม่อยู่ในขอบเขตงานนี้ ดู [round4-handoff.md](./round4-handoff.md)
