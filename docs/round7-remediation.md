# HeaderLens — remediation รอบ 7

วันที่ 5 ธันวาคม 2026 (Asia/Bangkok)

## ขอบเขต

คำสั่งผู้ใช้รอบนี้ระบุ validation gaps ที่เหลือใน `probe_sslv2`/`parse_sslv2_server_hello` หลังรอบ 6 สามงาน: (1) TLS alert ที่นำมาใช้เป็น rejection evidence ต้องถูกตรวจก่อน ไม่ใช่ content-type=21 + body_len=2 ใดๆก็ได้ (2) SSLv2 framing/padding และ SERVER-HELLO field semantics ยังไม่ครบ (3) test timeout เดิม (`test7e`) ทดสอบ delayed EOF ไม่ใช่ deadline จริง — แก้เฉพาะ `src-tauri/src/tls_scanner.rs` (SSLv2 probe/parser) และ `src-tauri/src/tls_scanner_round3_tests.rs` ไม่ refactor ส่วนอื่นของ scanner

อ้างอิง spec: Kipp E.B. Hickman, "The SSL Protocol" (draft-hickman-netscape-ssl, Feb 1995) — ตรวจผ่าน WebFetch ต่อ https://ssllib.sourceforge.net/SSLv2.spec.html จริงก่อนเขียน validation ไม่เดาค่า

## งาน 1 — ตรวจ TLS alert ก่อนใช้เป็น rejection evidence

**Root cause (จาก source):** `probe_sslv2` เดิมเช็คแค่ `first_byte == 21 && body_len == 2` แล้วถือว่า **ทุกค่า** `(level, description)` เป็น `RecognizedRejection` ทันที — body `[0x00, 0xff]` (level ไม่ valid, description ไม่มีความหมาย) ก็เข้า branch นี้ได้ และ caller (`build_drown_vuln_item`) จะสรุป DROWN เป็น `not_vulnerable` จาก response ที่ไม่มีความหมายจริง

**แก้:** เพิ่ม allow-list ชัดเจนของ fatal-level alert descriptions ที่ probe นี้ยอมรับเป็นหลักฐาน rejection (`SSLV2_REJECTION_FATAL_ALERTS`: unexpected_message=10, handshake_failure=40, illegal_parameter=47, decode_error=50, protocol_version=70, insufficient_security=71 — ชุดจาก RFC 5246 AlertDescription ที่สื่อว่า peer ปฏิเสธ/parse ClientHello ที่ผิดปรกติไม่ได้) ต้อง `level == fatal(2)` **และ** `description` อยู่ใน allow-list เท่านั้นจึงเป็น `RecognizedRejection`; นอกนั้น (level ผิด, description ไม่รู้จัก, warning-level) → `Inconclusive` พร้อม reason ระบุ level/description จริง ไม่เคยถือว่า TLS record หรือ 2-byte alert body ทุกชนิดคือ "ปลอดภัยจาก DROWN" — scope ยังจำกัดที่ host/port ที่ทดสอบเหมือนเดิม (ไม่เปลี่ยน)

**Tests** (`sslv2_alert_rejection_requires_recognized_fatal_description`):
- `handshake_failure(40)` และ `protocol_version(70)` แบบส่งครบและแบ่งส่งทีละ byte → `RecognizedRejection` ทั้ง 4 กรณี
- level ผิด (0x05) พร้อม description ที่อยู่ใน allow-list (40) → `Inconclusive` (level ไม่ valid ต้องไม่ถูกมองข้าม)
- fatal level แต่ description ไม่รู้จัก (`close_notify`=0 ที่ fatal) → `Inconclusive`
- warning-level (1) พร้อม description ที่ปรกติ fatal จะยอมรับ (40) → `Inconclusive` (level ต้องตรงด้วย ไม่ใช่แค่ description)
- truncated alert และ timeout ยัง cover โดย test เดิม (`...accept_recognized_reject_and_inconclusive` #7a) และ test ใหม่ของงาน 3

## งาน 2 — SSLv2 framing/padding และ SERVER-HELLO field semantics

**Root cause (จาก source + reproduction จริงผ่าน pure parser):** `parse_sslv2_payload` เดิมไม่ตรวจ `server_version`, ไม่ตรวจความสัมพันธ์ `session_id_hit`/`cert_type`/`cert_len`/`cipher_specs_len`, ไม่ตรวจ `conn_id_len` ตามช่วงที่ spec กำหนด, และ `total > payload.len()` (ไม่ใช่ `!=`) ปล่อยให้ trailing byte ที่ไม่มี field ไหนอ้างถึงหลุดผ่านเป็น "padding" ทั้งที่ยังไม่เคยตรวจ padding จริง ส่วน `parse_sslv2_record` ไม่เคยอ่าน/ใช้ padding-length byte ของ 3-byte header เลย ยืนยันแล้วว่า 3 เคสที่ผู้ใช้ reproduce (`server_version=0xffff`, trailing byte, padding_len=255/body 30 bytes) ยังคืน `ServerHello` ก่อนแก้จริง

**แก้ (อ้างอิง Hickman draft §1.1, §2.6):**
- `server_version` ต้องเท่ากับ `0x0002` (ค่าเดียวที่ spec นิยามสำหรับ SSL 2.0) — อื่นคือ `Malformed`
- `session_id_hit` nonzero (hit): `cert_type`/`cert_len`/`cipher_specs_len` ต้องเป็น 0 ทั้งหมด ("If the SESSION-ID-HIT flag is non-zero then the CERTIFICATE-TYPE, CERTIFICATE-LENGTH and CIPHER-SPECS-LENGTH fields will be zero")
- `session_id_hit == 0` (miss): `cert_type`/`cert_len` ต้องสอดคล้องกัน — `cert_type=1` (SSL_X509_CERTIFICATE, ค่าเดียวที่ spec นิยาม) ต้องมี `cert_len > 0`; `cert_type=0` ต้องมี `cert_len = 0`; อื่นคือ unsupported cert_type → `Malformed` (แก้ประเด็นที่ review ชี้: `cert_type=1` กับ `cert_len=0` คือข้อขัดแย้งเชิง semantic ไม่ใช่ handshake ที่ valid)
- `conn_id_len` ต้องอยู่ในช่วง 16-32 bytes ("The length of the CONNECTION-ID must be between 16 and 32 bytes, inclusive") ทั้งกรณี hit และ miss
- `total` (ผลรวม header+cert+cipher+connid) ต้อง **เท่ากับ** `payload.len()` พอดี (เปลี่ยนจาก `>` เป็น `!=`) — trailing byte ที่ไม่มี field ไหนอ้างถึงไม่ถูกทนเป็น "padding" อีกต่อไป เพราะ padding ถูกย้ายไปตรวจที่ระดับ record framing แล้ว (ข้อต่อไป)
- `parse_sslv2_record`: 2-byte header = "the record has no padding" (ไม่มี padding ทุกกรณี); 3-byte header = byte ที่ 3 คือ padding length จริง — probe นี้ไม่เคย negotiate cipher จึงไม่มีการเข้ารหัสจริง และตาม spec "When SSL records are sent in the clear ... the amount of PADDING-DATA will be zero" ดังนั้น `padding_len != 0` บน response ที่ไม่มี cipher คือรูปแบบที่ probe นี้ไม่มีฐานจะตีความ (ต้อง decrypt จึงจะรู้) → `Malformed`/`Inconclusive` ไม่เดาเป็น accepted/rejected; `padding_len == 0` ทำงานเหมือน 2-byte header ทุกประการ
- Network path (`probe_sslv2`) เปลี่ยนให้ประกอบ raw header+body ที่อ่านมาแล้ว ส่งเข้า `parse_sslv2_record` ตัวเดียวกับที่ pure-parser ใช้ (เดิมมี header-parsing logic คนละชุดระหว่าง network path กับ `parse_sslv2_record` — ตอนนี้เหลือจุดเดียว ("single source of truth") ตามที่ผู้ใช้ขอ "ใช้กติกาเดียวกัน"

**แก้ fixture ที่ review ชี้**: `valid_server_hello_body()` (round3_tests.rs) และ `test_parse_sslv2_server_hello_ciphers` (tls_scanner.rs) เดิมมี `cert_type=1, cert_len=0` ซึ่งขัด semantic ที่เพิ่งบังคับ — แก้เป็น SERVER-HELLO ที่ valid จริง (`cert_len=5` พร้อม dummy cert bytes, `conn_id_len=16`) ไม่ใช่ relax parser ให้ fixture เดิมผ่าน; เพิ่ม `valid_server_hello_body_session_hit()` แยกสำหรับกรณี `session_id_hit=1`; เพิ่ม malformed fixture แยกสำหรับกรณี `cert_type=1`/`cert_len=0` โดยเฉพาะ

**Tests** (`sslv2_server_hello_validates_version_fields_and_padding`):
- Pure-parser reproduction ทั้ง 3 เคสที่ผู้ใช้ให้มา (`server_version=0xffff`, trailing byte, padding_len=255/body 30 bytes) → ยืนยันว่าตอนนี้ไม่คืน `ServerHello` อีก
- Network path: invalid `server_version` → `Inconclusive`; padding_len=0 (3-byte header) → `Accepted` เหมือน 2-byte header; padding_len=4 (nonzero) → `Inconclusive`; `session_id_hit=1` ที่ valid พร้อมส่งแบบแบ่ง chunk → `Accepted` ด้วย cipher list ว่าง; `session_id_hit=1` แต่ `cert_type` nonzero → ไม่ accept; `conn_id_len` ต่ำกว่า 16 → ไม่ accept; `cert_type=1`/`cert_len=0` (fixture เดิมที่ review ชี้) → ไม่ accept แยกเป็น malformed case ของตัวเอง

## งาน 3 — ทดสอบ deadline จริง

**Root cause:** `test7e` เดิม sleep 50ms แล้วปิด socket ภายใต้ probe deadline จริง 4500ms — เป็นการทดสอบ "delayed EOF" ไม่ใช่ "deadline exceeded" เพราะ server ปิดก่อน deadline มาถึงมาก

**แก้:** เพิ่ม `probe_sslv2_with_deadline(addr, deadline)` (injectable deadline) โดย `probe_sslv2` production เรียกมันด้วยค่าคงที่เดิม 4500ms — ไม่เปลี่ยนพฤติกรรม production ใดๆ test ใหม่เรียกด้วย deadline สั้น (50ms) กับ server ที่ค้างจริง 300ms (เกิน deadline แน่นอน) แล้ว assert ว่า reason มีคำว่า "deadline" จริง; แยกเป็นอีก test case สำหรับ delayed-EOF (sleep 20ms แล้วปิดสะอาด ภายใต้ deadline 500ms — ปิดก่อน deadline มาก, reason ต้องไม่มีคำว่า deadline) ตามที่ขอให้ "เก็บ delayed EOF เป็นอีก case"; เพิ่ม mid-read transport-error case แยกจาก connect-failure case โดยบังคับ TCP RST (`set_linger(Some(0))`) กลางการส่ง record ที่ยังไม่ครบ ให้ `read_accumulate` เจอ `Err` จริงจาก `stream.read()` (ไม่ใช่ `Ok(0)`/EOF) แยกจาก `127.0.0.1:1` (ไม่มี listener เลย) ที่เป็น connect-failure คนละ branch กัน

**Tests** (`sslv2_probe_distinguishes_timeout_from_delayed_eof_and_mid_read_error`): deadline-exceeded จริง (reason มี "deadline"), delayed EOF ก่อน deadline (reason ไม่มี "deadline"), mid-read transport error (RST), connect failure (ไม่มี listener) — ทั้ง 4 แยกจากกันชัดเจน

## Source diff

```
src-tauri/src/tls_scanner.rs              | 646 ++++++++++++++++++++++++------
src-tauri/src/tls_scanner_round3_tests.rs | 591 ++++++++++++++++++++++++---
2 files changed, 1070 insertions(+), 167 deletions(-)
```
(ตัวเลขนี้รวม diff ของรอบ 6 ที่ยังไม่ commit ด้วย — ดู `git diff` สำหรับ diff เต็มจริง)

## ผล tests (รันจริงแล้ว)

```
cargo test --lib sslv2
running 5 tests
test tls_scanner::tests::test_parse_sslv2_server_hello_ciphers ... ok
test tls_scanner::round3_tests::sslv2_server_hello_validates_version_fields_and_padding ... ok
test tls_scanner::round3_tests::sslv2_alert_rejection_requires_recognized_fatal_description ... ok
test tls_scanner::round3_tests::sslv2_probe_distinguishes_accept_recognized_reject_and_inconclusive ... ok
test tls_scanner::round3_tests::sslv2_probe_distinguishes_timeout_from_delayed_eof_and_mid_read_error ... ok
test result: ok. 5 passed; 0 failed

cargo test --lib
test result: ok. 62 passed; 0 failed; 3 ignored; finished in 6.02s

cargo build --lib
Finished — only the 3 pre-existing unrelated dead-code warnings
(parse_compressed_cert_from_handshake_stream, parse_target_host_port,
parse_sslv2_server_hello — the last is a thin backward-compatible wrapper kept for the
pre-existing unit test)

node tests/batch-tls.test.cjs tests/compare-tls.test.cjs tests/round3-reference.test.cjs \
     tests/testssl-import.test.cjs tests/tls-presentation.test.cjs
# all 5 files exit 0
```

ยืนยันว่า validation ใหม่จับ bug จริงก่อนแก้: รัน `cargo test --lib sslv2` ด้วย fixture เดิม (ก่อนแก้ `valid_server_hello_body`) แสดง `thread '...' panicked ... expected Accepted, got Inconclusive("... certificate_type=SSL_X509_CERTIFICATE but certificate_length is zero")` — ยืนยันว่า fixture เดิมเข้าเงื่อนไข malformed ที่ภารกิจนี้ต้องการแก้จริง (ไม่ใช่ปรับ parser ให้หลวมเพื่อให้ fixture เดิมผ่าน)

## สิ่งที่ยังรักษาไว้

- Rating 91/B, 24 unique ciphers / 32 protocol-suite pairs: `round3_scoring_and_certificate_regression_from_fixture` ผ่าน (รันแยกยืนยันแล้ว)
- Client model predictions, nullable-verdict contract, session-ID resumption contract: tests เดิมทั้งหมดผ่านไม่เปลี่ยน
- `sslv2_ok`/`sslv2_explicit_reject` (derived bool สำหรับ rating/scoring call sites) ไม่เปลี่ยน semantics — ยังมาจาก `matches!(outcome, Accepted(_))`/`matches!(outcome, RecognizedRejection(_))` เหมือนรอบ 6

## ข้อจำกัดที่เหลือ

- ยังไม่มี live confirmation ต่อ cloudflare.com จริง (ไม่มี network ออกในสภาพแวดล้อมนี้) — เหมือนรอบก่อนๆ
- `SSL2_CONNECTION_ID_LEN_RANGE` (16-32 bytes) และ allow-list ของ fatal alert descriptions เป็นค่าที่ตรวจจาก Hickman draft spec จริง (ไม่ได้เดา) แต่เป็น spec ปี 1995 ที่ไม่มี errata/RFC ทางการรองรับ — ถ้าพบ production server ที่ตอบด้วย connection-id นอกช่วงนี้หรือ alert description อื่นที่สมควรนับเป็น rejection จริง ต้องพิจารณาขยาย allow-list ตามหลักฐานจริง ไม่ใช่เพิ่มแบบเดา
- `set_linger`-based RST ใน mid-read-error test เป็น best-effort (deprecated API, บล็อก thread สั้นๆตอน drop) — ยืนยันว่า test ผ่านจริงในสภาพแวดล้อมนี้ แต่พฤติกรรม RST-vs-FIN ขึ้นกับ OS/kernel buffering ซึ่งอาจต่างกันข้าม platform
