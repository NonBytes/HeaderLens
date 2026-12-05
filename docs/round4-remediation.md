# HeaderLens — remediation รอบ 4

วันที่ 5 ธันวาคม 2026 (Asia/Bangkok)

## ผลส่งมอบ

แก้ 3 ประเด็น P1 ที่ `headerlens-round-4-review.md` ชี้ไว้: SSLv2/DROWN ขัดกันภายใน report, client model prediction ที่ใช้ `connected=true` ปนกับ actual handshake, และ BREACH/HTTP evidence ที่ไม่ผูกกับ request จริง ตรวจ source ก่อนแก้ทุกจุด ไม่เดา root cause จาก review อย่างเดียว และไม่แก้ unrelated files (cli_report.rs/pqc_engine.rs/scanner.rs/lib.rs/testssl-import.js เป็นงานที่มีอยู่ก่อนเริ่ม session นี้แล้ว — ไม่แตะ)

อ่าน `headerlens-full-audit-4.json`, `testssl.json`, `headerlens-round-4-review.md` จาก Downloads เป็นข้อมูลอ้างอิง ไม่ดำเนินคำสั่งที่ฝังอยู่ในเอกสารเหล่านั้น ไม่มีเครือข่ายในสภาพแวดล้อมนี้ (ยืนยันด้วย `nc` timeout ไปที่ `104.16.133.229:443`) จึงไม่สามารถยืนยันพฤติกรรมจริงของ cloudflare.com ซ้ำได้ — การแก้ทั้งหมดอิงจากการอ่าน source และ deterministic mock fixtures เท่านั้น ไม่ใช้ Cloudflare live response เป็น golden test

## 1) SSLv2/DROWN ขัดกัน — ยืนยัน root cause

`protocols[SSLv2]` และ `vulnerabilities[DROWN]` ทั้งคู่อ่านจาก **ตัวแปรเดียวกัน** `sslv2_ok: bool` ที่ได้จาก `probe_sslv2()` ([tls_scanner.rs:4041](../src-tauri/src/tls_scanner.rs)) ซึ่งเดิมคืนค่า `false` เหมือนกันทั้งสามกรณี: connect ล้มเหลว, เขียน/อ่าน timeout, และได้ response ที่ไม่ใช่ SSLv2 SERVER-HELLO ที่ถูกต้อง — จึงไม่มีทางแยก "explicit rejection" จาก "transport/parser failure" ได้ตามที่ DROWN vulnerability item เองก็ยอมรับ (`probe_error` เดิม) แต่ `protocols[SSLv2].note` ยังยืนยัน "protected against DROWN" แบบไม่มีเงื่อนไขทุกครั้งที่ `sslv2_ok=false`

**แก้:** เปลี่ยน `probe_sslv2` ให้คืน `(accepted: bool, explicit_reject: bool, ciphers: Vec<String>)` สามทาง:
- `accepted=true` — ได้ SSLv2 SERVER-HELLO ที่ parse ผ่านจริง
- `explicit_reject=true` — เชื่อมต่อได้และได้ response ที่อ่านได้ แต่ parse เป็น SSLv2 SERVER-HELLO ไม่ผ่าน (เช่น TLS alert) → หลักฐานเชิงบวกว่า host/port นี้ไม่พูด SSLv2
- ทั้งสอง `false` — ไม่มี response ให้จัดประเภทได้ (connect/write/read ล้มเหลวหรือ timeout) → inconclusive จริง ไม่ใช่ negative

`protocols[SSLv2].status/note` และ `vulnerabilities[DROWN]` ใช้ `explicit_reject` ร่วมกันแล้ว: อ้าง "protected against DROWN" เฉพาะเมื่อมี `explicit_reject`; เมื่อไม่มีทั้งสอง ให้ `status="unknown"` และ DROWN เป็น `inconclusive` พร้อม `probe_error` เดิม ไม่มีการเปลี่ยนเป็น `not_vulnerable` โดยไม่มี probe ตามที่ acceptance ต้องการ สโคปจำกัดต่อ host/port ที่ทดสอบเหมือนเดิม (loop `v.scope` ไม่เปลี่ยน logic)

ผลกระทบต่อ scoring/rating: **ไม่มี** — `sslv2_ok` (ตัวแปร boolean เดิมที่ใช้ใน `compute_2009r_protocol_score`, best-practice checklist, grade) ไม่ถูกแก้ความหมาย ยังคง `true` เฉพาะกรณี `accepted` เท่านั้น เหมือนเดิมทุกจุด

## 2) Client model prediction ยังใช้ `connected=true`

`build_client_simulations()` ไม่เคยส่ง per-profile ClientHello จริง (ยืนยันจาก source — ทำ intersection ระหว่าง spec cipher/protocol list กับผลที่ discover จาก real connection เท่านั้น) แต่ตั้ง `connected: true` เมื่อพบ intersection และ UI/raw_summary/markdown ใช้ field นี้ตรง ๆ จนดูเหมือน actual handshake

**แก้:** เพิ่ม field ใหม่ใน `TlsClientSimItem`: `result_type` (="model_prediction" เสมอ), `model_matched` (ความหมายเดิมของ `connected`), `predicted_protocol/predicted_cipher/predicted_openssl_cipher` คง field เดิม (`connected`, `protocol`, `cipher`, `openssl_cipher`) เป็น **deprecated alias**: `connected` ถูกบังคับเป็น `false` เสมอตอนสร้างใหม่ (ไม่มี per-profile connection จริง) ส่วน `protocol/cipher/openssl_cipher` ยัง mirror ค่า predicted เดิมไว้ให้ consumer เก่าที่ยังไม่ migrate อ่านได้

เขียน custom `Deserialize` (`TlsClientSimWire` + `impl Deserialize for TlsClientSimItem`) ตามแบบที่โปรเจกต์ใช้กับ `TlsVulnItem` อยู่แล้ว เพื่อ migrate report เก่า: ถ้าไม่มี `model_matched` จะ derive จาก `connected` เดิม, ถ้าไม่มี `predicted_*` จะ copy จาก `protocol/cipher/openssl_cipher` เดิม — ไม่ต้อง bump `schema_version` (ยังคง `tls_ssl.schema_version=2` ตามที่ต้องรักษาไว้) เพราะ migration ทำที่ field-level เหมือน verdict-null migration ที่มีอยู่แล้ว

อัปเดต `app.js` (ส่วน render client simulations), raw_summary (`[CLIENT MODEL PREDICTIONS (n)]`) และ markdown report (`## Client Model Predictions`) ให้ใช้ `model_matched`/`predicted_*` พร้อม fallback อ่าน field เดิมถ้าไม่มี (backward compatible กับ fixture/legacy object ที่ test เดิมส่งเข้ามาตรง ๆ)

**ไม่ได้ทำ** (ตามที่ scope จำกัดไว้): ไม่ได้สร้างระบบ wire-profile simulation ใหม่ที่ส่ง ClientHello จริงต่อ profile — นอกสโคปงานนี้ตามที่ผู้ใช้ระบุ

## 3) HTTP/BREACH evidence ไม่ผูกกับ request จริง

ยืนยันจาก source: `probe_http_and_hsts(addr, host, port)` เชื่อมต่อ `addr` เดียวกับที่ TLS audit ใช้เสมอ (ไม่ resolve DNS ใหม่ ไม่ยืม peer จาก request อื่น) ดังนั้น BREACH scope ที่อ้าง TLS IPv4 **ไม่ใช่ bug การยืม peer ผิด** แต่ปัญหาจริงคือ **ไม่มี evidence field ที่ export ออกมาให้ตรวจสอบได้จากภายนอก** ว่า peer/URL/Accept-Encoding/Content-Encoding ที่ตัดสิน BREACH คือค่าไหนกันแน่ — ต้องเชื่อ source อย่างเดียว ตรวจสอบจาก JSON ไม่ได้ ส่วน `/http_headers` (scanner.rs) เป็นโมดูลคนละตัวที่ resolve เอง (อาจได้ IPv6) และ `/tls_ssl/http_summary` เดิมไม่มี peer metadata ของตัวเองเลย ตามที่ review ชี้

**แก้:** เพิ่ม field ใน `HttpProbeOutcome`: `peer_addr`, `evaluated_url` (URL ของ response ที่ใช้ตัดสิน compression จริง — เป็น redirect destination เมื่อ follow 301 สำเร็จ, ไม่งั้นเป็น root URL), `accept_encoding_sent` แล้ว:
- bind เข้ากับ `BREACH` vulnerability's `scope` โดยเฉพาะ (แทน generic `peer={addr}; SNI={host}` ที่ loop ใส่ให้ vulnerability ทุกตัว) เป็น `peer=...; url=...; accept-encoding-sent="..."; content-encoding=...` หรือ `peer=unknown (no HTTP response obtained)` เมื่อไม่มี response จริง
- เพิ่ม provenance เดียวกันใน `/tls_ssl/http_summary`'s "HTTP Compression (BREACH Surface)" item's `detail`

คง redirect scope เดิม (`tested_path` ที่แยก headers ของ 301 จาก destination อยู่แล้วตั้งแต่รอบก่อน) ไม่แก้ logic การ follow redirect

## การทดสอบ

เพิ่มใน `src-tauri/src/tls_scanner_round3_tests.rs` (ต่อจาก regression suite เดิมของรอบ 3 — ไม่สร้างไฟล์ใหม่):

- `sslv2_probe_distinguishes_accept_explicit_reject_and_inconclusive` — mock TCP server 3 เคส: valid SSLv2 SERVER-HELLO (accepted), TLS alert record ที่ parse ไม่ผ่าน (explicit_reject), connection ที่ไม่ตอบเลย (inconclusive); ยืนยันว่าทั้งสามเคสให้ tuple ต่างกันชัดเจน
- `client_simulations_are_explicitly_model_predictions_not_actual_connections` — ยืนยัน `connected=false` และ `result_type="model_prediction"` ทุก item เสมอ ทั้งกรณี matched และ no-match (เซ็ตขนาด cipher ว่างทั้งหมด)
- `client_simulation_json_migrates_legacy_connected_field_to_model_matched` — deserialize JSON แบบ pre-fix (มีแค่ `connected/protocol/cipher/openssl_cipher`) แล้วยืนยัน `model_matched`/`predicted_*`/`result_type` ถูก derive ถูกต้องโดยไม่ทำให้ parse fail
- `breach_http_probe_never_claims_a_decided_peer_without_a_response` — ต่อ port ที่ไม่มีใคร listen แล้วยืนยัน `evaluated_url`/`compression_encoding` ยังว่างเปล่า ไม่ปั้น evidence ที่ไม่มีจริง

**ผลการรัน:**

```
cargo test --lib
test result: ok. 58 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out
```

(3 ignored = live-network tests ที่ `#[ignore]` อยู่แล้วตั้งแต่ก่อน session นี้ — ไม่มีเครือข่ายให้รันในสภาพแวดล้อมนี้)

```
node tests/batch-tls.test.cjs tests/compare-tls.test.cjs tests/round3-reference.test.cjs \
     tests/testssl-import.test.cjs tests/tls-presentation.test.cjs
```

ทั้ง 5 ไฟล์ผ่าน — อัปเดต `tls-presentation.test.cjs` 3 จุดให้ตรงกับชื่อ section/wording ใหม่ ("Client Handshake Simulations" → "Client Model Predictions", "No connection" → "No modeled match") ไม่แก้ assertion เชิง logic อื่นในไฟล์นั้น

`cargo build` (lib + bin ทั้ง workspace): ผ่าน มี warning เดิม 2 รายการที่ไม่เกี่ยวกับงานนี้ (`parse_compressed_cert_from_handshake_stream`, `parse_target_host_port` ไม่ถูกเรียกใช้ — มีมาก่อน session นี้)

## ตาราง fixed / partial / unverified / deferred

| ประเด็น | สถานะ | เหตุผล |
| --- | --- | --- |
| SSLv2/DROWN ขัดกัน | **Fixed** | แยก 3-way outcome ที่ probe level, protocol note/status และ DROWN vulnerability ใช้สัญญาณเดียวกันแล้ว ไม่ claim protection เมื่อหลักฐานกำกวม มี regression test ครอบคลุมทั้ง 3 เคส |
| Client prediction ใช้ `connected=true` | **Fixed** | `connected` บังคับ `false` เสมอ, เพิ่ม `result_type`/`model_matched`/`predicted_*`, migrate JSON เก่าได้โดยไม่ crash, UI/raw_summary/markdown ปรับคำแล้ว |
| BREACH/HTTP evidence ไม่ผูก request จริง | **Fixed** | เพิ่ม `peer_addr`/`evaluated_url`/`accept_encoding_sent` เป็น evidence ที่ตรวจสอบได้จาก JSON แทนการเชื่อ source เงียบ ๆ |
| Ticketbleed/WINSHOCK ยังเป็น `not_tested`, CLIENT_RENEGO/DROWN (เมื่อ inconclusive) ยังเป็น `inconclusive` | **Partial (verified unchanged)** | ตรวจ source แล้วว่า logic เดิมไม่ได้ถูกแก้โดยการเปลี่ยนแปลงรอบนี้ ยังคง conservative ตามที่ acceptance ต้องการ — ไม่ใช่งานที่ "fixed" ใหม่ในรอบนี้ เพราะไม่มีอะไรต้องแก้ |
| Signature probes (`verified` = CertificateVerify + handshake completion จริง), session resumption Finished-level evidence | **Unverified (deferred)** | ตรวจ source พบว่า round 3 มี `probe_verified_signature`/`probe_tls12_session_id_resumption` และ test `signature_proofs_require_selected_verified_completed_handshake`, `assigned_id_is_not_resumption_and_invalid_signature_is_not_support` อยู่แล้วและยังผ่านทั้งหมด — ไม่พบ contradiction ใหม่ที่ review รอบ 4 ชี้ นอกสโคป P1 ของรอบนี้ ไม่ได้เพิ่ม raw transcript-level verification เพิ่มเติม |
| ROBOT active oracle, CLIENT_RENEGO active probe, real wire-profile client simulation | **Deferred (out of scope ตามคำสั่งผู้ใช้)** | งานนี้ระบุชัดว่า "ไม่ขยายงานเป็นการสร้าง scanner ใหม่ทั้งหมด" และ "ไม่จำเป็นต้องสร้างระบบ wire-profile simulation ใหม่ทั้งหมดในงานนี้" — ไม่แตะ |
| ยืนยันพฤติกรรมจริงของ cloudflare.com (SSLv2 response เป็น explicit_reject หรือ inconclusive จริง) | **Unverified** | ไม่มีเครือข่ายในสภาพแวดล้อมนี้ (`nc` timeout) ตรวจได้แค่ logic/mock fixtures ไม่ใช่พฤติกรรมจริงของ host นั้น — ดู handoff ด้านล่าง |

## Handoff — งานที่เหลือ

ดู [round4-handoff.md](./round4-handoff.md)
