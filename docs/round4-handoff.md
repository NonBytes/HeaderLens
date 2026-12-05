# HeaderLens — Round 4 handoff

สำหรับงานที่เหลือหลังจาก [round4-remediation.md](./round4-remediation.md) — เขียนเป็นภาษาไทยให้ต่อเนื่องกับ round3-remediation.md

## 1. ยืนยันพฤติกรรมจริงของ SSLv2 probe ต่อ cloudflare.com

การแก้ P1 (SSLv2/DROWN) รอบนี้ยืนยันจาก **source code logic** และ **mock TCP fixtures** เท่านั้น เพราะสภาพแวดล้อมที่ทำงานตอนนี้ไม่มีเครือข่ายขาออก (`nc -w 3 104.16.133.229 443` timeout) ยังไม่ยืนยันว่า cloudflare.com ที่ IP/port นี้จะให้ `explicit_reject` (ตอบกลับด้วย TLS alert หรืออะไรที่ parse ไม่ผ่าน) หรือ `inconclusive` (ไม่ตอบเลย/connection reset) จริง — ทั้งสอง path มี logic ที่ถูกต้องแล้ว แต่ยังไม่มี live confirmation ว่า path ไหนตรงกับพฤติกรรมจริงของ target นี้

**สิ่งที่ต้องทำ:** รัน `cargo test --lib -- --ignored live_round3_pinned_probe_evidence` หรือเพิ่ม live (ignored) test ใหม่ที่ probe `104.16.133.229:443` ด้วย `probe_sslv2` ตรง ๆ แล้วพิมพ์ tuple ผลลัพธ์ เมื่อมีเครือข่ายให้ใช้งาน แล้วอัปเดต `headerlens-round-4-review.md`/บทสนทนาต่อไปด้วยค่าที่สังเกตจริง — **ห้าม hardcode ผลลัพธ์จากรอบนี้เป็น golden test** (ตามคำสั่งผู้ใช้)

## 2. Signature probe raw-transcript verification

Round 3/4 มี `signature_verified`/`handshake_completed` ที่ยืนยันจาก rustls-level handshake completion (ดู `probe_verified_signature` และ test `signature_proofs_require_selected_verified_completed_handshake`) แต่ยังไม่มี raw `CertificateVerify`/`Finished` message transcript ที่ตรวจสอบได้อิสระจาก cryptography library ภายนอก (ตามที่ review รอบ 4 ชี้ใน "ข้อที่ต้องแก้ต่อ" P2) — นี่คือช่องว่างเชิง observability ไม่ใช่ bug ที่ยืนยันแล้ว

**สิ่งที่ต้องทำ:** ถ้าต้องการยกระดับ evidence เป็น "ตรวจสอบได้โดยไม่ต้องเชื่อ rustls" ต้อง capture raw handshake bytes (เช่นผ่าน `rustls::KeyLog` หรือ packet-level capture) แล้ว parse `CertificateVerify` signature ด้วย cryptography library อิสระ (เช่น `ring`/`rsa`/`p256` ตรง ๆ ไม่ผ่าน rustls) — งานนี้มีขนาดใหญ่พอที่ควรเป็น task แยก ไม่ใช่ quick fix

## 3. Session resumption: Finished/application-data-level evidence

`session_id_probe` มี `abbreviated_handshake=true/false` จาก rustls connection state แต่ยังไม่ export หลักฐานระดับ "เห็น Finished message แลกกันจริง" หรือ "ส่ง application data หลัง resumption สำเร็จได้จริง" ตามที่ review ขอ — ปัจจุบันเชื่อ rustls's `ConnectionCommon::is_handshaking()==false` + session ID matching เป็นสัญญาณ

**สิ่งที่ต้องทำ:** ถ้าต้องการหลักฐานที่แน่นขึ้น ให้ส่ง HTTP request เล็ก ๆ (หรือ TLS close_notify ไปกลับ) หลัง resumption handshake แล้วบันทึกว่าได้ application-layer response จริงหรือไม่ เป็น field ใหม่ เช่น `post_resumption_data_exchange_outcome`

## 4. ROBOT active oracle, CLIENT_RENEGO active probe

Review รอบ 4 ชี้ว่า ROBOT ยังเป็น cipher-list indicator ไม่มี Bleichenbacher oracle probe จริง และ CLIENT_RENEGO ยังไม่มี active post-handshake renegotiation probe — ทั้งสองยังคง `inconclusive`/`potentially_vulnerable` อย่าง conservative ตามที่ควร **งานนี้ไม่ได้ขยายเป็น active exploit-style probe ใหม่ตามคำสั่งผู้ใช้ชัดเจน** ("หลีกเลี่ยงการ refactor ที่ไม่จำเป็น", "ไม่ขยายงานเป็นการสร้าง scanner ใหม่ทั้งหมด")

**สิ่งที่ต้องทำ (ถ้าต้องการในอนาคต):** ออกแบบ safe oracle probe แยก task ใหม่ที่มี threat-model review ชัดเจนก่อนเริ่ม (การยิง Bleichenbacher-style oracle ต่อ production host มีความเสี่ยงที่ต้อง sign-off จากผู้ใช้ก่อน)

## 5. Client model prediction → real wire-profile simulation

Contract ถูกแก้ให้ตรงกับความจริงแล้ว (ดู round4-remediation.md #2) แต่ตัวระบบยังเป็น **modeled intersection** ไม่ใช่ per-profile ClientHello จริง ถ้าต้องการ parity กับ testssl.sh's "CLIENT HANDSHAKE SIMULATIONS" แบบเต็ม ต้องส่ง ClientHello ที่มี SNI/groups/signature-algorithms/extensions ตาม fingerprint ของแต่ละ client จริง (เช่น JA3/JA3S-style) แล้วอ่าน ServerHello จริงกลับมา — เป็น scanner feature ใหม่ขนาดใหญ่ ไม่ใช่ quick fix

## 6. การ migrate ของ TlsClientSimItem — ตรวจกับ history ของแอปจริง

`TlsClientSimItem`'s custom `Deserialize` ที่เพิ่มรอบนี้ทดสอบกับ JSON fixture ที่สร้างในเทสต์เท่านั้น ยังไม่ได้รันกับ **scan history จริงที่ผู้ใช้เคย save ไว้ในแอป** (ถ้ามี) เพื่อยืนยันว่า report เก่าเปิดได้ปรกติไม่ crash

**สิ่งที่ต้องทำ:** เปิดแอป HeaderLens ที่ build ไว้แล้ว (`/Applications/HeaderLens.app` ตาม session summary ก่อนหน้า) โหลด scan history เก่าที่มี client_simulations แล้วตรวจว่า UI render ได้ปรกติไม่มี error ใน console — ไม่ได้ทำในรอบนี้เพราะไม่มี GUI/browser access ในสภาพแวดล้อมนี้
