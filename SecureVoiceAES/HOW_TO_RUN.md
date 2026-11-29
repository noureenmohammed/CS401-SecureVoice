# HOW TO RUN — SecureVoiceAES (AES-256-GCM)

> مشروع إرسال رسائل صوتية مشفّرة بين لابتوبات، بخوارزمية واحدة بس: **AES-256-GCM**.
> البورت المستخدم: **12357**. المفتاح = **passphrase (كلمة سر)** متفق عليها بين الطرفين.

---

## 0. قبل أي حاجة — التجهيز على كل لابتوب (مرة واحدة)

على **كل** جهاز هيدخل في الديمو، افتح PowerShell في فولدر المشروع واعمل:

```powershell
cd SecureVoiceAES
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
```

ده بيعمل بيئة بايثون خاصة (`.venv`) وينصّب المكتبات. بعد كده كل أوامر التشغيل بتستخدم `.\.venv\Scripts\python`.

### إعداد الشبكة
1. كل اللابتوبات على **نفس شبكة الـWi-Fi** (أو نفس الـswitch).
2. اعرف الـIP بتاع كل جهاز:
   ```powershell
   ipconfig
   ```
   خد عنوان **IPv4** (مثال: `10.10.165.238`).
3. أول تشغيل Windows Firewall هيسأل → اضغط **Allow** على *Private networks*.
   لو مظهرش، افتح البورت يدوي (PowerShell as Administrator):
   ```powershell
   New-NetFirewallRule -DisplayName "SecureVoiceAES 12357" -Direction Inbound -Protocol TCP -LocalPort 12357 -Action Allow
   ```
4. **اتفقوا على passphrase واحدة** (مثلاً `cs401-secure-2026`) وهتتكتب **نفسها بالظبط** على المرسِل والمستقبِل.

---

## 1. توزيع الأدوار على اللابتوبات

| اللابتوب | الدور | البرنامج اللي بيشغّله | يتوجّه لمين؟ |
|---|---|---|---|
| **A** | Sender (المرسِل) | `sender_app.py` | Receiver IP = **IP بتاع لاب C (الـMITM)** |
| **B** | Receiver (المستقبِل) | `receiver_app.py` | بيسمع على `0.0.0.0:12357` |
| **C** | MITM (المعترِض) | `mitm_app.py` | Receiver IP = **IP بتاع لاب B** |

> مسار البيانات: **Sender (A) → MITM (C) :12357 → Receiver (B) :12357**
> المرسِل بيوصّل على الـMITM، والـMITM بيعيد التوجيه للمستقبِل. كده كل الكلام بيعدّي على المعترِض.

---

## 2. أوامر التشغيل — كل لابتوب على حدة

شغّل بالترتيب ده: **B الأول، بعدين C، بعدين A**.

### 🟦 لاب B — Receiver (المستقبِل)
```powershell
cd SecureVoiceAES
.\.venv\Scripts\python receiver_app.py
```
في الواجهة:
1. اكتب الـ**passphrase** المتفق عليها.
2. اضغط **Start listening**.

### 🟥 لاب C — MITM (المعترِض)
```powershell
cd SecureVoiceAES
.\.venv\Scripts\python mitm_app.py
```
في الواجهة:
1. **Listen port** = `12357` (المرسِل هيوصّل هنا).
2. **Receiver IP** = IP بتاع **لاب B**.
3. **Receiver port** = `12357`.
4. اضغط **Start intercepting**.
   - خانة *Passphrase (INSIDER only)* سيبها **فاضية** في الوضع العادي.

### 🟩 لاب A — Sender (المرسِل)
```powershell
cd SecureVoiceAES
.\.venv\Scripts\python sender_app.py
```
في الواجهة:
1. **Receiver IP** = IP بتاع **لاب C (الـMITM)** — مش لاب B!
2. **Port** = `12357`.
3. اكتب **نفس الـpassphrase**.
4. اضغط **Connect**.

✅ لازم النافذتين (المرسِل والمستقبِل) يبانوا **SECURE ✓**.

---

## 3. الديمو قدّام الدكتور (step-by-step)

### (أ) إرسال صوت مشفّر — الاتجاهين (full-duplex)
على لاب A (أو B):
1. اضغط **● Record** واتكلم (لحد دقيقة، بيقف لوحده عند 60 ثانية) — أو **Load WAV...**.
2. اضغط **■ Stop**.
3. اضغط **🔒 Encrypt & Send**.
4. على الطرف التاني: الرسالة تظهر في *Received* → **دابل كليك** عليها تشتغل صوت.
5. اعمل نفس الحاجة من الاتجاه العكسي علشان تثبت إنه شغّال في الاتجاهين.

### (ب) الهجوم السلبي (Passive — درجتان)
على لاب C (الـMITM) أثناء/بعد الإرسال:
- اضغط **Analyze ciphertext** → هيطلّع إن البيانات عشوائية (**entropy ≈ 8 bits/byte**) = مفيش أي معلومة تتسرّب.
- اضغط **Attack AES-256** → كسر المفتاح بالـbrute force محتاج **~10⁶³ سنة** = مستحيل عملياً.
- **الخلاصة:** المعترِض بيشوف بيانات، بس مش قادر يقراها.

### (ج) الهجوم النشط (Active — 4 درجات)
على لاب C اضغط أي زرار من دول أثناء الإرسال، وبص على log المستقبِل:
| الزرار | الهجوم | المستقبِل بيعمل إيه |
|---|---|---|
| **TAMPER** | تعديل الباكت | `AUTHENTICATION CHECK FAILED` (الـGCM tag رفض) |
| **INJECT** | حقن باكت مزيّف | `AUTHENTICATION CHECK FAILED` |
| **REPLAY** | إعادة إرسال باكت قديم | `REPLAY CHECK FAILED` (رقم تسلسلي اتشاف قبل كده) |
| **DROP** | حذف باكت | `SEQUENCE GAP` (فجوة في الترقيم) |

كل الهجمات **بترفض** — ده إثبات الـintegrity والـanti-replay.

### (د) اختبار الـInsider (ليه الـpassphrase لازم تفضل سر)
- في خانة *Passphrase (INSIDER only)* على الـMITM: اكتب passphrase **غلط** أو سيبها فاضية → المعترِض **مش قادر** يفك أي حاجة.
- اكتب الـpassphrase **الصح** وأعد تشغيل الاعتراض → دلوقتي المعترِض **يقدر يقرا المكالمة**.
- **الدرس:** أمان النظام متوقّف على سرية الـpassphrase. لو تسرّبت (insider)، الحماية تنهار.

### (هـ) قطع الاتصال + انتحال صوت المرسِل (سيناريو متقدّم)
في وضع INSIDER (المعترِض عارف الـpassphrase) وبعد ما المرسِل بعت رسالة صوتية واحدة (علشان صوته يتسجّل):
1. اضغط **CUT the Sender** → يقطع المرسِل الحقيقي عن المستقبِل.
2. اضغط **CUT & IMPERSONATE** → المعترِض يبعت للمستقبِل رسالة **بصوت المرسِل نفسه** المسجّل، والمستقبِل يقبلها على إنها حقيقية.
> ده بيشتغل **بس** لأن المعترِض معاه الـpassphrase (insider). لو الـpassphrase سر، السيناريو ده مستحيل.

---

## 4. طرق سريعة للتجربة (لو الشبكة اتعقّدت في المعمل)

### كله على لابتوب واحد (3 نوافذ)
بيفتح المرسِل + المعترِض + المستقبِل على نفس الجهاز ويوصّلهم تلقائياً (passphrase: `demo-pass-123`):
```powershell
cd SecureVoiceAES
.\.venv\Scripts\python run_local_demo.py
```
لتجربة سيناريو الانتحال (insider):
```powershell
.\.venv\Scripts\python run_local_demo.py insider
```

### من غير أي واجهة (إثبات نصّي)
```powershell
.\.venv\Scripts\python acceptance_test.py
```
بيطبع **10/10 PASSED** ويحفظ تقرير في `results\acceptance_report.txt`.

### تشغيل كل الاختبارات (24 test)
```powershell
.\.venv\Scripts\python -m pytest tests -q
```

### (اختياري) اعتراض شبكي حقيقي بـARP spoofing — لاب C كـAdministrator
محتاج [Npcap](https://npcap.com) مثبّت + `pip install scapy`:
```powershell
.\.venv\Scripts\python arp_spoof.py --sender <A-IP> --receiver <B-IP> --sniff
```
بيخلّي كل الترافيك بين A و B يعدّي على C تلقائياً (من غير ما تظبط IP يدوي على المرسِل).
بيرجّع جداول الـARP لحالتها عند Ctrl+C. **للاستخدام في المعمل بإذن فقط.**

---

## 5. ملخّص شرح الخوارزمية (للمناقشة)

**AES-256-GCM لوحدها بتدّي 3 ضمانات من primitive واحد:**
| الضمان | مين بيوفّره |
|---|---|
| **السرية (Confidentiality)** | AES-256 (مفتاح 256 بت) |
| **السلامة + التوثيق (Integrity + Authenticity)** | الـGCM tag (128 بت) — من غير HMAC منفصل |
| **الحماية من الإعادة (Anti-replay)** | رقم تسلسلي (seq) بيتستخدم كـnonce للـGCM |

**اشتقاق المفتاح:**
```
master = PBKDF2(passphrase, salt = nonce_client ‖ nonce_server, 200,000 iterations)
per-direction key = AES-256-ECB(master, label)     # مفتاح مختلف لكل اتجاه
packet = seq(8 bytes) ‖ AES-256-GCM(key, nonce=seq, plaintext) ‖ tag(16 bytes)
```

**الـHandshake (من غير RSA خالص):**
1. الطرفان يتبادلوا nonce عشوائي.
2. الاتنين يحسبوا نفس الـmaster من الـpassphrase + الـnonces (PBKDF2).
3. كل طرف يبعت **CONFIRM** = tag على كلمة ثابتة. لو الـtag اتأكّد → الاتنين أثبتوا إنهم عارفين الـpassphrase. أي طرف معندوش الـpassphrase (أو MITM) → الـtag يفشل → الـhandshake يتلغي.

**الفرق عن نسخة الـ3 طبقات:** هنا خوارزمية واحدة بسيطة وقوية (AES-256-GCM) بتعمل كل حاجة، بدل ما تكدّس Affine + DES + AES + HMAC + RSA. أبسط، أسرع، وأقل أماكن للخطأ.
