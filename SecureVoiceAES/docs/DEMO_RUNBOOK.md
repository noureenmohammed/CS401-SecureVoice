# خطوات العرض بالترتيب — SecureVoiceAES (خوارزمية واحدة: AES-256-GCM)

> الترتيب زي ما الدكتور طلب: **اختراق الشبكة → passive → active → قطع + انتحال صوت**.

---

## جزء (أ): تجربة سريعة على جهاز واحد (قبل المناقشة)

**عرض عادي (كل الهجمات بتترفض):**
```powershell
cd "C:\Users\hi\Downloads\SECURITY\SecureVoiceAES"; .\.venv\Scripts\python.exe run_local_demo.py
```

**عرض Insider (القطع والانتحال بينجح):**
```powershell
cd "C:\Users\hi\Downloads\SECURITY\SecureVoiceAES"; .\.venv\Scripts\python.exe run_local_demo.py insider
```
> في cmc اكتب السطرين منفصلين. كلمة السر في الديمو: `demo-pass-123`.

الفرق: في وضع insider الـ MITM بياخد كلمة السر، فتقدر تجرّب **CUT & IMPERSONATE** وتشوفه بينجح.

---

## جزء (ب): العرض الحقيقي على 3 لابتوبات

### 0. التجهيز
- التلاتة على نفس الـ Wi-Fi. اعرف IP كل واحد بـ `ipconfig`.
- **اتفقوا على كلمة سر واحدة** تتكتب نفسها على الـ Sender والـ Receiver.
- على لابتوب المهاجم: ثبّت **Npcap** و `pip install scapy`.

### 1. اختراق الشبكة (ARP Spoofing) — المهاجم (Laptop C) كـ Administrator
```powershell
.\.venv\Scripts\python arp_spoof.py --sender <A-IP> --receiver <B-IP> --sniff
```
**تقول:** "كل البيانات بين المصدر والوجهة بتعدّي عليّ الأول." و`--sniff` بيوري الحزم. (اقفله Ctrl+C في الآخر.)

### 2. توصيل الـ 3 أجهزة
| | Laptop B (Receiver) | Laptop C (MITM) | Laptop A (Sender) |
|---|---|---|---|
| شغّل | `python receiver_app.py` | `python mitm_app.py` | `python sender_app.py` |
| اضبط | Port 12357 + كلمة السر | Receiver IP = **B-IP** | Receiver IP = **C-IP** + نفس كلمة السر |
| ابدأ | Start listening | Start intercepting (كلمة السر فاضية) | Connect |

التلاتة لازم يبقوا **SECURE ✓**.

### 3. رسالة عادية (دقيقة) في الاتجاهين
**Record** (دقيقة) → **Stop** → **Encrypt & Send**، وdouble-click في الـ Receiver. اعمل العكس.
**تقول:** "خوارزمية واحدة AES-256-GCM: تشفير + توثيق + مقاومة إعادة إرسال، والرسالة وصلت سليمة."

### 4. Passive (التجسّس) — يفشل دايمًا
في الـ MITM: **Analyze ciphertext** (entropy ≈ 8) → **Attack AES-256** (~10⁶³ سنة → مستحيل).
**تقول:** "المشفّر عشوائي تمامًا، وكسر AES-256 بالقوة مستحيل."

### 5. Active (التلاعب) — يترفض
**TAMPER / DROP / REPLAY / INJECT** وبعدها ابعت رسالة. في الـ Receiver: `AUTHENTICATION CHECK FAILED` / `REPLAY CHECK FAILED` / `SEQUENCE GAP`.
**تقول:** "علامة GCM 128-bit وأرقام التسلسل بترفض أي تلاعب."

### 6. قطع الاتصال + انتحال صوت الـ Sender (الهجوم المتقدّم)
> بيشتغل في وضع **insider** (المهاجم عارف كلمة السر).
1. اكتب كلمة السر في خانة **Passphrase (INSIDER)** في الـ MITM وأعد التشغيل.
2. خلّي الـ Sender يبعت رسالة صوتية (المهاجم بيسجّل صوته).
3. اضغط **CUT the Sender** → المرسل الحقيقي اتقطع.
4. اضغط **CUT & IMPERSONATE** → الـ Receiver يستلم رسالة **بصوت الـ Sender الحقيقي** ويصدّقها.
**تقول:** "لو كلمة السر اتسرّبت، المهاجم يقطع المرسل وينتحل صوته."

### 7. الدرس / الدفاع
لو كلمة السر فضلت سرية، المهاجم مش قادر يقرا ولا ينتحل (الـ handshake بيطلّع `DEFEATED`). **الأمان كله معتمد على سرية كلمة السر.**

---

## ملخص اللي تقوله
الـ MITM اخترق الشبكة (ARP) → جرّب يتجسّس (المشفّر عشوائي وAES مستحيل يتكسر) → جرّب يتلاعب (اترفض بعلامة GCM) → ولو عرف كلمة السر قدر يقطع المرسل وينتحل صوته. **الحل: AES-256-GCM + سرية كلمة السر.**
