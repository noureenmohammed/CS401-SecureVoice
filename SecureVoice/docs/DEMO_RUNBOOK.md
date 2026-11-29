# خطوات العرض بالترتيب — SecureVoice (3 طبقات)

> الترتيب زي ما الدكتور طلب: **اختراق الشبكة → passive → active → قطع + انتحال صوت**.

---

## جزء (أ): تجربة سريعة على جهاز واحد (قبل المناقشة)

**عرض عادي (كل الهجمات بتترفض):**
```powershell
cd "C:\Users\hi\Downloads\SECURITY\SecureVoice"; .\.venv\Scripts\python.exe run_local_demo.py
```

**عرض Insider (القطع والانتحال بينجح):**
```powershell
cd "C:\Users\hi\Downloads\SECURITY\SecureVoice"; .\.venv\Scripts\python.exe run_local_demo.py insider
```
> في cmc اكتب السطرين منفصلين.

الفرق: في وضع insider مفيش fingerprint pinning والـ MITM بيعمل key substitution، فتقدر تجرّب زرار **CUT & IMPERSONATE** وتشوفه بينجح.

---

## جزء (ب): العرض الحقيقي على 3 لابتوبات

### 0. التجهيز
- التلاتة على نفس الـ Wi-Fi. اعرف IP كل واحد بـ `ipconfig`.
- امسح فولدر `keys\` على كل جهاز (كل جهاز يعمل مفتاحه).
- على لابتوب المهاجم: ثبّت **Npcap** و `pip install scapy`.

### 1. اختراق الشبكة (ARP Spoofing) — المهاجم (Laptop C) كـ Administrator
```powershell
.\.venv\Scripts\python arp_spoof.py --sender <A-IP> --receiver <B-IP> --sniff
```
**تقول للدكتور:** "دلوقتي كل البيانات بين الـ Source والـ Destination بتعدّي عليّ الأول." والـ `--sniff` بيوري الحزم وهي بتتلقط. (اقفله بـ Ctrl+C في الآخر عشان يرجّع الشبكة.)

### 2. توصيل الـ 3 أجهزة
| | Laptop B (Receiver) | Laptop C (MITM) | Laptop A (Sender) |
|---|---|---|---|
| شغّل | `python receiver_app.py` | `python mitm_app.py` | `python sender_app.py` |
| اضبط | Port 12347 | Receiver IP = **B-IP** | Receiver IP = **C-IP (المهاجم)** |
| ابدأ | Start listening | Start intercepting | Connect |

التلاتة لازم يبقوا **SECURE ✓**.

### 3. رسالة عادية (دقيقة) في الاتجاهين
في الـ Sender: **Record** (دقيقة) → **Stop** → **Encrypt & Send**. في الـ Receiver double-click تسمعها. اعمل العكس.
**تقول:** "الاتصال مشفّر بـ 3 طبقات + RSA + HMAC، والرسالة وصلت سليمة."

### 4. Passive (التجسّس) — يفشل
في الـ MITM: **Analyze ciphertext** (entropy ≈ 8) → **Attack Affine layer** (FAILED مع الـ 3 طبقات).
**للمقارنة:** شيل DES و AES من الـ Sender (Affine بس)، ابعت تاني، وكرّر Attack → **SUCCESS** والصوت يترجّع.
**تقول:** "الخوارزمية التقليدية لوحدها بتتكسر؛ الـ 3 طبقات بتفشل أي تجسّس."

### 5. Active (التلاعب) — يترفض
اضغط **TAMPER** (أو DROP/REPLAY/INJECT) **وبعدها على طول** ابعت رسالة. في الـ Receiver شوف الـ log الأحمر: `INTEGRITY CHECK FAILED` / `REPLAY CHECK FAILED` / `SEQUENCE GAP`.
**تقول:** "أي تعديل أو إعادة إرسال أو حقن بيتكشف ويترفض."

### 6. قطع الاتصال + انتحال صوت الـ Sender (الهجوم المتقدّم)
> ده بيشتغل في وضع **insider** (المفاتيح مش متثبّتة + key substitution). لو بتعرض الأمان الصح، اعرض ده كـ "لو المستخدم ما عملش pinning".
1. فعّل **RSA key substitution** في الـ MITM، وخلّي الـ Sender/Receiver من غير fingerprint مثبّت.
2. خلّي الـ Sender يبعت رسالة صوتية (المهاجم بيسجّل صوته).
3. في الـ MITM اضغط **CUT the Sender** → الـ Sender الحقيقي اتقطع.
4. اضغط **CUT & IMPERSONATE** → الـ Receiver يستلم رسالة **بصوت الـ Sender الحقيقي** ويصدّقها.
**تقول:** "المهاجم قطع المرسل الحقيقي وبعت للمستقبل صوته هو — وده بينجح بس لإن المستخدم ما عملش pinning."

### 7. الدرس / الدفاع
فعّل الـ **fingerprint pinning** على الطرفين وأعد المحاولة → المفتاح ما بيتسرقش، والانتحال بيفشل، والـ handshake بيطلّع `HANDSHAKE FAILED`.

---

## ملخص اللي تقوله
الـ MITM اخترق الشبكة (ARP) → جرّب يتجسّس (فشل مع الـ 3 طبقات) → جرّب يتلاعب (اترفض بالـ HMAC وأرقام التسلسل) → وفي حالة غياب الـ pinning قدر يقطع المرسل وينتحل صوته. **الحل: fingerprint pinning + التشفير متعدّد الطبقات.**
