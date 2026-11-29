# ورقة المناقشة — شرح هجمات الـ MITM (Passive + Active)

> المشروع الأول: SecureVoice (3 طبقات: Affine → DES → AES-256 + RSA).
> القاعدة: **Passive = تجسّس بيتفرّج بس**، **Active = تلاعب بيعدّل/يحقن/يحذف**.

## 🔵 Passive (التجسّس السلبي)

| الهجوم | معناه | عملناه إزاي | بيتصدّ بإيه |
|---|---|---|---|
| **Analyze / Entropy** | قياس عشوائية المشفّر (0–8). قريب من 8 = مفيش نمط | `shannon_entropy` + `byte_histogram` + `chi_square` في `cryptanalysis.py` | التشفير القوي يخلّي entropy ≈ 7.99 |
| **Brute force** | تجربة كل المفاتيح لحد ما يلاقي الصح | `brute_force_affine` بيجرّب كل الـ 32768 مفتاح فعلاً | حجم مفتاح AES-256 (مستحيل) |
| **Statistical / Frequency** | استغلال تكرار البايتات في الصوت الهادي | `statistical_attack_affine` | DES و AES بيخفوا التكرار |
| **Known-plaintext** | معرفة ترويسة ثابتة واستنتاج المفتاح | `known_plaintext_affine` | DES/AES |

**الخلاصة:** Affine لوحده **بيتكسر في ثواني**؛ الـ 3 طبقات **بتفشل أي هجوم passive**.

## 🔴 Active (الهجوم النشط)

| الهجوم | معناه | عملناه إزاي | بيتصدّ بإيه |
|---|---|---|---|
| **TAMPER** | قلب bits جوه الحزمة | `_flip` (`b[i]^=1`) | HMAC-SHA256 → `INTEGRITY CHECK FAILED` |
| **DROP** | حذف حزمة | `return` من غير إرسال | أرقام التسلسل → `SEQUENCE GAP` |
| **REPLAY** | إعادة إرسال حزمة قديمة | `replay()` | رقم تسلسل متكرر → `REPLAY CHECK FAILED` |
| **INJECT** | تزوير رسالة جديدة | `inject_text()` | HMAC غلط → ترفض |
| **Key Substitution** | تبديل مفاتيح RSA للتوسّط | `_run_key_substitution` | fingerprint pinning + توقيع → `HANDSHAKE FAILED` |

## ⚫ الهجوم المتقدّم (اللي الدكتور طلبه)

1. **اختراق الشبكة (ARP Spoofing):** `arp_spoof.py` بيسمّم جداول ARP فالبيانات كلها تعدّي على لابتوب المهاجم الأول. ده "يخترق الـ network" قبل ما يبدأ passive/active. (محلي scapy + Npcap + admin، على شبكة حقيقية.)
2. **قطع الاتصال + انتحال صوت الـ Sender:** لما المهاجم يكون Insider (عارف المفتاح عن طريق key substitution من غير pinning):
   - **CUT** → يقطع الـ Sender الحقيقي عن الـ Receiver (`cut_connection` + flag `hijacked`).
   - **IMPERSONATE** → يبعت للـ Receiver رسالة **بصوت الـ Sender الحقيقي** اللي اتسجّل (`impersonate_sender`)، والـ Receiver يصدّقها لإنها متشفّرة بالمفتاح الصح.
   - ده بينجح **بس** لإن الطرفين ما عملوش pinning. مع الـ pinning المفتاح ما بيتسرقش والانتحال بيفشل.

## ردود سريعة لو اتسألت
- **ليه الهجوم بينجح أحيانًا؟** لإن الطرفين ما ثبّتوش الـ fingerprint. الحل: pinning.
- **إزاي الصوت المزوّر اتقبل؟** المهاجم Insider معاه المفتاح، فعلامة الـ HMAC طلعت صح.
- **الفرق بين passive و active؟** passive بيتفرّج بس، active بيعدّل — وعشان كده بيتكشف بالـ HMAC وأرقام التسلسل.
