# ورقة المناقشة — شرح هجمات الـ MITM (Passive + Active)

> المشروع التاني: SecureVoiceAES (خوارزمية واحدة: AES-256-GCM + passphrase).
> القاعدة: **Passive = تجسّس بيتفرّج بس**، **Active = تلاعب بيعدّل/يحقن/يحذف**.

## 🔵 Passive (التجسّس السلبي)

| الهجوم | معناه | عملناه إزاي | بيتصدّ بإيه |
|---|---|---|---|
| **Analyze / Entropy** | قياس عشوائية المشفّر (0–8). قريب من 8 = مفيش نمط | `shannon_entropy` + `byte_histogram` + `chi_square` في `cryptanalysis.py` | AES-256-GCM يخلّي entropy ≈ 7.99 |
| **Brute force (AES)** | تجربة كل المفاتيح | `aes_keys_per_second` + `brute_force_estimate` | 2²⁵⁶ مفتاح → ~10⁶³ سنة = مستحيل |

**الخلاصة:** مع AES-256-GCM **أي هجوم passive بيفشل** — المشفّر عشوائي تمامًا والمفتاح مستحيل يتكسر.

## 🔴 Active (الهجوم النشط)

| الهجوم | معناه | عملناه إزاي | بيتصدّ بإيه |
|---|---|---|---|
| **TAMPER** | قلب bits جوه الحزمة | `_flip` (`b[i]^=1`) | علامة GCM 128-bit → `AUTHENTICATION CHECK FAILED` |
| **DROP** | حذف حزمة | `return` من غير إرسال | أرقام التسلسل → `SEQUENCE GAP` |
| **REPLAY** | إعادة إرسال حزمة قديمة | `replay()` | رقم التسلسل (= nonce) → `REPLAY CHECK FAILED` |
| **INJECT** | تزوير رسالة | `inject_text()` | علامة GCM غلط → ترفض |
| **Insider (كلمة السر)** | لو عرف الـ passphrase يقرا كل حاجة | `_run_insider` | سرية كلمة السر؛ لو غلط → `DEFEATED` |

## ⚫ الهجوم المتقدّم (اللي الدكتور طلبه)

1. **اختراق الشبكة (ARP Spoofing):** `arp_spoof.py` بيسمّم جداول ARP فالبيانات كلها تعدّي على لابتوب المهاجم الأول. ده "يخترق الـ network" قبل passive/active. (scapy + Npcap + admin، شبكة حقيقية.)
2. **قطع الاتصال + انتحال صوت الـ Sender:** لما المهاجم Insider (كاتب الـ passphrase):
   - **CUT** → يقطع الـ Sender الحقيقي (`cut_connection` + flag `hijacked`).
   - **IMPERSONATE** → يبعت للـ Receiver رسالة **بصوت الـ Sender الحقيقي** اللي اتسجّل (`impersonate_sender`)، والـ Receiver يصدّقها لإنها متشفّرة بالمفتاح الصح (علامة GCM سليمة).
   - ده بينجح **بس** لإن المهاجم عارف كلمة السر. لو مش عارفها، الـ handshake بيفشل ومفيش انتحال.

## ردود سريعة لو اتسألت
- **ليه خوارزمية واحدة كفاية؟** AES-256-GCM نمط authenticated: بيدّي سرية + سلامة + مقاومة إعادة إرسال من primitive واحد.
- **إزاي الصوت المزوّر اتقبل؟** المهاجم Insider معاه المفتاح، فعلامة GCM طلعت صح.
- **الأمان معتمد على إيه؟** سرية كلمة السر (passphrase). لو اتسرّبت، كل حاجة تنكشف.
