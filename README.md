# PS5 Guard — v0.1 PoC

«كاشف دخيل وتلاعب» لجهاز PS5 المعدّل: يلتقط حالة مجلدات الهومبري عبر **لقطة أساس (baseline)**،
ثم يقارن كل فحص جديد ويصنّف الجديد/المعدّل/المحذوف، ويوسم الملفات الخطرة (ELF، سكربتات،
مسارات أوتولود، وقواعد known-bad / known-good). الخطة الكاملة في `PLAN.md`.

- **الشكل:** بيلود ELF (`ps5-guard.elf`) فيه سيرفر HTTP + واجهة ويب عربية RTL مدمجة (بدون أي أصول خارجية).
- **المنفذ:** 5920 افتراضيًا، ويمشي للأمام 5921..5929 إذا كان مشغولًا.
- **البيانات:** `%GUARD_DATA%` أو `/data/ps5guard` (على بناء الهوست الافتراضي `./guard-data`).
- **الكتابة:** لا يكتب إلا داخل مجلد البيانات: `guard.ini`, `baseline.json`, `report.json`, `rules/`.
- **القراءة:** كل الملفات تُفتح للقراءة فقط؛ لا حذف ولا نقل ولا عزل في v0.1.

## البناء والاختبار

```sh
cd projects/ps5-guard
make            # ps5-guard.elf (يحتاج PS5_PAYLOAD_SDK، افتراضيًا /opt/ps5-payload-sdk)
make host       # build/guard-host (لينكس عادي، نفس الكود مع -DHOST_BUILD)
make test       # اختبار دخان كامل عبر HTTP + python3 asserts (يطبع PASS — 24 checks)
```

`make` يدمج `web/index.html` عبر `xxd -i -n GUARD_UI_HTML` في `build/assets.c`.

### تشغيل الهوست يدويًا

```sh
./build/guard-host --data /tmp/guard-data --roots /tmp/homebrew,/tmp/payloads \
                   --port 45920 --bind 127.0.0.1
# أو: GUARD_DATA=/tmp/guard-data GUARD_PORT=45920 ./build/guard-host --bind 127.0.0.1
```

خيارات CLI: `--data DIR`, `--port N`, `--bind ADDR`, `--roots CSV`, `--no-autoscan`,
`--autoscan-delay-ms N`, `--help`. متغيرات البيئة: `GUARD_DATA`, `GUARD_PORT`, `GUARD_BIND`,
`GUARD_ROOTS`, `GUARD_NO_AUTOSCAN`. الأولوية: CLI > البيئة > `guard.ini` > الافتراضي.

## التشغيل على الكونسول (مُختبر على FW 13.60)

1. أرسل `ps5-guard.elf` إلى elfldr على المنفذ 9021 (أو ضعه في مجلد pldmgr/OnionHEN).
2. شغّله؛ يُنشئ `/data/ps5guard/{guard.ini,rules/,baseline.json,report.json,guard.log}`.
3. افتح `http://<IP-الكونسول>:5920/` (أو المنفذ في `guard.ini`) من الجوال/الكمبيوتر.

قياس على الجهاز (v0.1.0، 2026-12-24): أول فحص **9,419 ملف / 1.38 GB في 22.4 ث** (المسارات:
`/data/homebrew`, `/data/OnionHEN/payloads`, `/data/etaHEN/payloads`, `/data/pldmgr/payloads`)، الحفظ
كـbaseline ثم إعادة الفحص = **0 تغييرات** (`WS` 22.2 ث). أول فحص بدون baseline يعدّ كل الملفات «جديدة»
ويعلم الـELF/السكربتات كـ«مشبوهة» (97 ملفًا) — طبيعي؛ اضبط اللقطة بعده.

**ملاحظة الوصول عبر Tailscale (`ps5ts`):** يمرّر فقط المنافذ المكتوبة في `forward` داخل
`/data/ps5_tailscale/ps5ts.conf` (عند الاختبار: `8080,8081,7860,9021,8084,8888`)؛ منفذ Guard الافتراضي
5920 غير ممرّر، فإما تضيفه هناك وتعيد تشغيل ps5ts من الشبكة المحلية، أو تضبط `port=8080` في `guard.ini`
(اللي سويناه للاختبار).

**إصلاح v0.1.0 (بعد أول تجربة على الجهاز):** الفحص كان يطيح على الكونسول بسبب مكدس خيط الفحص الصغير
(`buf[64K]` على المكدس)؛ صار المخزن ثابتًا (الفحص واحد كل مرة) وخيط الفحص يُنشأ بمكدس 2 MiB، مع
`/data/ps5guard/guard.log` للتشخيص.

عند الإقلاع: إذا `enabled=1` وتوجد لقطة أساس، يبدأ **فحص تلقائي واحد بعد ~3 ثوانٍ**.
إذا `enabled=0` لا يوجد فحص تلقائي، لكن زر «افحص الآن» يظل يعمل.

## الإعدادات: `guard.ini`

```ini
enabled=1
port=5920
roots=/data/homebrew,/data/OnionHEN/payloads,/data/etaHEN/payloads,/data/pldmgr/payloads
# مفاتيح أخرى (مثل enabled_time أو أي مفاتيح تضيفها) تبقى كما هي عند الحفظ.
```

- `roots`: قائمة مفصولة بفواصل؛ المسارات غير الموجودة تُتجاهل بهدوء أثناء الفحص.
- `enabled_time=<epoch>`: يُضاف/يُحدَّث تلقائيًا عند تغيير `enabled` فقط.
- `POST /api/enabled` يحافظ على بقية الأسطر (تعليقات، مفاتيح غير معروفة، port, roots).

## القواعد: `rules/`

- `rules/known_bad.txt` و`rules/known_good.txt` (اختياريان؛ قد لا يوجدان).
- كل سطر: هاش SHA-256 hex (64 خانة)؛ يمكن وضع `# تعليق` أو اسم بعد الهاش.
- تُقرأ عند بناء كل تقرير. أي ملف (جديد أو معدّل) هاشه في `known_bad` يُوسم `known-bad`
  ويدخل قائمة المشبوه. `known-good` وسم أخضر لا يمنع الشك.

## API

| الطريقة | المسار | الاستجابة |
|---|---|---|
| GET | `/` | واجهة الويب المدمجة (HTML) |
| GET | `/api/status` | `{ok, version, enabled, enabled_time, scanning, has_baseline, baseline_time, baseline_epoch, baseline_files, can_baseline, last_scan:{time,time_epoch,elapsed_ms,files,bytes,state,error,current,files_seen,bytes_hashed}, port, roots, autoscan}` |
| GET | `/api/report` | آخر تقرير JSON (404 `no report yet` إن لم يوجد) |
| POST | `/api/scan` | `202 {ok:true,started:true}` أو `409 scan in progress` |
| POST | `/api/baseline` | `200 {ok:true,files,time,time_epoch}` أو `409 scan first` |
| POST | `/api/enabled` | الجسم `{"enabled":true\|false}` → `200 {ok:true,enabled,enabled_time,enabled_time_text}`؛ جسم غير صالح → 400 |
| أي | `/api/*` غير معروف | `404 {ok:false,error}` |
| — | استدعاء GET لمسارات POST | `405 {ok:false,error}` |

- كل الاستجابات `Connection: close` (مثل ps5-storage-analyzer) و`Cache-Control: no-store`.
- `last_scan.state`: `never` | `running` | `done` | `error`.
- `HEAD` مدعوم (يرجع الترويسات مع `Content-Length` الحقيقي وبدون جسم).
- لا توجد مصادقة في v0.1 — السيرفر للشبكة المحلية فقط (لا تفتح المنفذ للإنترنت).

## الفحص والمقارنة والتصنيف

**الفحص (خيط خلفي واحد، فحص واحد في كل مرة):**
- يمشي على كل root بشكل تعاودي (`opendir/readdir/lstat`)، لا يتبع الروابط الرمزية أبدًا،
  يتجاهل `.` و`..` فقط (الملفات المخفية تُفحص)، ويتجاهل غير الملفات العادية.
- يحسب SHA-256 للملفات ≤ 128 MiB (قطع 64 KiB)؛ الأكبر يُوسم `big:true` مع `sha256:""`.
- الهاش والملكية تُحفظ مع `path,size,mtime` (mtime بدقة الثواني).
- التقدّم المنشور في `/api/status`: `files_seen`, `bytes_hashed`, `current`, `elapsed_ms`.

**التقرير (`report.json`):**
```json
{
  "ok": true, "version": "0.1.0", "time": "...", "time_epoch": 0,
  "elapsed_ms": 5, "files": 4, "bytes_hashed": 123,
  "roots": ["..."], "has_baseline": true, "baseline_time": "...", "baseline_epoch": 0,
  "counts": {"added": 2, "changed": 1, "removed": 1, "suspicious": 3, "files": 4},
  "suspicious": [{"path": "...", "size": 8, "mtime": 0, "sha256": "...", "big": false,
                  "change": "added", "flags": ["elf", "autoload-path", "known-bad"]}],
  "added": [...], "changed": [{"...": "...", "prev": {"size": 8, "mtime": 0, "sha256": "..."}}],
  "removed": [...]
}
```
- بدون لقطة أساس: `note:"no baseline yet"` وكل الملفات الحالية تظهر في `added` (مع الوسوم).
- مع لقطة: مقارنة بالمسار؛ `changed` إذا اختلف `size` أو `mtime` أو `sha256`.
- الوسوم: `elf` (سحر `0x7fELF` أو امتداد `.elf/.bin`)، `script` (`.sh/.py/.js`)،
  `autoload-path` (المسار يحتوي `/payloads/` أو `/autoload` أو `OnionHEN` أو `etaHEN` أو `pldmgr`
  أو ينتهي بـ `.auto_start`)، `known-bad`، `known-good`.
- `suspicious` = من `added + changed` فقط، أي وسوم `elf/script/autoload-path/known-bad`.
  ترتيبه: known-bad ثم autoload-path ثم elf ثم script ثم المسار.
- `report.json` يُكتب ذريًا (`report.json.tmp` + `rename`) ويُخدَّم من الذاكرة بعد ذلك.

**اللقطة (`baseline.json`):**
- `POST /api/baseline` يأخذ قائمة **آخر فحص مكتمل** (في نفس تشغيل السيرفر) ويكتب
  `{time, time_epoch, files:[{path,size,mtime,sha256,big,elf}]}`.
- بعد إعادة تشغيل السيرفر لا يمكن إنشاء لقطة قبل فحص جديد (`409 scan first`);
  اللقطة القديمة تُحمَّل وتُستخدم للمقارنة.

## واجهة الويب

- عربية RTL (`<html lang="ar" dir="rtl">`)، داكنة، متوافقة مع الجوال، بدون موارد خارجية.
- مفتاح كبير ON/OFF: أخضر «ON — الحماية شغّالة»، أحمر «OFF — الحماية متوقفة»
  مع شريط أحمر «الحماية متوقفة — الكونسول غير مراقب الآن» عند الإيقاف. نقرة واحدة = تبديل
  (بدون تأكيد ثقيل)، ويُعرض وقت آخر تغيير محليًا `HH:MM YYYY-MM-DD`.
- أزرار: «افحص الآن»، «تعيين كلقطة أساس» (يُعطَّل حتى يكتمل فحص في هذه الجلسة).
- استطلاع: كل 2 ثانية أثناء الفحص، وكل 10 ثوانٍ عند الخمول (3 ثوانٍ عند انقطاع الاتصال).
- عرض: معلومات اللقطة، آخر فحص (الوقت/السرعة/الحجم)، بطاقات جديد/معدّل/محذوف/مشبوه،
  قائمة المشبوه (مسار + وسوم + حجم)، وقوائم قابلة للطي للجديد/المعدّل/المحذوف
  (أول 100 عنصر ثم «وأكثر — N عنصرًا إضافيًا»). المشبوه يُبرز بالأحمر.
- تلميح خطوات البداية عند غياب اللقطة، وملاحظة عند تغيّر اللقطة بعد آخر فحص.

## الاختبار (`make test`)

`tests/host-test.sh` يشغّل `build/guard-host` على `127.0.0.1:17xxx` مع `GUARD_DATA` مؤقت
وفيكستشرات (`a.txt`, `fake.elf` بسحر ELF, `sub/dir/data.bin`) ويتحقق عبر `curl` + `python3`:

1. الحالة الابتدائية، `409 scan first` قبل أول فحص، رفض جسم `/api/enabled` غير الصالح.
2. الفحص الأول: `state=done`, 3 ملفات، تقرير بلا لقطة (`note`, added=3, suspicious=2)،
   ومطابقة هاش `a.txt` مع `hashlib`.
3. إنشاء اللقطة والتحقق من بنية `baseline.json` وتحديث الحالة.
4. تبديل `enabled=false` ثم `true`: الاستجابة، `guard.ini` (مع بقاء تعليق ومفتاح `custom_key` و`port`/`roots`).
5. إضافة `payloads/new.elf` + تعديل `fake.elf` + حذف `data.bin` + كتابة قاعدتي known-bad/known-good:
   الفحص الثاني يعطي `added=1 changed=1 removed=1 suspicious=2`، وسوم `new.elf`
   (`elf`, `autoload-path`, `known-bad`) و`fake.elf` (`elf`, `known-good`)، و`prev` صحيح.
6. 404 لمسار API مجهول، 405 لـ GET على `/api/scan`، وفحص الـ UI: RTL، النصوص المطلوبة،
   عدم وجود موارد خارجية، تطابق `Content-Length` مع الجسم في HEAD.
7. fallback المنفذ: نسخة ثانية على نفس المنفذ تنتقل إلى `PORT+1`.
8. إعادة تعيين اللقطة، ثم إعادة تشغيل مع `enabled=1` ولقطة → فحص تلقائي بعد 300ms وتقرير نظيف.
9. إعادة تشغيل مع `enabled=0` → لا فحص تلقائي بعد 1.3s، ثم «افحص الآن» اليدوي يعمل.
10. ملف sparse أكبر من 128 MiB → `big=true` و`sha256:""` ولا يُهشَّ (bytes_hashed صغيرة).

## القيود المعروفة في v0.1

- **بدون مصادقة/تشفير**: للشبكة المحلية فقط. لا تعرّض المنفذ للإنترنت.
- **بدون عزل/حذف**: يكتشف ويعرض فقط (العزل في PLAN v0.2).
- **`enabled`** يتحكم حاليًا بفحص الإقلاع التلقائي فقط؛ الفحص اليدوي متاح دائمًا. تغيير
  `enabled` لا يوقف فحصًا جاريًا ولا يبدأ فحصًا فوريًا.
- **اللقطة API**: تحتاج فحصًا مكتملًا في نفس تشغيل السيرفر (بعد إعادة التشغيل: افحص أولًا).
- **mtime بدقة الثواني**؛ الملفات الكبيرة (>128 MiB) بلا هاش (تُقارن بالحجم/الوقت).
- **حدود التقرير**: تُقصّ القوائم في JSON عند 2000 عنصر (المشبوه عند 1000) مع
  `"lists_truncated":true`؛ الأعداد في `counts` تبقى كاملة، والواجهة تعرض أول 100.
- **عمق المشي** 32 مستوى؛ الملفات المخفية تُفحص (نستثني `.` و`..` فقط) لأن
  `.auto_start` وأمثاله مهمة للكشف.
- **بدون مراقبة لحظية** (watch/daemon) ولا Aho-Corasick أو فحص imports في هذا الإصدار.
- **الوسوم استدلالية**: امتداد `.bin` يُوسم `elf` حتى لو لم يكن ELF، وكل مسار تحت
  `/payloads/` يُوسم `autoload-path` (حسب تعريف v0.1).
- **قواعد known-bad/good** تُقرأ من ملفات نصية محلية فقط (بدون تحديث من GitHub).
- **`guard.ini`** يُنشأ تلقائيًا عند أول تشغيل بالقيم الفعلية (المسارات/المنفذ الفعليين).
- **السجلات** إلى stdout فقط (لا ملف log بعد).
