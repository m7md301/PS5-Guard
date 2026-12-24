# PS5 Guard — v0.2

«كاشف دخيل وتلاعب» لجهاز PS5 المعدّل: يلتقط حالة مجلدات الهومبري عبر **لقطة أساس (baseline)**،
ثم يقارن كل فحص جديد ويصنّف الجديد/المعدّل/المحذوف، ويوسم الملفات الخطرة (ELF، سكربتات،
مسارات أوتولود، وقواعد known-bad / known-good). الخطة الكاملة في `PLAN.md`.

- **الشكل:** بيلود ELF (`ps5-guard.elf`) فيه سيرفر HTTP + واجهة ويب عربية/إنجليزية (RTL/LTR) مدمجة
  (بدون أي أصول خارجية).
- **المنفذ:** 5920 افتراضيًا، ويمشي للأمام 5921..5929 إذا كان مشغولًا.
- **البيانات:** `%GUARD_DATA%` أو `/data/ps5guard` (على بناء الهوست الافتراضي `./guard-data`).
- **الكتابة:** لا يكتب إلا داخل مجلد البيانات: `guard.ini`, `baseline.json`, `report.json`, `rules/`.
- **القراءة:** كل الملفات تُفتح للقراءة فقط؛ لا حذف ولا نقل ولا عزل في v0.2.

**جديد في v0.2:**
- واجهة ثنائية اللغة: عربي (RTL) افتراضيًا للمتصفح العربي، وإنجليزي (LTR) لغيره، مع مبدّل لغة في
  الهيدر يُحفظ في `localStorage` تحت `guard_lang` (وتجاوز للاختبار عبر `?lang=ar|en`).
- **تدقيق الأوتولود:** `GET /api/autoload` يسرد pldmgr `autoload.txt` (الموجود/المفقود + ملفات كل
  payload وهاشاتها)، وOnionHEN `payloads` (مع ملفات `*.auto_start`)، وetaHEN `payloads`/`daemons`،
  ويوسم كل ELF حسب قواعد الثقة ويعدّ «ELF غير الموثوقة». قسم قابل للطي في الواجهة.
- **قواعد الثقة:** بذرة `rules/known_good.txt` (8 هاشات إصدارات رسمية + ELF الخاص بـv0.1.0 = 9) و
  `rules/known_bad.txt` (فارغ بعنوان) تُكتب في مجلد البيانات عند أول تشغيل فقط (تعديلاتك تبقى).
  `GET /api/rules` + `POST /api/rules/reload` + بطاقة في الواجهة. وسكربت
  `scripts/fetch_trust_hashes.py` لتحديث قائمة الموثوق من GitHub Releases.

## البناء والاختبار

```sh
cd projects/ps5-guard
make            # ps5-guard.elf (يحتاج PS5_PAYLOAD_SDK، افتراضيًا /opt/ps5-payload-sdk)
make host       # build/guard-host (لينكس عادي، نفس الكود مع -DHOST_BUILD)
make test       # اختبار دخان كامل عبر HTTP + python3 asserts (يطبع PASS — 28 checks)
```

`make` يدمج `web/index.html` عبر `xxd -i -n GUARD_UI_HTML` في `build/assets.c`، ويدمج
`rules/known_good.txt` و`rules/known_bad.txt` في `build/rules_seed.c` (بذرة أول تشغيل).

### تحديث قائمة الموثوق (اختياري)

```sh
python3 scripts/fetch_trust_hashes.py          # GITHUB_TOKEN اختياري لرفع حد الـAPI
```

يجلب أحدث إصدار رسمي من مشاريع PS5 هومبري مختارة (ShadowMountPlus، nanoDNS، etaHEN، OnionHEN،
kstuff-ng، adblock-ps5، elfldr، ftpsrv)، يحسب SHA-256 للملفات المنزّلة، ويكتب
`rules/known_good.txt` بصيغة `<sha256>  <name>`. أعد البناء (`make`) لنقل البذرة الجديدة؛
الملف الموجود في مجلد البيانات **لا** يُستبدل تلقائيًا — انسخه يدويًا أو احذفه قبل التشغيل.

### تشغيل الهوست يدويًا

```sh
./build/guard-host --data /tmp/guard-data --roots /tmp/homebrew,/tmp/payloads \
                   --port 45920 --bind 127.0.0.1
# أو: GUARD_DATA=/tmp/guard-data GUARD_PORT=45920 ./build/guard-host --bind 127.0.0.1
```

خيارات CLI: `--data DIR`, `--port N`, `--bind ADDR`, `--roots CSV`, `--no-autoscan`,
`--autoscan-delay-ms N`, `--help`. متغيرات البيئة: `GUARD_DATA`, `GUARD_PORT`, `GUARD_BIND`,
`GUARD_ROOTS`, `GUARD_NO_AUTOSCAN`, `GUARD_SYSROOT`. الأولوية: CLI > البيئة > `guard.ini` > الافتراضي.

`GUARD_SYSROOT` (افتراضيًا فارغ): بادئة تُلحق بمسارات الكونسول المطلقة التي يقرأها تدقيق الأوتولود
(`/data/pldmgr`, `/data/OnionHEN`, `/data/etaHEN`). على الكونسول اتركه فارغًا؛ على الهوست اضبطه
على مجلد فيكستشر مثل `/tmp/guard-fixture` ليقرأ `<sysroot>/data/pldmgr/autoload.txt` وهكذا.
لا يؤثر على `roots` الخاصة بالفحص العادي.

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

- `rules/known_bad.txt` و`rules/known_good.txt` في مجلد البيانات.
- **البذرة (v0.2):** `rules/known_good.txt` و`rules/known_bad.txt` في المستودع تُدمجان في البايلود
  (`build/rules_seed.c`) وتُكتبان في `<data>/rules/` عند أول تشغيل إذا لم توجدا. الملفان الموجودان
  لا يُلمسان أبدًا، فتعديلات المستخدم تبقى بعد التحديث.
- بذرة `known_good.txt` الحالية: 8 هاشات من إصدارات GitHub الرسمية (ShadowMountPlus، nanoDNS،
  etaHEN 2.5B، OnionHEN، kstuff-ng، adblock-ps5، elfldr، ftpsrv) + هاش `ps5-guard.elf` v0.1.0.
  `known_bad.txt` يبدأ بتعليقات فقط. حدّث القائمة عبر `scripts/fetch_trust_hashes.py`.
- كل سطر: هاش SHA-256 hex (64 خانة)؛ يمكن وضع `# تعليق` أو اسم بعد الهاش.
- تُقرأ عند بناء كل تقرير. أي ملف (جديد أو معدّل) هاشه في `known_bad` يُوسم `known-bad`
  ويدخل قائمة المشبوه. `known-good` وسم أخضر لا يمنع الشك.
- `GET /api/rules` يعيد القراءة من القرص (الأعداد + وقت آخر تعديل + المسارات)، و
  `POST /api/rules/reload` يعيد القراءة أيضًا ويُستخدم من زر الواجهة.

## API

| الطريقة | المسار | الاستجابة |
|---|---|---|
| GET | `/` | واجهة الويب المدمجة (HTML) |
| GET | `/api/status` | `{ok, version, enabled, enabled_time, scanning, has_baseline, baseline_time, baseline_epoch, baseline_files, can_baseline, last_scan:{time,time_epoch,elapsed_ms,files,bytes,state,error,current,files_seen,bytes_hashed}, port, roots, autoscan}` |
| GET | `/api/report` | آخر تقرير JSON (404 `no report yet` إن لم يوجد) |
| POST | `/api/scan` | `202 {ok:true,started:true}` أو `409 scan in progress` |
| POST | `/api/baseline` | `200 {ok:true,files,time,time_epoch}` أو `409 scan first` |
| POST | `/api/enabled` | الجسم `{"enabled":true\|false}` → `200 {ok:true,enabled,enabled_time,enabled_time_text}`؛ جسم غير صالح → 400 |
| GET | `/api/autoload` | تدقيق الأوتولود: `{ok,time,meta:{autoload_enabled,autoload_delay},entries:[{source,id,path,status,files:[{name,size,sha256,elf,flags}]}],summary:{entries,present,missing,files,unknown_elfs}}` |
| GET | `/api/rules` | `{ok,known_good,known_bad,updated,updated_epoch,paths:{known_good,known_bad},files:{...}}` |
| POST | `/api/rules/reload` | يعيد قراءة ملفّي القواعد من القرص ويعيد نفس شكل `/api/rules` |
| أي | `/api/*` غير معروف | `404 {ok:false,error}` |
| — | استدعاء GET لمسارات POST | `405 {ok:false,error}` |

- كل الاستجابات `Connection: close` (مثل ps5-storage-analyzer) و`Cache-Control: no-store`.
- `last_scan.state`: `never` | `running` | `done` | `error`.
- `HEAD` مدعوم (يرجع الترويسات مع `Content-Length` الحقيقي وبدون جسم).
- لا توجد مصادقة حتى v0.2 — السيرفر للشبكة المحلية فقط (لا تفتح المنفذ للإنترنت).

**تدقيق الأوتولود (`/api/autoload`):**
- **pldmgr:** يقرأ `<sysroot>/data/pldmgr/autoload.txt` (سطور مُقلَّمة؛ يتجاهل الفارغ و`#` و`!`).
  كل سطر معرّف مثل `repo/kstuff-ng@e8cce5d1` أو `local/ps5switch`، ومجلده
  `<sysroot>/data/pldmgr/payloads/<id>`. موجود → `status:"present"` مع ملفات عادية حتى عمق 2
  (بدون المخفية) وهاش لكل ملف ≤128 MiB؛ غير موجود → `status:"missing"` و`files:[]`.
  `pldmgr_config.txt` يزوّد `meta.autoload_enabled` (bool أو null) و`meta.autoload_delay` (نص أو null).
- **OnionHEN:** `<sysroot>/data/OnionHEN/payloads` → دخول واحد `id:"payloads"` (يتضمن ملفات
  `*.auto_start`). **etaHEN:** `<sysroot>/data/etaHEN/payloads` و`<sysroot>/data/etaHEN/daemons`
  → دخول لكل مجلد (`id` باسم المجلد). المجلدات غير الموجودة أو الفارغة تُتجاهل بهدوء.
- كل ملف: `{name,size,sha256,elf,flags}`؛ `elf` من سحر `0x7fELF` أو الامتداد `.elf/.bin`؛
  `flags` من قواعد الثقة فقط (`known-good`/`known-bad`). `summary.unknown_elfs` = عدد ملفات ELF
  في الدخول الموجودة التي لا تحمل أيًّا من الوسمين. لا سجل تاريخي — لقطة حالية فقط.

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
  "ok": true, "version": "0.2.0", "time": "...", "time_epoch": 0,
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

- **ثنائية اللغة (v0.2):** عربية RTL أو إنجليزية LTR، داكنة، متوافقة مع الجوال، بدون موارد خارجية.
  اللغة الافتراضية من `navigator.language`: يبدأ بـ`ar` → عربي، وإلا إنجليزي. مبدّل في الهيدر
  «العربية | English» يضبط `lang`/`dir` ويعيد رسم كل النصوص، والاختيار يُحفظ في
  `localStorage["guard_lang"]`. لتجاوز الاختبار: `/?lang=ar` أو `/?lang=en` (لا يُحفظ).
- مفتاح كبير ON/OFF: أخضر «ON — الحماية شغّالة» (ع) / «ON — protection is active» (EN)
  مع العنوان الفرعي، وأحمر «OFF — الحماية متوقفة» / «OFF — protection is off»، وشريط أحمر
  «الحماية متوقفة — الكونسول غير مراقب الآن» / «Protection is OFF — console is not monitored».
  نقرة واحدة = تبديل (بدون تأكيد ثقيل)، ويُعرض وقت آخر تغيير محليًا `HH:MM YYYY-MM-DD`.
- أزرار: «افحص الآن» / «Scan now»، «تعيين كلقطة أساس» / «Set baseline» (يُعطَّل حتى يكتمل فحص
  في هذه الجلسة).
- استطلاع: كل 2 ثانية أثناء الفحص، وكل 10 ثوانٍ عند الخمول (3 ثوانٍ عند انقطاع الاتصال).
- عرض: معلومات اللقطة، آخر فحص (الوقت/السرعة/الحجم)، بطاقات جديد/معدّل/محذوف/مشبوه،
  قائمة المشبوه (مسار + وسوم + حجم)، وقوائم قابلة للطي للجديد/المعدّل/المحذوف
  (أول 100 عنصر ثم «وأكثر — N عنصرًا إضافيًا»). المشبوه يُبرز بالأحمر.
- تلميح خطوات البداية عند غياب اللقطة، وملاحظة عند تغيّر اللقطة بعد آخر فحص.
- **قسم «الأوتولود / Autoload» (v0.2):** قابل للطي بعد قائمة المشبوه؛ سطر ملخص (العناصر،
  الموجود/المفقود، الملفات، ELF غير الموثوقة) ثم دخول لكل مصدر (شارة pldmgr/OnionHEN/etaHEN،
  المعرّف، الحالة، عدد الملفات). الأحمر للمفقود أو ما فيه ELF غير موثوقة أو known-bad، والأخضر
  عندما تكون كل ملفات ELF موثوقة. لكل دخول قائمة ملفات قابلة للطي (الاسم، الحجم، أول 16 من
  الهاش، وسوم). يُحدَّث عند التحميل وبعد كل فحص وبعد إعادة تحميل القواعد؛ إن أعاد API خطأ 404
  (نسخة أقدم) يُخفى القسم.
- **بطاقة «قواعد الثقة / Trust lists» (v0.2):** قرب الأسفل؛ عدّادا known-good و known-bad + وقت
  آخر تحديث + زر «إعادة تحميل» (`POST /api/rules/reload`) يعيد قراءة الملفات ويحدّث الأوتولود.
- وسوم الملفات: `elf` → «ملف ELF»/«ELF file»؛ `script` → «سكربت»/«script»؛ `autoload-path` →
  «مسار أوتلود»/«autoload path»؛ `known-bad` → «خبيث معروف»/«known bad»؛ `known-good` →
  «موثوق»/«known good».

### لقطات v0.2

`docs/screenshots/` (Chromium headless 157، 2026-12-24):
- `ar-on-1280x900.png`, `ar-off-1280x900.png` — عربي ON/OFF على سطح المكتب.
- `en-on-1280x900.png`, `en-off-1280x900.png` — إنجليزي ON/OFF على سطح المكتب.
- `ar-on-390x844.png`, `en-on-390x844.png`, `ar-off-390x844.png`, `en-off-390x844.png` — جوال.
- `ar-autoload-open-1280x900.png`, `en-autoload-open-1280x900.png` — قسم الأوتولود مفتوح.
- `ar-trust-1280x900.png`, `en-trust-1280x900.png` — بطاقة قواعد الثقة.
- `ar-autoload-files-1280x1400.png`, `en-autoload-files-1280x1400.png` — كل ملفات الأوتولود ووسومها.

## الاختبار (`make test`)

`tests/host-test.sh` يشغّل `build/guard-host` على `127.0.0.1:17xxx` مع `GUARD_DATA` مؤقت
وفيكستشرات (`a.txt`, `fake.elf` بسحر ELF, `sub/dir/data.bin`)، و`GUARD_SYSROOT` مؤقت
لفيكستشر شجرة الأوتولود، ويتحقق عبر `curl` + `python3`:

1. الحالة الابتدائية، `409 scan first` قبل أول فحص، رفض جسم `/api/enabled` غير الصالح.
2. الفحص الأول: `state=done`, 3 ملفات، تقرير بلا لقطة (`note`, added=3, suspicious=2)،
   ومطابقة هاش `a.txt` مع `hashlib`.
3. إنشاء اللقطة والتحقق من بنية `baseline.json` وتحديث الحالة.
4. تبديل `enabled=false` ثم `true`: الاستجابة، `guard.ini` (مع بقاء تعليق ومفتاح `custom_key` و`port`/`roots`).
5. تدقيق الأوتولود: `pldmgr` معرّف موجود بملف `.elf` (هاش يطابق `hashlib`) وآخر مفقود، تجاوز
   المخفية و`#`/`!`، `pldmgr_config.txt` → meta، `OnionHEN/payloads/x.elf.auto_start`،
   `etaHEN/daemons/util.elf`، مجلد غائب يُتجاهل، والملخص (`entries=4, present=3, missing=1,
   files=4, unknown_elfs=3`).
6. بذرة القواعد: ملفّا `rules/*.txt` نُسخا حرفيًا إلى مجلد البيانات، و`/api/rules` يعطي عدد
   known-good المطابق للبذرة (≥ 4) و known-bad=0 مع `updated` و`paths`.
7. إضافة `payloads/new.elf` + تعديل `fake.elf` + حذف `data.bin` + كتابة قاعدتي known-bad/known-good:
   الفحص الثاني يعطي `added=1 changed=1 removed=1 suspicious=2`، وسوم `new.elf`
   (`elf`, `autoload-path`, `known-bad`) و`fake.elf` (`elf`, `known-good`)، و`prev` صحيح.
8. `POST /api/rules/reload` بعد تعديل الملفات → 200 و`known_good=1, known_bad=1`.
9. 404 لمسار API مجهول، 405 لـ GET على `/api/scan`، وفحص الـ UI: RTL، النصوص المطلوبة،
   عدم وجود موارد خارجية، تطابق `Content-Length` مع الجسم في HEAD.
10. HTML المدمج يحتوي نصوصًا عربية وإنجليزية (`Protection is OFF`، «الحماية متوقفة»…)،
    مبدّل اللغة و`guard_lang` و`navigator.language`.
11. fallback المنفذ: نسخة ثانية على نفس المنفذ تنتقل إلى `PORT+1`.
12. إعادة تعيين اللقطة، ثم إعادة تشغيل مع `enabled=1` ولقطة → فحص تلقائي بعد 300ms وتقرير نظيف.
13. إعادة تشغيل مع `enabled=0` → لا فحص تلقائي بعد 1.3s، ثم «افحص الآن» اليدوي يعمل.
14. ملف sparse أكبر من 128 MiB → `big=true` و`sha256:""` ولا يُهشَّ (bytes_hashed صغيرة).

النتيجة الحالية: **PASS — 28 checks**.

## القيود المعروفة في v0.2

- **بدون مصادقة/تشفير**: للشبكة المحلية فقط. لا تعرّض المنفذ للإنترنت.
- **بدون عزل/حذف**: يكتشف ويعرض فقط (العزل ما زال مخططًا في PLAN).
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
- **قواعد known-bad/good** تُقرأ من ملفات نصية محلية؛ التحديث من GitHub يدوي عبر
  `scripts/fetch_trust_hashes.py` ثم إعادة البناء/نسخ الملف (لا تحديث ذاتي من الشبكة).
- **تدقيق الأوتولود** لقطة حالية عند الطلب (لا مراقبة مستمرة ولا سجل تاريخي)، ويعتمد على
  `GUARD_SYSROOT` لاختبار الهوست. ملفات pldmgr الأكبر من 128 MiB تُوسم ELF بلا هاش.
- **الواجهة** تحفظ اللغة في `localStorage` فقط (لا مزامنة بين الأجهزة)؛ `?lang=` للاختبار فقط.
- **`guard.ini`** يُنشأ تلقائيًا عند أول تشغيل بالقيم الفعلية (المسارات/المنفذ الفعليين).
- **السجلات** إلى stdout فقط (لا ملف log بعد).
