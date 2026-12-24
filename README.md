<p align="center"><img src="docs/logo.png" width="120" alt="PS5 Guard logo"></p>

# PS5 Guard — v0.3.1 «Gotham»

كاشف دخيل وتلاعب لجهاز PS5 المعدّل (FW 13.60، Y2JB، OnionHEN/etaHEN، ShadowMount+):
يلتقط حالة مجلدات الهومبري والإعدادات عبر **لقطة أساس (baseline)**، يقارن كل فحص جديد،
ويصنّف الجديد/المعدّل/المحذوف، ويوسم الملفات الخطرة، ويعزل المشبوه قابلًا للاسترجاع،
ويراقب التغييرات والإعدادات والمنافذ المحلية — مع واجهة ويب عربية/إنجليزية بطابع **جوثام**.

الخطة الكاملة في `PLAN.md`.

- **الشكل:** بيلود ELF (`ps5-guard.elf`) فيه سيرفر HTTP + واجهة ويب مدمجة (بدون أي أصول خارجية؛
  الشعار وfavicon مدمجان كـ data URI). الاسم في الهيدر **PS5 GUARD**، والثيم الافتراضي Gotham
  وثيم هادئ اختياري `Clean`.
- **المنفذ:** 5920 افتراضيًا (`port=` في `guard.ini`)، ويمشي للأمام 5921..5929 إذا كان مشغولًا.
- **البيانات:** `%GUARD_DATA%` أو `/data/ps5guard` (الهوست: `./guard-data`).
- **الكتابة:** لا يكتب إلا داخل مجلد البيانات: `guard.ini`, `baseline.json`, `report.json`,
  `rules/`, `quarantine/`, `guard.log`.
- **التثبيت على الكونسول:** أرسل `ps5-guard.elf` إلى elfldr (المنفذ 9021) أو WFM → «Launch ELF».

## جديد في v0.3

### 1) مصادقة API + جلسة
- عند أول تشغيل يُولَّد **`api_key`** (32 hex = 128 بت، من `/dev/urandom`) ويُكتب في `guard.ini`
  (صلاحية الملف 0600). **لا يُطبع في السجل** ولا يُرسل في أي استجابة.
- كل `/api/*` يتطلب المفتاح ما عدا `/api/auth` و`/api/login` و`/api/logout`:
  - `X-API-Key: <key>` (سكربتات)، أو `Authorization: Bearer <key>`، أو `?key=<key>`،
    أو كوكي الجلسة بعد الدخول.
  - بدون مفتاح → `401 {"ok":false,"error":"unauthorized"}` (حتى من `localhost`).
- الواجهة تعرض شاشة دخول عند الحاجة؛ `POST /api/login {"key":"…"}` يضع كوكي
  `guard_session` (`HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000`). قيمة الكوكي
  مشتقة (`sha256("ps5-guard-session-v1:"+api_key)`) فلا تكشف المفتاح، وتبقى صالحة بعد إعادة
  تشغيل الحارس. محاولة خاطئة تتأخر ~350ms قبل 401. `POST /api/logout` يمسح الكوكي.
- زر «خروج» في بطاقة «الحماية المتقدمة».
- `--no-auth` / `GUARD_AUTH=0` / `auth=0` في `guard.ini` تعطّل المصادقة (للتجارب فقط).

### 2) بصمة اللقطة + مرساة خارجية
- `baseline_sha256` = SHA-256 لملف `baseline.json` كما كُتب (سطر في `/api/status`، و`sha256`
  في استجابة `POST /api/baseline`). تظهر أول 16 خانة في بطاقة اللقطة.
- زر **«اعتماد البصمة»** يحفظ البصمة في `localStorage["guard_anchor_v1"]` على الجهاز الذي تفتح
  منه الواجهة (الجوال/الكمبيوتر). إذا تغيّرت بصمة اللقطة لاحقًا عن المرساة → شريط تحذير أحمر
  + رسالة في نشرة الشرطة + → مدار «alert» (حتى لو لا توجد ملفات مشبوهة).
  هذا يكشف استبدال `baseline.json` خارج الحارس (payload محلي يقدر يعدّل الملف، لكنه لا يصل
  إلى هاتفك). يُصلَح بالضغط على «اعتماد البصمة الجديدة» أو «حذف المرساة».

### 3) مراقبة ملفات الإعدادات
- `config_paths=` في `guard.ini` (افتراضيًا):
  `/data/pldmgr/autoload.txt`, `/data/pldmgr/pldmgr_config.txt`,
  `/data/ps5_tailscale/ps5ts.conf`, `/data/shadowmount/config.ini`,
  `/data/shadowmount/manual.lst`, `/data/OnionHEN/config.ini`,
  `/data/etaHEN/config-multifw-experimental.ini`, `/data/nanodns/nanodns.ini`.
- تُهشَّر مثل بقية الملفات وتظهر بالوسم `config` (`flags: ["autoload-path","config"]` حسب المسار)،
  وتُدرج ضمن «مشبوهة» عند تغيّرها، ولها قسم خاص **«ملفات الإعدادات»** في الواجهة.
  (مع `GUARD_SYSROOT` على الهوست تُقرأ من `<sysroot>/data/...` للاختبار.)
- تُضاف أي مسارات أخرى تريدها بنفس الصيغة (مفصولة بفواصل).

### 4) الملفات الكبيرة: 1 GiB كامل ثم «هاش أطراف»
- الملفات ≤ **1 GiB**: SHA-256 كامل (نفس الدفق، ذاكرة ثابتة 64 KiB).
- الأكبر من 1 GiB: **هاش أطراف** = SHA-256 لأول 16 MiB + آخر 16 MiB، مع `big:true, edges:true`.
  لا يبقى ملف بدون بصمة (كانت v0.2 تترك >128 MiB بلا هاش). يقرأ ~32 MiB فقط لكل ملف ضخم.

### 5) قواعد الثقة المحلية
- `rules/known_good.txt` (بذرة v0.3: **24 هاشًا** = آخر 3 إصدارات لكل مشروع رسمي + v0.1.0 وv0.2.0
  من الحارس نفسه) و`rules/known_bad.txt` تُكتب أول تشغيل فقط.
- ملفات محلية جديدة: `rules/local_good.txt` و`rules/local_bad.txt` تُدمج (اتحاد) مع القوائم الرسمية.
  `GET /api/rules` يعرض `local_good`, `local_bad` والمسارات والحالة.
- `POST /api/trust {"sha256":"<64hex>","verdict":"good"|"bad","name":"…"}` يضيف سطرًا إلى الملف
  المحلي (يتحقق من الهاش، يمنع التكرار، `added:true|false`). زر «موثوق» في الواجهة متاح لكل
  ELF غير موثوق (في قائمة الأوتولود أو المشبوهة) وكذلك داخل بطاقة العزل.
- `scripts/fetch_trust_hashes.py` يجمع الآن **آخر 3 إصدارات** لكل مشروع + إصدارات الحارس.

### 6) وضع المراقبة (watch)
- خيط خفيف كل ثانية؛ كل `watch_interval` (افتراضي 60 ث، `watch_interval=` أو
  `--watch-interval N` أو `GUARD_WATCH_INTERVAL`) يمشي **stat فقط** (بلا قراءة/هاش) ويقارن
  الحجم/الوقت باللقطة + يكشف الجديد/المحذوف.
- أي فرق → يبدأ فحصًا كاملًا تلقائيًا (`scan_origin=watch`). يتذكر «بصمة» الشجرة التي أطلق
  منها الفحص حتى لا يعيد الفحص كل دقيقة لنفس التغيير (يمنع حلقة scans).
- تشغيل/إيقاف: `POST /api/watch {"enabled":true|false}` (يُحفظ `watch=` في `guard.ini`)
  أو زر «المراقبة التلقائية». يحتاج `enabled=1` + لقطة أساس.
- الحالة في `/api/status`: `watch:{enabled, interval_s, last_check_epoch, last_result
  ("never"|"clean"|"changed"), last_changed, triggers}`.

### 7) العزل (quarantine) + بوابة الأوتولود (gate)
- **العزل:** `POST /api/quarantine {"path":"…"}` ينقل ملفًا داخل مسارات الفحص إلى
  `<data>/quarantine/<id>/` (`file` + `meta.json` فيه path/time/size/sha256/reason)، مع رفض أي
  مسار خارج الجذور (`400 path is outside the scan roots`) ورفض الروابط الرمزية. يعمل عبر
  `rename` ثم يتحول إلى copy+unlink إذا اختلف نظام الملفات.
  - `GET /api/quarantine` → `{ok, count, items:[{id,path,name,size,sha256,reason,time,time_epoch}]}`.
  - `POST /api/quarantine/restore {"id":"…"}` يعيد الملف إلى مساره (يرفض إن وُجد ملف بنفس الاسم).
  - `POST /api/quarantine/delete {"id":"…"}` يحذف نهائيًا (الواجهة تطلب تأكيدًا).
  - بعد النقل/الاستعادة يُطلب فحص جديد تلقائيًا. بطاقة «العزل» في الواجهة فيها استعادة/اعتماد/حذف.
- **البوابة (`gate=1`، افتراضيًا OFF):** بعد الفحص وقبل بناء التقرير، أي **ELF/سكربت جديد أو
  متغيّر** في مسار أوتلود (`/payloads/`، `autoload`، OnionHEN/etaHEN/pldmgr، `*.auto_start`)
  وليس في known-good → يُنقل إلى العزل (`reason:"gate"`) ويظهر في `gated:[{path,sha256,id}]`
  في التقرير، ويُطلق تنبيهًا (`alert.kind="gate"`). لا يعمل بدون لقطة أساس (حتى لا يعزل
  كل شيء أول تشغيل). تشغيل/إيقاف: `POST /api/gate {"enabled":…}` (يُحفظ `gate=`)، والواجهة
  تأكد قبل التشغيل.
  - **حدود مهمة:** البوابة تعزل *بعد* أن يفحص الحارس (أي عند أقل تقدير بعد إقلاعه). لكي تسبق
    تنفيذ البايلودات لازم يكون الحارس أول عنصر في `autoload.txt` — ترتيب غير مضمون 100%؛
    اعتبرها طبقة إضافية لا حائطًا مطلقًا.
- كلاهما لا يمسّ أي ملف خارج `quarantine/` إلا بنقل قابل للاسترجاع وبأمر صريح أو gate.

### 8) فحص المنافذ المحلية
- `GET /api/ports`: يفحص قائمة منافذ شائعة على `127.0.0.1` (21,22,23,25,53,80,443,445,631,744,
  1337,2121,3000,3232,5000,5900,7860,7861,8000,8443,8888,8890,9000,10000,10101, 5920–5929,
  8080–8095, 9020–9029 + منفذ الحارس) عبر non-blocking connect (مهلة 60ms)، ويقارنها بقائمة
  `ports_expected=` (افتراضي: 5920..5922, 7860, 8080, 8081, 8084, 8888, 9021 + منفذ الحارس).
- الاستجابة: `{ok,time,own_port,expected_ports,open:[{port,expected}],unexpected:[…],scanned}`.
  زر «افحص المنافذ» في بطاقة الإعدادات.

### 9) مشهد مدينة جوثام (v0.3.1)
- **رسم أصلي SVG** (`docs/gotham-scene.svg`، ~76KB) للعاصفة الليلية فوق جوثام: سحب وبحيرة إضاءة،
  **إشارة** على السحب (خفاش) أسقطها كشاف من سطح، كاتدرائية ببرج، ساعة مدينة مضيئة، أقواس وقطار
  معلّق بأضواء، نوافذ دافئة، وخزاف أفق. مدمج في CSS كـ data URI (بدون أي صورة/رابط خارجي).
- **Hero** أعلى الصفحة (بدل شريط النشرة القديم): المشهد عريضًا مع شريط «نشرة شرطة جوثام» زجاجي
  في أسفله؛ يختفي في ثيم Clean ويبقى الخلفية الهادئة.
- **خلفية صفحة ثابتة** (`body::before` + تعتيم متدرج) تظهر خلف البطاقات وعند الحواف، فيتحول
  الإحساس إلى مدينة حقيقية حول الواجهة.
- v0.3.1 واجهة فقط — الـAPI والفحص كما v0.3.0. لقطات v0.3.1 محدثة في `docs/screenshots/`.

### 10) تنبيهات فورية
- `/api/status.alert = {seq, epoch, kind ("gate"|"suspicious"|"changes"), count}`. يزيد `seq`
  عند: فحص تلقائي (إقلاع/مراقبة) وجد تغييرات، أو أي فحص عزل ملفات عبر البوابة.
- الواجهة تقارن `seq` وتُظهر toast + **إشعار متصفح** (إن سُمح؛ زر «تفعيل الإشعارات») + اهتزاز
  قصير على الجوال. لا شيء يُرسل لخدمة خارجية.
- شريط بلاغ أحمر في الصفحة عند وجود مشبوهات/بوابة.

### 10) ثيم جوثام + نشرة الشرطة + أضواء الحالة + Clean
- **ألوان** فحمية/كحلية + أصفر شريط تحقيق + شعار البادجة (من المستخدم) مدمج.
- **شريط أضواء** أعلى الصفحة يتبدل حسب الحالة: أزرق هادئ (سليم)، أحمر/أزرق متناوب ببطء عند
  الخطر (~0.55 هرتز، آمن من الوميض)، أزرق نابض أثناء الفحص، أحمر خافت عند OFF.
  يحترم `prefers-reduced-motion` (بلا حركة).
- **نشرة شرطة جوثام**: شريط يقلب رسائل كل 8 ثوانٍ؛ عند الخطر/التغيير يعرض البلاغات الحقيقية فقط
  (الفكاهة تتوقف)، وفي وقت السلم جُمل مثل «كل الفيروسات سيتم اعتقالها وإعدامها.» / «العدالة في
  جوثام لا تنام.» (عربي/إنجليزي).
- **ثيم Clean** بزر في الهيدر (`guard_theme` في localStorage، أو `?theme=clean|gotham` للاختبار):
  نفس الوظائف بألوان هادئة بدون أضواء/نشرة/أفق المدينة.
- أفق مدينة SVG خفيف في الأسفل (Gotham فقط)، شريط تحقيق متقطع تحت الهيدر.

## البناء والاختبار

```sh
cd projects/ps5-guard
make            # ps5-guard.elf (PS5_PAYLOAD_SDK، افتراضيًا /opt/ps5-payload-sdk)
make host       # build/guard-host (لينكس، نفس الكود مع -DHOST_BUILD)
make test       # اختبار شامل عبر HTTP + python3 (PASS — 56 checks)
```

`make` يدمج `web/index.html` (UI كاملة + الشعار base64) عبر `xxd -i -n GUARD_UI_HTML` في
`build/assets.c`، ويدمج `rules/known_good.txt`/`known_bad.txt` في `build/rules_seed.c` (بذرة أول
تشغيل فقط؛ لا تستبدل ملفات المستخدم).

### تحديث قائمة الموثوق (اختياري)

```sh
python3 scripts/fetch_trust_hashes.py          # GITHUB_TOKEN اختياري لرفع حد الـAPI
```

يجلب آخر 3 إصدارات لكل مشروع (ShadowMountPlus، nanoDNS، etaHEN، OnionHEN، kstuff-ng،
adblock-ps5، elfldr، ftpsrv) + إصداري الحارس v0.1.0/v0.2.0، يحسب SHA-256 لكل أصل (مع مطابقة
`digest` من الـAPI إن وُجد)، ويكتب `rules/known_good.txt`. أعد `make` لنقل البذرة الجديدة؛
الملف الموجود في مجلد البيانات لا يُستبدل تلقائيًا — انسخه يدويًا أو استخدم `POST /api/trust`.

### تشغيل الهوست يدويًا

```sh
./build/guard-host --data /tmp/guard-data --roots /tmp/homebrew,/tmp/payloads \
                   --config-paths "" --port 45920 --bind 127.0.0.1
# أو: GUARD_DATA=/tmp/guard-data GUARD_PORT=45920 ./build/guard-host --bind 127.0.0.1
KEY=$(sed -n 's/^api_key=//p' /tmp/guard-data/guard.ini)
curl -H "X-API-Key: $KEY" http://127.0.0.1:45920/api/status
```

خيارات CLI: `--data`, `--port`, `--bind`, `--roots`, `--config-paths`, `--no-autoscan`,
`--no-auth`, `--autoscan-delay-ms`, `--watch-interval`, `--help`.
بيئة: `GUARD_DATA`, `GUARD_PORT`, `GUARD_BIND`, `GUARD_ROOTS`, `GUARD_CONFIG_PATHS`,
`GUARD_NO_AUTOSCAN`, `GUARD_AUTH`, `GUARD_WATCH_INTERVAL`, `GUARD_SYSROOT`.
الأولوية: CLI > البيئة > `guard.ini` > الافتراضي. `GUARD_SYSROOT` يسبق مسارات `/data/...`
الخاصة بملفات الإعدادات وتدقيق الأوتولود فقط (لاختبار الهوست)، وليس جذور الفحص.

## التشغيل على الكونسول (FW 13.60)

1. أرسل `ps5-guard.elf` إلى elfldr على 9021 (أو WFM → Launch ELF، أو ضعه في pldmgr).
2. يُنشئ `/data/ps5guard/{guard.ini,api_key,rules/,quarantine/,baseline.json,report.json}`.
3. افتح `http://<IP-الكونسول>:5920/` — سيسأل مفتاح `api_key` من `guard.ini` (أو استخدم `?key=`).
4. شغّل «افحص الآن» ثم «تعيين كلقطة أساس». اعتمد البصمة على جوالك («اعتماد البصمة») لتستفيد من المرساة.

قياسات v0.1/v0.2 على الجهاز: أول فحص 9,419 ملف / 1.38 GB في 22.4 ث؛ إعادة الفحص بعد اللقطة
0 تغييرات (22.2 ث). v0.3 يضيف هاش ملفات الإعدادات (بضعة ملفات صغيرة) — الفحص الأول بعد الترقية
سيعرض الإعدادات كـ«جديدة» حتى تعيد تعيين اللقطة.

**قياس v0.3.0 على الجهاز (2026-12-24 23:02، بعد إرسال الـELF إلى 9021):** بدأ الفحص التلقائي
عند الإقلاع: **9,427 ملف (منها 8 ملفات إعدادات مكتشفة) / 3.05 GB في 41.3 ث** — الزمن زاد عن
22.4 ث لأن كل ملفات 128 MiB–1 GiB صارت تُهشَّر كاملًا (الأكبر يُهشَّر أطرافًا). التقرير
(6.1 KB، `version:0.3.0`): `added:8` (ملفات الإعدادات)، `changed:6` (ملفات كانت >128 MiB وبلا
هاش في لقطة v0.2)، `suspicious:10`، `gated:0`. الحارس اشتغل وكتب `api_key` في `guard.ini`
(صلاحية 0600). **ملاحظة:** المنفذ الذي اختاره كان 8082 لأن نسختي 0.1 و0.2 القديمتين ما زالتا
ماسكتين 8080/8081، و8082 غير ممرّر عبر ps5ts؛ للتحقق الكامل من الـAPI على الجهاز يلزم إغلاق
النسخ القديمة/إعادة تشغيل الكونسول ثم إرسال الـELF مرة أخرى.

**الوصول عبر Tailscale (`ps5ts`):** يمرّر فقط المنافذ في `forward` داخل
`/data/ps5_tailscale/ps5ts.conf` (عند الاختبار: 8080,8081,7860,9021,8084,8888)؛ إما تضيف
`5920` هناك وتعيد تشغيل ps5ts من الشبكة المحلية، أو تضبط `port=` في `guard.ini` على منفذ
ممرّر (مثل 8081) — وتتأكد ألا يكون مشغولًا بِنُسخ قديمة. لا تعِد تشغيل ps5ts عبر Tailscale.

**ملاحظات ترقية:** إذا كانت نسخة قديمة تعمل على منفذ البداية، v0.3 يمشي للمنفذ التالي
(8082) وهو **غير ممرّر** عبر ps5ts؛ أعد تشغيل الكونسول بعد إغلاق النسخ القديمة أو أعد ترتيب
المنافذ. أول فحص بعد الترقية: أعد تعيين اللقطة (بصمة اللقطة القديمة ستختلف عن الجديدة).

## الإعدادات: `guard.ini`

```ini
enabled=1
port=5920
roots=/data/homebrew,/data/OnionHEN/payloads,/data/etaHEN/payloads,/data/pldmgr/payloads
config_paths=/data/pldmgr/autoload.txt,/data/pldmgr/pldmgr_config.txt,/data/ps5_tailscale/ps5ts.conf,/data/shadowmount/config.ini,/data/shadowmount/manual.lst,/data/OnionHEN/config.ini,/data/etaHEN/config-multifw-experimental.ini,/data/nanodns/nanodns.ini
ports_expected=5920,5921,5922,7860,8080,8081,8084,8888,9021
watch=0
watch_interval=60
gate=0
auth=1
api_key=<auto-generated 32 hex>
enabled_time=<epoch>
```

- كل المفاتيح تُحفظ مع أي تعليقات/مفاتيح أخرى عند التعديل (كتابة ذرية). `api_key` يُولَّد مرة،
  والملف صلاحيته 0600.
- `roots`: مفصولة بفواصل؛ المسارات غير الموجودة تُتجاهل. `config_paths`: ملفات منفردة (لا مجلدات).
- `ports_expected`: ما تعتبره طبيعيًا في فحص المنافذ؛ منفذ الحارس نفسه يُعتبر متوقعًا دائمًا.
- `watch=1` و`gate=1` قابلان للتبديل من الواجهة والـAPI.

## واجهة API

المصادقة: كل المسارات التالية تحتاج `X-API-Key` أو `Authorization: Bearer` أو `?key=` أو كوكي
الجلسة — فيما عدا `/api/auth`, `/api/login`, `/api/logout`. بدونها: `401 unauthorized`.

| الطريقة | المسار | الاستجابة/ملاحظات |
|---|---|---|
| GET | `/` | واجهة الويب المدمجة (HTML) — عامة |
| GET | `/api/auth` | `{ok, version, auth_required, authenticated}` — عام |
| POST | `/api/login` | `{"key":"…"}` → 200 + `Set-Cookie: guard_session=…` أو 401 `invalid key` — عام |
| POST | `/api/logout` | 200 ومسح الكوكي — عام |
| GET | `/api/status` | الحالة: `{ok, version, enabled, enabled_time, scanning, has_baseline, baseline_time, baseline_epoch, baseline_files, baseline_sha256, can_baseline, last_scan:{…}, port, roots, autoscan:{…}, watch:{enabled,interval_s,last_check_epoch,last_result,last_changed,triggers}, gate:{enabled}, alert:{seq,epoch,kind,count}}` |
| GET | `/api/report` | آخر تقرير JSON (`404 no report yet` إن لم يوجد) |
| POST | `/api/scan` | `202 {ok,started}` أو `409 scan in progress` |
| POST | `/api/baseline` | `200 {ok, files, time, time_epoch, sha256}` أو `409 scan first` |
| POST | `/api/enabled` | `{"enabled":true\|false}` → `200 {ok,enabled,enabled_time,enabled_time_text}` |
| GET | `/api/autoload` | تدقيق الأوتولود: `{ok,time,meta:{autoload_enabled,autoload_delay},entries:[{source,id,path,status,files:[{name,size,sha256,elf,edges,flags}]}],summary:{entries,present,missing,files,unknown_elfs}}` |
| GET | `/api/rules` | `{ok, known_good, known_bad, local_good, local_bad, updated, updated_epoch, paths:{known_good,known_bad,local_good,local_bad}, files:{…}}` |
| POST | `/api/rules/reload` | يعيد القراءة ويرجع نفس شكل `/api/rules` |
| POST | `/api/trust` | `{"sha256":"…","verdict":"good"\|"bad","name":"…"}` → `{ok, added, verdict, sha256}`؛ 400 لِهاش غير صالح |
| GET | `/api/quarantine` | `{ok, count, items:[{id,path,name,size,sha256,reason,time,time_epoch}]}` |
| POST | `/api/quarantine` | `{"path":"…"}` → 200؛ يبدأ فحصًا (`409`/`400` للأخطاء) |
| POST | `/api/quarantine/restore` | `{"id":"…"}` → 200؛ `409 target already exists` إن وُجد الملف |
| POST | `/api/quarantine/delete` | `{"id":"…"}` → 200 |
| GET | `/api/ports` | `{ok,time,own_port,expected_ports,open:[{port,expected}],unexpected:[…],scanned}` |
| POST | `/api/watch` | `{"enabled":true\|false}` → `{ok,enabled}` (persist `watch=`) |
| POST | `/api/gate` | `{"enabled":true\|false}` → `{ok,enabled}` (persist `gate=`) |
| ? | `/api/*` غير معروف | `404 {ok:false,error}` |
| — | GET لمسارات POST | `405 {ok:false,error}` |

- كل الاستجابات `Connection: close` + `Cache-Control: no-store` + `X-Content-Type-Options: nosniff`.
- `HEAD` مدعوم (نفس الترويسات و`Content-Length` الحقيقي بلا جسم).
- أخطاء شائعة: `scan in progress` (409)، `scan first` (409)، `unauthorized` (401)،
  `path is outside the scan roots` (400)، `target already exists` (409)،
  `quarantine entry not found` (404)، `not a regular file` (400).

## الفحص والمقارنة

- يمشي على الجذور تعاوديًا (`opendir/readdir/lstat`)، لا يتبع الروابط الرمزية، يحسب SHA-256
  كاملًا ≤ 1 GiB و«هاش أطراف» لما فوقه، ثم يضيف ملفات الإعدادات (دون تكرار مسار موجود).
- يُرتَّب المسار ثم تُزال التكرارات؛ المقارنة بالمسار: `changed` إذا اختلف size/mtime/sha256.
- الوسوم: `elf` (سحر `0x7fELF` أو `.elf/.bin`)، `script` (`.sh/.py/.js`)، `autoload-path`
  (مسار يحتوي `/payloads/` أو `/autoload` أو `OnionHEN`/`etaHEN`/`pldmgr` أو `.auto_start`)،
  `config` (من `config_paths`)، `known-bad`، `known-good`.
- `suspicious` = من `added + changed` فقط، أي وسوم elf/script/autoload-path/config/known-bad.
  ترتيبه: known-bad ثم config ثم autoload-path ثم elf ثم script ثم المسار.
- حدود التقرير: القوائم تُقصّ عند 2000 (المشبوه 1000) مع `lists_truncated:true`؛ الأعداد كاملة.
- **لقطة الأساس:** `POST /api/baseline` يأخذ قائمة آخر فحص مكتمل في نفس تشغيل السيرفر ويكتب
  `baseline.json` (`{time, time_epoch, files:[{path,size,mtime,sha256,big,edges,cfg,elf}]}`).
  بعد إعادة التشغيل لا يمكن إنشاء لقطة قبل فحص جديد (`409 scan first`).

## واجهة الويب

- عربية RTL / إنجليزية LTR (`?lang=ar|en`، ثم `guard_lang`، ثم `navigator.language`).
- ثيم Gotham افتراضي + Clean (زر في الهيدر؛ `guard_theme`).
- أقسام: نشرة الشرطة، بلاغ/تحذير المرساة، مفتاح الحماية ON/OFF، أزرار الفحص واللقطة،
  تقدّم الفحص، بطاقتا اللقطة (مع البصمة والمرساة) وآخر فحص، عدّادات، تلميح/ملاحظة،
  الملفات المشبوهة (مع أزرار «موثوق»/«عزل»)، العزل، الأوتولود، قوائم التغييرات (جديد/معدّل/
  محذوف) + «ملفات الإعدادات»، قواعد الثقة (موثوق/خبيث/محلي + إعادة تحميل)، وبطاقة «الحماية
  المتقدمة» (watch، gate، إشعارات المتصفح، فحص المنافذ، خروج).
- استطلاع: كل 2 ثانية أثناء الفحص، وكل 10 ثوانٍ خمول، و3 ثوانٍ عند انقطاع الاتصال.
- شاشة الدخول تظهر تلقائيًا عند 401 أو عند عدم وجود جلسة؛ تحفظ الجلسة عبر إعادة تحميل الصفحة.
- بدون أي موارد خارجية (لا خطوط ولا صور من الإنترنت): الشعار PNG base64، الأيقونات SVG/emoji.

### لقطات v0.3 (`docs/screenshots/`)

- `ar-desktop-full.png`, `en-desktop-full.png` — الصفحة كاملة (عربي/إنجليزي، ثيم Gotham).
- `ar-desktop-1280x900.png`, `en-desktop-1280x900.png` — أعلى الصفحة 1280×900.
- `ar-clean-full.png` — ثيم Clean.
- `ar-anchor-warning.png` — تحذير اختلاف المرساة.
- `ar-login.png` — شاشة الدخول.
- `ar-mobile-390x844.png`, `en-mobile-390x844.png`, `ar-mobile-full.png`, `en-mobile-full.png` — الجوال.
- `docs/logo.png` — الشعار (512×512، شفاف).
- `docs/gotham-scene.svg` — مصدر رسم مدينة جوثام (v0.3.1، مستخدم في الـHero والخلفية).

## الاختبار (`make test`)

`tests/host-test.sh` يشغّل `build/guard-host` على `127.0.0.1:17xxx` مع بيانات وفيكستشرات
مؤقتة، ويتحقق عبر `curl` + `python3` من 56 فحصًا:

1. **المصادقة:** تولّد `api_key` بطول 32؛ `/api/auth` عام؛ `/api/status` بدون مفتاح 401؛
   تسجيل دخول خاطئ 401؛ صحيح يضع `Set-Cookie` (`HttpOnly`, `SameSite=Strict`)؛ الكوكي
   و`?key=` يعملان؛ `/api/auth` بالكوكي `authenticated=true`.
2. الحالة الأولية (الإصدار، الجذر/المنفذ، watch/gate/alert/baseline_sha256 فارغة).
3. 409 قبل الفحص، 400 لجسم `/api/enabled` غير صالح.
4. الفحص الأول: 5 ملفات (3 جذور + 2 إعدادات)، لا لقطة؛ التقرير: added=5، suspicious=4،
   وسوم `config` لملفَي الإعدادات، هاش a.txt/fake.elf يطابق hashlib، وترتيب المسارات.
5. اللقطة: files=5، `sha256` = SHA-256(baseline.json)، حقول cfg/edges.
6. تبديل enabled مع حفظ التعليقات/المفاتيح في guard.ini.
7. تدقيق الأوتولود من فيكستشر `GUARD_SYSROOT` (pldmgr موجود/مفقود، OnionHEN
   `x.elf.auto_start`، etaHEN daemons، الملخص).
8. بذرة القواعد (24 known-good، 0 bad، local=0) ثم تعديل + إعادة تحميل.
9. تغيير ملفات + إعداد (`pldmgr_config.txt`) + قواعد → فحص ثانٍ: added=1 changed=2 removed=1
   suspicious=3 (new.elf المعروف خبيثًا أولًا، ثم الإعداد، ثم fake.elf)، prev صحيح.
10. `POST /api/trust` (كتابة local_good، منع التكرار، رفض الهاش غير الصالح) → `/api/rules`.
11. 404/405 وHEAD للواجهة (content-length) + وجود نصوص عربي/إنجليزي، الشعار data URI،
    Gotham/Clean/login/anchor/watch/gate/ports، `prefers-reduced-motion`.
12. العزل: نقل `new.elf` + التحقق من meta/البايتات المطابقة، استرجاع، حذف، رفض `/etc/passwd`.
13. البوابة: لقطة ثم gate=1 ثم ELF جديد → يُعزل، التقرير نظيف + `gated[]`، سبب `gate`، تنبيه.
14. فحص المنافذ: منفذ الحارس نفسه مفتوح ومتوقع، scanned>40.
15. fallback المنفذ (MAIN مشغول → +1).
16. إعادة لقطة + فحص تلقائي عند الإقلاع نظيف؛ ثم enabled=0: لا فحص تلقائي واليدوي يعمل.
17. ملف sparse >1 GiB: `big+edges`، هاش = SHA-256(16MiB+16MiB)، قراءة ~32 MiB.
18. watch: تفعيل (interval=1) → تغيير ملف → فحص تلقائي + تنبيه؛ ثم إيقاف.

## نموذج الأمان والقيود (v0.3)

- **ما يحمي منه:** مستخدم/سكربت على الشبكة المحلية أو Tailscale يعبث بالـAPI (الآن يحتاج مفتاحًا
  128-بت أو كوكي جلسة)؛ تعديل/استبدال ملفات الهومبري والإعدادات بين الفحوصات؛ بيلود جديد
  غير موثوق في مسارات الأوتولود (عزل/بوابة)؛ استبدال `baseline.json` (مرساة خارجية على جهاز آخر
  ببصمة SHA-256)؛ ملفات ضخمة بلا بصمة (هاش أطراف)؛ منافذ غير متوقعة (فحص محلي).
- **ما لا يحمي منه (بصراحة):** أي payload محلي يعمل بـroot على الكونسول يستطيع قراءة
  `guard.ini` (فيه `api_key`)، تعطيل العملية، تعديل ملفاتها أو ملف `baseline.json`. المرساة
  الرقمية تكشف التلاعب لكنها لا تمنعه؛ وليس هنا كيرنل/هوكات. البوابة ليست «قبل التشغيل» إلا
  إذا شُغّل الحارس أولًا في `autoload.txt`. الإشعارات تعمل فقط وهذه الصفحة مفتوحة في المتصفح.
- **الواجهة HTML عامة** (فيها نصوص فقط) — كل بيانات الحالة/الـAPI محمية.
- **بدون TLS:** المفتاح/الكوكي يمران بنص واضح على الشبكة المحلية/Tailscale — لا تفتح المنفذ
  للإنترنت؛ Tailscale يشفر النفق.
- **mtime بدقة الثواني**؛ التغيير داخل نفس الثانية يُكتشف بالهاش عندما يُعاد الفحص.
- **لا استدعاءات خارجية** ولا تحديث ذاتي من GitHub؛ تحديث القوائم يدوي (سكربت + rebase/trust).
- **قيود البوابة:** تعزل الجديد/المتغيّر فقط مع وجود لقطة؛ لا تعزل known-good ولا ملفات ليست
  ELF/سكربت؛ لا تعمل على ملفات خارج مسارات الأوتولود.
- **آخر تحديث:** 2026-12-24.
