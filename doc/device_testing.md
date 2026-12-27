# خطة التجربة على أجهزة حقيقية وTestFlight

الهدف نجاوب على سؤالين قبل ما أي تطبيق يمنع مستخدم بسبب النتايج:

1. هل فيه إنذار غلط على جهاز سليم؟ **ده الأهم.**
2. هل الفحوصات بتكشف فعلًا على جهاز مخترق؟

الترتيب: التجهيز، ثم الأجهزة السليمة، ثم TestFlight وGoogle Play، ثم الأجهزة المخترقة.
لو ظهر إنذار غلط في أي مرحلة، سجّله وما تكمّلش للنشر قبل ما يتحل.

## 1. الأجهزة

| الجهاز | ليه | ضروري؟ |
|---|---|---|
| آيفون سليم، iOS 18 أو أحدث | الـ `code:` ما اتجربش على آيفون خالص | أيوه |
| آيفون تاني بإصدار iOS مختلف، والأفضل واحد منهم على آخر إصدار | كود النظام بيختلف بين الإصدارات | أيوه |
| Pixel سليم | أندرويد من غير تعديلات الشركات | أيوه |
| Samsung وXiaomi سليمين | تعديلات الشركات أكتر سبب للإنذار الغلط | أيوه |
| أندرويد 11 أو 12 | أقدم إصدارات مدعومة | يفضل |
| Mac بمعالج Apple | تصليح `root` على Mac اتجرب بـ tests بس | لو تطبيقك متاح على Mac |
| أندرويد عليه root (Magisk أو KernelSU) | تجربة الكشف | يفضل |
| آيفون عليه jailbreak أو TrollStore | تجربة الكشف | لو متاح |

ما تعملش root أو jailbreak لموبايلك الأساسي. فتح الـ bootloader بيمسح كل بيانات الجهاز، وممكن
يوقف تطبيقات البنوك.

## 2. التجهيز

استخدم تطبيقك نفسه لو ينفع، لأن الـ SDKs اللي فيه ممكن هي اللي تعمل إنذار غلط. لو هتستخدم
تطبيق المثال (`example`)، فيه حاجات ناقصة هتأثر على النتايج:

| الناقص في المثال | اللي هيظهر من غيره | المطلوب |
|---|---|---|
| الـ hash بتاع شهادة أندرويد | `appIntegrity: unknown` بتفصيلة `notConfigured` | ابعته وقت البناء، زي ما تحت |
| صلاحية الموقع | `locationSpoofing: unknown` بتفصيلة `noPermission` | جرّب الفحص ده من تطبيقك |
| توقيع release على أندرويد | Google Play هترفض الملف | ضيف مفتاح الرفع بتاعك |

المثال بيشغّل كل الفحوصات، حتى اللي مش في `standard`، وبيعيد الفحوصات المتغيرة كل 10 ثواني.

كل البناء release ومتشفّر الأسماء. نسخة debug هتظهر `debugger` و`obfuscationIssues` دايمًا.

```bash
cd example && flutter build apk --release --obfuscate --split-debug-info=build/symbols --build-name=1.0.0 --build-number=1
```

عشان `appIntegrity` يشتغل على أندرويد، ضيف على أمر البناء
`--dart-define=ANDROID_CERT_HASHES=<hash>`. لأكتر من hash، افصل بينهم بفاصلة من غير مسافات.
الـ hash بتاع مفتاح الـ debug على جهازك، وهو اللي بيوقّع المثال دلوقتي:

```bash
keytool -exportcert -alias androiddebugkey -keystore ~/.android/debug.keystore -storepass android | openssl dgst -sha256 -binary | base64
```

لنسخة Google Play، استخدم الـ hash بتاع Play App Signing من Play Console، زي ما في [getting_started.md](getting_started.md#where-to-find-the-values).

على iOS، الـ bundle ID والـ Team ID مكتوبين في `example/lib/main.dart` زي مشروع Xcode. لو غيّرت
الـ team، ضيف `--dart-define=IOS_TEAM_ID=<team>`. ولو غيّرت الـ bundle ID أو اسم الـ package، غيّره
هناك كمان، وإلا هيظهر `appIntegrity: detected`.

ثبّته على الموبايل المتوصّل:

```bash
adb install -r example/build/app/outputs/flutter-apk/app-release.apk
```

بعد التثبيت، افصل الكابل وافتح التطبيق من الأيقونة.

## 3. الأجهزة السليمة

على كل جهاز:

1. افتح التطبيق واستنى 30 ثانية، وصوّر الشاشة.
2. اقفل التطبيق خالص وافتحه، **5 مرات**. مشاكل الذاكرة ممكن تظهر مرة وتختفي مرة.
3. ابعته للخلفية دقيقة وارجع، واضغط `Check now`.
4. سيبه مفتوح 10 دقايق واستخدمه، وراقب لو أي نتيجة اتغيرت.
5. أعد تشغيل الموبايل وكرر الخطوة 1.
6. كرر الخطوة 1 بعد أي تحديث للنظام أو لـ Google Play services.

### النتيجة المتوقعة

| الفحص | أندرويد (`adb install`) | iOS (TestFlight) |
|---|---|---|
| `root` | `notDetected` | `notDetected` |
| `hooks` | `notDetected` | `notDetected` |
| `debugger` | `notDetected` | `notDetected` |
| `emulator` | `notDetected` | `notDetected` |
| `secureHardwareMissing` | `notDetected` | `notDetected` |
| `bootloader` | `notDetected`، ومحتاج نت | `unknown` |
| `appIntegrity` | `notDetected` لو بعت الـ hash | `notDetected` |
| `unofficialStore` | `detected`، طبيعي لأنه مش من المتجر | `notDetected` |
| `adb` | `detected` لو USB debugging مفتوح | `unknown` |
| `obfuscationIssues` | `notDetected` | `notDetected` |
| `automation` و`multiInstance` | `notDetected` | `unknown` |
| `timeSpoofing` | `notDetected`، أو `unknown` قبل أندرويد 13 | `unknown` من غير `trustedTime` |
| `outdatedSystem` | `detected` تحت أندرويد 14، لأن المثال حدّه 34 | `detected` تحت 18.7 |
| `trafficInterception` | `notDetected` | `notDetected` |
| `untrustedKeyboard` | `notDetected` | `unknown` |
| `insecureSettings` | `detected` بتفصيلة `backup`، لأن المثال ما قفلش النسخ الاحتياطي | `notDetected` |

على أندرويد 17، `adb` بيرجع `unknown` بدل `notDetected`.

**إنذار غلط يوقف النشر:** أي `detected` في `root` أو `hooks` أو `debugger` أو `emulator` أو
`appIntegrity` على جهاز سليم.

## 4. TestFlight

دي أهم تجربة، لأن الـ Simulator ما بيشغّلش الكود بنفس طريقة التوقيع والتشفير.

1. في [App Store Connect](https://appstoreconnect.apple.com)، اعمل تطبيق جديد بنفس الـ bundle ID.
   لو Apple رفضت `com.appsecurity.appSecurityHandlerExample`، غيّره في Xcode لواحد بتاعك.
2. ابني الملف:

   ```bash
   cd example && flutter build ipa --release --obfuscate --split-debug-info=build/symbols --build-name=1.0.0 --build-number=1
   ```

3. ارفع `example/build/ios/ipa/*.ipa` بتطبيق Transporter من Apple. زوّد `build-number` في كل رفع.
4. جاوب على سؤال التشفير في App Store Connect، وضيف نفسك في Internal Testing.
5. نزّله من TestFlight على كل آيفون، وكرر خطوات الجزء 3.
6. على Mac بمعالج Apple، نزّل نفس النسخة من TestFlight. المتوقع: `root: unknown` بتفصيلة `mac`،
   و`hooks: notDetected`.

ركّز على `hooks`:

| التفصيلة | معناها | تعمل إيه |
|---|---|---|
| مفيش، و`notDetected` | الفحص شغال صح | كمّل |
| `code:` وبعدها اسم التطبيق أو `Flutter` أو `App` | الفحص اتلخبط من تشفير Apple | وقّف النشر وابعت التفصيلة |
| `code:` وبعدها مكتبة نظام | إصدار iOS ده مختلف، أو SDK عندك بيعدّل الكود | جرّب المثال من غير الـ SDKs، وقارن |
| `table:` أو `method:` | دالة بتوصّل لكود تاني، غالبًا SDK | نفس المقارنة |
| `hidden:` | مكتبة مش ظاهرة في قايمة النظام | سجّل الاسم وإصدار iOS |
| `unknown` | الفحص ما قدرش يقرا الذاكرة | سجّل إصدار iOS والجهاز |

للمقارنة، شغّل التطبيق من Xcode مرة: المتوقع `debugger: detected`، و`unofficialStore: detected`
بتفصيلة `provisioningProfile`. ممكن كمان يظهر `code:` لو فيه breakpoints، وده طبيعي.

**TestFlight مش بديل كامل عن App Store.** ما اتأكدناش إن Apple بتشفّر النسختين بنفس الطريقة، فأول
إصدار على App Store يسجّل النتايج بس، من غير ما يمنع حد.

## 5. Google Play

1. ابني الملف:

   ```bash
   cd example && flutter build appbundle --release --obfuscate --split-debug-info=build/symbols --build-name=1.0.0 --build-number=1
   ```

2. ارفعه على Internal testing في Play Console، ونزّله من Google Play على موبايل سليم.
3. المتوقع: `unofficialStore: notDetected`. ولو بنيت بالـ hash بتاع **Play App
   Signing** (مش مفتاح الرفع)، `appIntegrity: notDetected`.
4. لو ظهر `certificate:` أو `apk:` في `appIntegrity`، غالبًا الـ hash غلط. راجع [getting_started.md](getting_started.md#where-to-find-the-values).

## 6. تغييرات يعملها أي مستخدم

اعملها والتطبيق في الخلفية، وارجع له. النتيجة المفروض تتغير لوحدها.

| اعمل | المتوقع | بعد ما ترجّعه |
|---|---|---|
| شغّل VPN | `vpn: detected` | `notDetected` |
| افتح USB debugging (أندرويد) | `adb: detected` | `notDetected`، أو `unknown` على أندرويد 17 |
| اتصل بشبكة Wi-Fi من غير باسورد (أندرويد 12+) | `unsecureWifi: detected` بتفصيلة `open` | `notDetected` |
| قدّم الساعة 10 دقايق (أندرويد 13+) | `timeSpoofing: detected` | `notDetected` |
| حط proxy يدوي في إعدادات الـ Wi-Fi | `trafficInterception: detected` بتفصيلة `proxy:` | `notDetected` |
| ثبّت شهادة CA، زي بتاعة Charles (أندرويد) | `trafficInterception: detected` بتفصيلة `certificate:` | `notDetected` |
| اختار كيبورد متثبّت من ملف APK (أندرويد) | `untrustedKeyboard: detected` باسم التطبيق | `notDetected` |
| شغّل `Block other keyboards` واكتب بكيبورد من App Store (iOS) | كيبورد النظام يظهر بداله | الكيبورد يرجع |
| شغّل fake GPS (تطبيق معاه صلاحية الموقع) | `locationSpoofing: detected` | بيفضل `detected` لحد ما ييجي موقع حقيقي |
| خد screenshot | `Taken` بيزيد واحد | – |
| سجّل الشاشة (أندرويد 15+ أو iOS) | `screenRecording: detected` | `notDetected` |
| امسح التطبيق ونزّله تاني (iOS) | `deviceIdChanged: detected` | لحد `trustCurrentDevice` |

## 7. الأجهزة المخترقة

على أجهزة اختبار ملكك بس، ونزّل الأدوات من صفحاتها الرسمية. جرّب كل حالة لوحدها، وارجع لحالة
سليمة بين كل تجربة والتانية.

| الحالة | المتوقع |
|---|---|
| bootloader مفتوح من غير root | `bootloader: detected` بتفصيلة `unlocked` |
| Magisk بإعداداته العادية | `root: detected` |
| Magisk مخفي (اسم متغيّر وDenyList) | ممكن يعدّي من `root`. المهم `bootloader` يفضل `detected` |
| KernelSU أو APatch | لو تطبيق الإدارة متخفي، ممكن يعدّي من `root` |
| Frida متوصّلة بالتطبيق على أندرويد | `hooks: detected` |
| LSPosed مفعّل على التطبيق | `hooks: detected` |
| [Bypass Root Check Pro](https://github.com/Xposed-Modules-Repo/com.gauravssnl.bypassrootcheck.pro) مفعّل على التطبيق | `hooks: detected` بتفاصيل `method:` و`code:libc.so` |
| نسخة متوقّعة بمفتاح تاني | `appIntegrity: detected` |
| آيفون عليه jailbreak | `root: detected`، ولو الـ tweaks شغالة في التطبيق `hooks: detected` |
| تثبيت بـ TrollStore | `unofficialStore: detected` بتفصيلة `trollStore` |

Bypass Root Check Pro محددة في إعداداتها لتطبيق واحد: `com.kimchangyoun.rootbeerFresh.sample`. لو
LSPosed ما سمحش تختار تطبيقك، ابني نسخة تجربة من المثال بالـ `applicationId` ده، وما تنشرهاش.
الأداة قديمة (Xposed API 100، فبراير 2024)، فإصدارات LSPosed الجديدة (2.2.x) **بتفشل تحمّلها**
(`failed to load module`). استخدم إصدار من عصرها زي JingMatrix LSPosed v1.10.1 zygisk.

`notDetected` هنا معناها ثغرة لازم تتسجل، مش إن التجربة فشلت. الأدوات اللي بتخفي نفسها محتاجة
[التحقق من السيرفر](server_verification.md).

### نتيجة مؤكّدة (emulator أندرويد 14 + Magisk + Zygisk)

اتجرّبت Bypass Root Check Pro الحقيقية، متحقونة فعلاً في التطبيق عن طريق LSPosed v1.10.1
(الـ log أكّد: "All root detection bypassed"). تطبيقنا طلّع:

- **`hooks: detected`** — `[method:File.exists, method:SystemProperties.get,
  method:ApplicationPackageManager.getPackageInfo, method:Runtime.exec, code:libart.so,
  code:libc.so, code:linker64]`. يعني كشف الأربع دوال المعدّلة والتلاعب في الـ native.
- **`root: detected`** — رغم إن الأداة كانت بتخبّي الـ root بنشاط، الفحص فضل شايفه عن طريق
  syscalls والـ mount مباشرة (`/system_ext/bin/su`, `/debug_ramdisk/.magisk`, `mount`). الفرق
  الوحيد إن دليل `app:` اختفى لأن الأداة خبّت تطبيق Magisk من `getPackageInfo`.

ده على emulator، فلسه محتاج تأكيد على جهاز حقيقي. التجربة ما غيّرتش أي فحص.

## 8. تسجيل النتايج

سطر لكل تجربة، ومعاه صورة الشاشة. انقل التفاصيل بالحرف، لأنها هي اللي بتحدد المشكلة.

| التاريخ | الجهاز | النظام | مصدر التثبيت | الحالة | الفحص | النتيجة | التفاصيل | متوقعة؟ |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | |

## 9. إمتى نقول إنها جاهزة

- [ ] مفيش إنذار يوقف النشر على كل الأجهزة السليمة، في كل مرات الفتح.
- [ ] `hooks: notDetected` من TestFlight على آيفونين بإصدارين مختلفين.
- [ ] `appIntegrity` و`unofficialStore` صح من TestFlight وGoogle Play.
- [ ] Magisk العادي وFrida اتكشفوا.
- [ ] كل `unknown` ليه سبب معروف.
- [ ] نسخة App Store الأولى سجّلت النتايج أسبوعين من غير منع، والـ `detected` فيها اتراجعت.

بعد كده ابدأ المنع تدريجيًا، وبدليلين مع بعض أو بالتحقق من السيرفر، مش بفحص واحد.
