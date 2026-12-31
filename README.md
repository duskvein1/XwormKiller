<h1 align="center">
  <img src="docs/header.svg" width="100%" alt="XwormKiller | النسخة العربية من Po7 | Windows 10 و11 بمعمارية x64">
</h1>

<p align="center" dir="rtl">
  <strong>افحص جهازك بحثًا عن آثار XWorm وأحصنة طروادة للتحكم عن بُعد.</strong><br>
  اعرف سبب الاشتباه بالعربية، وتتبع اتصالات البرنامج قبل أن تقرر عزله أو حظره.
</p>

<p align="center" dir="rtl">
  <a href="https://github.com/duskvein1/XwormKiller/releases/download/v5.0.0-ar.1/XwormKiller.exe"><img src="docs/download-ar.svg" width="218" alt="تنزيل XwormKiller.exe لنظام Windows x64"></a>
  &nbsp;
  <a href="https://github.com/duskvein1/XwormKiller/releases/download/v5.0.0-ar.1/SHA256SUMS.txt"><img src="docs/checksum.svg" width="124" alt="تنزيل بصمة SHA-256"></a>
</p>

<p align="center" dir="rtl">
  <a href="https://github.com/duskvein1/XwormKiller/releases/tag/v5.0.0-ar.1">الإصدار 5.0.0</a> &nbsp; · &nbsp;
  <a href="docs/guide-ar.md">دليل الاستخدام</a> &nbsp; · &nbsp;
  <a href="https://github.com/duskvein1/XwormKiller/issues/new/choose">بلاغ أو إنذار خاطئ</a> &nbsp; · &nbsp;
  <a href="README.en.md">English</a>
</p>

<div dir="rtl">

## أول فحص

1. **تحقّق من التنزيل.** ملف التشغيل غير موقّع رقميًا. احفظه مع ملف البصمة في مجلد واحد، ثم افتح PowerShell في المجلد ونفّذ الأمر التالي. إذا اختلفت النتيجة عن القيمة في `SHA256SUMS.txt`، فلا تشغّل الملف.

   ```powershell
   Get-FileHash .\XwormKiller.exe -Algorithm SHA256
   ```

2. **ابدأ بفحص سريع.** شغّل `XwormKiller.exe` بصلاحيات المسؤول على Windows 10 أو 11 بنظام x64. بيئة ‎.NET 8 مضمّنة. اختر **فحص سريع** لمراجعة عمليات الجهاز واتصالاته وعناصر بدء التشغيل.
3. **راجع الأدلة.** افتح النتيجة واقرأ الأسباب وتحقّق من مسار الملف. يمكنك استعادة الملفات من **الحجر**. خيار **معالجة** قد يحذف ملفات نهائيًا أو يوقف عمليات بعد تأكيدك.

</div>

<p align="center">
  <img src="docs/xwormkiller-ar.png" width="100%" alt="واجهة XwormKiller 5.0.0 بالعربية وفيها ملف تجريبي بانتظار قرار المستخدم">
  <br>
  <sub dir="rtl">واجهة الإصدار 5.0.0 أثناء الاختبار. استخدمنا ملفًا سليمًا ودرجة اشتباه تجريبية لعرض حالة «بانتظار قرار».</sub>
</p>

<div dir="rtl">

## اختر ما تريد فحصه

| المهمة | من داخل البرنامج |
| --- | --- |
| **فحص الملفات** | يضيف **فحص كامل** تحليل الملفات إلى فحص النظام. اختر [فحص عميق](docs/guide-ar.md#الفحص-العميق) لتحديد الأقراص وفحص الأرشيفات وحفظ التقدم واستئنافه. |
| **متابعة الاتصالات** | يعرض تبويب [السيرفرات](docs/guide-ar.md#السيرفرات-والحظر) اتصالات TCP والبرامج المسؤولة عنها. حدّد اتصالًا لحظر عنوان IP أو البرنامج، أو افتح **الحظر** لاختيار منفذ أو نطاق منافذ ومدة الحظر. |
| **الحماية كل ساعة** | فعّل [التشغيل المستمر](docs/guide-ar.md#التشغيل-المستمر) من **الحماية ← 24/7**. تفحص الخدمة مجلدات محددة كل ساعة، وتشغّل أيقونة الحماية فحصًا سريعًا كل ساعة بعد تسجيل الدخول. |
| **مراجعة النشاط** | من [مركز الحماية](docs/guide-ar.md#مركز-الحماية) راجع شجرة العمليات، وأحداث Defender، وفحص USB التلقائي، وسجل استخدام الكاميرا والمايك عند توفره في Windows. |
| **متابعة التنظيف** | قارن آخر فحصين من النوع نفسه، ثم أجرِ **فحصًا كاملًا بعد التنظيف** لمراجعة أي مؤشرات عادت أو ملفات ظهرت في مسارات سبق علاجها. |

### ثمانية مصادر للفحص

تعمل قواعد **YARA-X** المدمجة محليًا. يمكنك استيراد قوائم **Po7** و**NIST NSRL**، وتحديث مؤشرات **MalwareBazaar** و**ThreatFox** و**URLhaus**، أو تفعيل **ClamAV** بعد تثبيته. يرسل استعلام **VirusTotal** بصمة الملف ومفتاحك بعد موافقتك، ويبقى محتوى الملف على جهازك.

[إعداد المصادر والتحديثات](docs/guide-ar.md#مصادر-الفحص) · [تحديث قواعد YARA وفحص السمعة](docs/guide-ar.md#قواعد-yara-والسمعة)

## نتائج اختبار الإصدار 5.0.0

رصد محرك الفحص العميق **المؤشرات التجريبية الثمانية** في كل جولة من عشر جولات. ولم يصدر أي إنذار عند فحص **1,000 ملف سليم** في العينة. استخدمنا ملفات اختبار آمنة، لذلك لا تقيس النتيجة نسبة اكتشاف البرمجيات الخبيثة الحقيقية.

<details>
<summary><strong>مدة الفحص واستهلاك الذاكرة والمعالج</strong></summary>

أجرينا القياسات على Windows Server 2025 في GitHub Actions. سجّلنا أعلى استهلاك للذاكرة أثناء ثلاث جولات لكل نوع من الفحصين التاليين.

| نوع الفحص | مدة الجولة بالثواني | أعلى ذاكرة مرصودة |
| --- | ---: | ---: |
| سريع | <span dir="ltr">6.46–10.33</span> | 516 MiB |
| كامل | <span dir="ltr">13.79–23.39</span> | 602 MiB |

- شغّلنا محرك **الفحص العميق** وحده على عينة تضم 1,010 ملفات بحجم 317 MiB تقريبًا، منها حالتان لاختبار حدود التحليل. سجّل المحرك تغطية جزئية لثلاثة ملفات. عند ضبط جهد المعالج على 50٪، بلغ متوسط وقت الفحص 9.23 ثوانٍ في جولتين.
- خلال الدقيقة التالية للفحص السريع التلقائي، استهلك تطبيق **الحماية في الخلفية** في المتوسط 551 MiB من الذاكرة و0.16٪ من المعالج. تختلف الأرقام حسب الجهاز والملفات، ولم يمتد القياس إلى 24 ساعة.

[قياس الفحص](https://github.com/duskvein1/XwormKiller/actions/runs/52924128874) · [قياس بدء التشغيل](https://github.com/duskvein1/XwormKiller/actions/runs/52925058839) · [اختبارات Windows](https://github.com/duskvein1/XwormKiller/actions/runs/52874441379)

</details>

## المصدر والحقوق

تعديلات النسخة العربية © 2026 **[Po7](https://github.com/duskvein1)**. تعتمد على مشروع [Manyl123](https://github.com/Manyl123/XwormKiller/tree/aa0f56d431ef3a83befaefefa6eaf4cb643308d2) وتضم وظائف مستمدة من [slenderhold / XeoTeam](https://github.com/slenderhold/XwormKiller/tree/63a822a9ca0f4841bfdc6bd360d5578e561a303e). تتوفر نصوص التراخيص داخل التطبيق من **المساعدة ← التراخيص**.

[البناء والاختبار](docs/guide-ar.md#للمطورين) · [ترخيص MIT](LICENSE) · [تراخيص المكونات](licenses/)

</div>

---

<p align="center" dir="ltr">
  <a href="https://github.com/duskvein1/XwormKiller">#XwormKiller</a> &nbsp;
  <a href="https://github.com/duskvein1">#Po7</a> &nbsp;
  <a href="https://github.com/topics/windows-security">#WindowsSecurity</a> &nbsp;
  <a href="https://github.com/topics/malware-detection">#MalwareDetection</a> &nbsp;
  <a href="https://github.com/topics/yara-x">#YARAX</a> &nbsp;
  <a href="https://github.com/topics/virustotal">#VirusTotal</a>
</p>
<p align="center" dir="rtl">
  <a href="https://github.com/topics/cybersecurity">#الأمن_السيبراني</a> &nbsp;
  <a href="https://github.com/topics/endpoint-security">#حماية_الأجهزة</a> &nbsp;
  <a href="https://github.com/topics/malware-analysis">#تحليل_البرمجيات_الخبيثة</a>
</p>
