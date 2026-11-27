# موقع تحديث الأحمدي: طريقة النشر على حساباتك

الموقع بيخلّيك ترفع نسخة APK جديدة من صفحة الأدمن، والتطبيق بيسأل `/api/version` وبيجبر المستخدم على التحديث. كله على خطط مجانية.

## اللي محتاجه
حساب GitHub وحساب Supabase وحساب Vercel (ادخل بيهم كلهم بحساب GitHub بتاعك).

## الخطوات

### 1) GitHub
1. اعمل ريبو عام (Public) اسمه `ahmadi-releases` (ده بس بيخزّن ملفات الـ APK كـ Releases). ضيف فيه ملف README بأي كلام عشان ما يبقاش فاضي.
2. ارفع محتوى المجلد ده كله لريبو تاني اسمه `ahmadi-updates` (ممكن يكون Private).
3. اعمل توكن: GitHub > Settings > Developer settings > Fine-grained tokens > Generate.
   - Repository access: Only select repositories، واختار `ahmadi-releases` بس.
   - Permissions: Contents = Read and write.
   - Expiration: No expiration. انسخ التوكن (هيظهر مرة واحدة).

### 2) Supabase
1. اعمل مشروع جديد (Free).
2. SQL Editor: الصق محتوى `schema.sql` وشغّله. ده بيعمل جدول `releases` وبوكت خاص اسمه `chunks`.
3. Project Settings > API Keys: انسخ الـ Project URL والـ Secret key (اللي بيبدأ بـ `sb_secret_`). المفتاح ده سرّي، متحطوش في الكود.

### 3) Vercel
1. Add New > Project > اختار ريبو `ahmadi-updates` (ثبّت تطبيق Vercel على GitHub لو طلب).
2. قبل Deploy افتح Environment Variables وضيف:
   - `SUPABASE_URL` = الـ Project URL
   - `SUPABASE_SERVICE_KEY` = الـ Secret key
   - `GITHUB_TOKEN` = التوكن من خطوة 1
   - `GITHUB_REPO` = `اسم-حسابك/ahmadi-releases`
   - (اختياري) `KNOWN_SIGNERS` = بصمة SHA-256 لشهادة توقيع الأحمدي (hex بدون نقطتين)
   - `SESSION_SECRET` = أي نص عشوائي طويل (٣٢ حرف أو أكتر)
3. اضغط Deploy.

### 4) أول مرة
1. افتح `https://اسم-مشروعك.vercel.app/admin.html`. أول مرة هيطلب منك تعيّن كلمة سر (٨ حروف أو أكتر) وتكتبها مرتين. اعملها بنفسك فورًا، لأن أول واحد يفتح الصفحة هو اللي يعيّنها.
2. ارفع الـ APK. الصفحة بتقرا رقم الإصدار من الملف تلقائي (لازم يكون أكبر من آخر إصدار، ولازم يكون التطبيق `my.ahmed.quran2.ratel`).
3. في التطبيق غيّر رابط الموقع لرابط Vercel الجديد وابنيه من جديد.

## ملاحظات
- أبعد حجم لجزء الرفع ٤ ميجا (حد Vercel). الملفات الكبيرة بتتجمّع على السيرفر في أقل من ٦٠ ثانية. لو الـ APK بقى كبير جدًا والنشر فشل، قولّي.
- كلمة سر الأدمن متخزنة مشفّرة (scrypt) في Supabase جوه `chunks/_owner/pw.json`. لو نسيتها، امسح الملف ده من Storage وافتح الصفحة تاني تعيّن كلمة جديدة.
- عشان تغيّر الحساب بعد كده: حدّث المتغيرات في Vercel وأعد النشر.
