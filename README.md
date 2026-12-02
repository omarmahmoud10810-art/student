# جدول حصص الطلاب — سيرفر + واجهة (تسجيل ودخول من أي جهاز)

Node.js + Express + Postgres. الحسابات والحصص محفوظة على السيرفر، فتدخل من أي كمبيوتر أو موبايل بنفس الاسم وكلمة المرور.
هذا مبني على نفس فكرة المثال (signup / login / bcrypt / JWT + refresh)، لكن بالاسم وكلمة المرور فقط (بدون إيميل).

## النشر على Vercel (الخطوات)
> Vercel مبيحفظش ملفات (SQLite كان هيضيع كل شوية)، عشان كده بقت البيانات على **Postgres** مجاني.

1. **قاعدة البيانات:** اعمل حساب مجاني على [neon.tech](https://neon.tech) (أو Supabase) ← New Project ← انسخ الـ **Connection string** (يفضّل النسخة اللي فيها `pooler`).
2. **ارفع المشروع:** على GitHub ثم Vercel ← Add New Project ← اختار الريبو. (أو `npm i -g vercel` ثم `vercel` داخل الفولدر.) خلّي الـ Framework = **Other**.
3. **Environment Variables** في Vercel (Settings ← Environment Variables):
   - `DATABASE_URL` = رابط Postgres
   - `JWT_SECRET` = نص عشوائي طويل: `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`
4. اضغط **Deploy**. الجداول بتتعمل تلقائيًا أول طلب.
5. افتح رابط Vercel (`https://اسم-مشروعك.vercel.app`) من أي كمبيوتر أو موبايل ← أنشئ حساب ← سجّل دخول.

## التشغيل محليًا
```bash
npm install
cp .env.example .env     # حط DATABASE_URL و JWT_SECRET
npm start                # http://localhost:3000
npm test                 # بيستخدم pg-mem (أو TEST_DATABASE_URL لو حاططه)
```

## لو الصفحة على دومين والـ API على دومين تاني
- في `public/index.html` غيّر `<meta name="api-base" content="https://api.example.com">`
- في السيرفر: `CORS_ORIGIN=https://موقعك.com`

## واجهة الـ API (JSON)
| الطلب | الوصف |
|---|---|
| `POST /api/signup` `{username,password}` | إنشاء حساب (201) ويرجع `token` و`refreshToken` و`user` |
| `POST /api/login` `{username,password}` | تسجيل دخول، نفس الرد |
| `POST /api/refresh` `{refreshToken}` | توكن جديد (مع تدوير الـ refresh token) |
| `POST /api/logout` `{refreshToken}` | إلغاء الجلسة |
| `GET /api/me` | بيانات المستخدم (Bearer token) |
| `GET/POST /api/sessions` | قائمة الحصص / إضافة حصة (409 لو مكررة) |
| `PUT/DELETE /api/sessions/:id` | تعديل / حذف حصة |
| `DELETE /api/sessions?name=` | حذف كل حصص طالب |
| `POST /api/sessions/import` `{items:[...]}` | استرجاع نسخة احتياطية |

الأخطاء ترجع بالشكل `{ error, errors:{ username?, password? } }`.

## الأمان المطبّق
bcrypt (cost 12) • JWT قصير العمر (15 دقيقة) + refresh token (7 أيام) مخزّن مُجزّأ ويُدوَّر • حد محاولات على الدخول والتسجيل • Helmet • فحص كل المدخلات • عزل بيانات كل مستخدم.

## ملاحظات
- لا يوجد «نسيت كلمة المرور» لأن الحساب بالاسم فقط.
- الاسم فريد (لا يفرّق بين الحروف الكبيرة والصغيرة ولا المسافات الزائدة).
- لو عندك سيرفر Yii/PHP وتريد استخدامه بدل هذا السيرفر، لازم يوفّر أيضًا مسارات الحصص، وتتغير `raw()`/`api()` في الواجهة لتتوافق مع شكل ردوده.
