from __future__ import annotations  # تفعيل تأجيل تقييم الأنواع في بايثون
import copy  # استيراد أداة نسخ الكائنات بعمق
import threading  # استيراد مكتبة الخيوط لتشغيل الفحص في الخلفية
import time  # استيراد مكتبة الوقت لقياس المدة
import uuid  # استيراد مكتبة توليد المعرفات الفريدة
import webbrowser  # استيراد مكتبة فتح المتصفح
from datetime import datetime, timezone  # استيراد أدوات التاريخ والوقت
from typing import Any  # استيراد نوع Any

from flask import Flask, jsonify, request, send_from_directory  # استيراد مكونات خادم Flask

from . import config  # استيراد إعدادات المشروع
from .matching import matcher  # استيراد محرك المطابقة
from .providers import nvd  # استيراد مزوّد NVD
from .scanner import installed_apps  # استيراد قارئ البرامج المثبتة
from .storage import database  # استيراد طبقة قاعدة البيانات

database.init_db()  # تهيئة قاعدة البيانات وإنشاء الجداول عند تحميل الخادم

app = Flask(__name__, static_folder=str(config.FRONTEND_DIR), static_url_path="")  # إنشاء تطبيق Flask مع خدمة ملفات الواجهة
app.json.ensure_ascii = False  # السماح بعرض النصوص العربية في استجابات JSON

_jobs_lock = threading.Lock()  # قفل لحماية قاموس مهام الفحص
_jobs: dict[str, dict[str, Any]] = {}  # قاموس المهام الجارية والمنتهية
_current_job_id: str | None = None  # معرف آخر مهمة فحص تم إنشاؤها


def _now_iso() -> str:  # دالة لإرجاع الوقت الحالي بتوقيت UTC
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")  # إرجاع النص الزمني الموحد


def _configured_provider() -> str:  # دالة لقراءة مصدر البيانات المحفوظ في الإعدادات
    provider = database.get_setting("provider", config.DEFAULT_PROVIDER) or config.DEFAULT_PROVIDER  # قراءة المصدر أو الافتراضي
    return provider if provider in config.ALLOWED_PROVIDERS else config.DEFAULT_PROVIDER  # إرجاع مصدر صالح فقط


def _update_job(job_id: str, **fields: Any) -> None:  # دالة لتحديث بيانات مهمة فحص بشكل آمن
    with _jobs_lock:  # الدخول إلى القسم الحرج
        job = _jobs.get(job_id)  # جلب المهمة المطلوبة
        if not job:  # إذا لم توجد المهمة
            return  # الخروج دون إجراء
        progress = fields.pop("progress", None)  # استخراج تحديث التقدم إن وجد
        if isinstance(progress, dict):  # إذا كان تحديث التقدم قاموسًا
            job["progress"].update(progress)  # دمج قيم التقدم
        job.update(fields)  # تحديث بقية الحقول


def _build_candidates(apps: list[dict[str, Any]]) -> list[dict[str, Any]]:  # دالة لتجميع البرامج المتشابهة وإزالة التكرار
    groups: dict[str, dict[str, Any]] = {}  # قاموس يجمع البرامج حسب استعلامها
    for app_item in apps:  # المرور على البرامج المثبتة
        query = matcher.build_query(app_item)  # بناء استعلام البرنامج
        if not query:  # تخطي البرامج بلا استعلام صالح
            continue  # الانتقال إلى البرنامج التالي
        key = query.lower()  # مفتاح التجميع دون حساسية لحالة الأحرف
        if key not in groups:  # إذا كانت المجموعة جديدة
            groups[key] = app_item  # استخدام أول برنامج ممثلًا للمجموعة
    return [groups[key] for key in sorted(groups)]  # إرجاع البرامج الممثلة مرتبة حسب الاستعلام


def _run_scan_job(job_id: str, provider: str) -> None:  # دالة تنفيذ مهمة الفحص كاملة في خيط خلفي
    started_at = time.monotonic()  # تسجيل وقت بدء الفحص
    warnings: list[str] = []  # قائمة التحذيرات التي ستُعرض للمستخدم
    findings: list[dict[str, Any]] = []  # قائمة المؤشرات المجمعة
    try:  # محاولة تنفيذ الفحص مع التقاط الأخطاء
        _update_job(job_id, message="جارٍ قراءة البرامج المثبتة من سجل Windows...")  # تحديث رسالة الحالة
        apps = installed_apps.get_installed_apps()  # قراءة البرامج المثبتة
        total_installed = len(apps)  # حفظ العدد الكلي للبرامج المثبتة
        if not apps:  # إذا لم توجد برامج
            warnings.append("لم يتم العثور على برامج مثبتة قابلة للفحص (هذه الميزة تعمل على Windows).")  # إضافة تحذير واضح
        candidates = _build_candidates(apps)  # تجهيز قائمة البرامج الفريدة
        limit = max(1, int(config.MAX_QUERIES_PER_SCAN))  # قراءة الحد الأقصى للاستعلامات
        selected = candidates[:limit]  # اختيار البرامج ضمن الحد المسموح
        skipped = max(0, len(candidates) - len(selected))  # حساب عدد البرامج التي لم تُفحص
        total = len(selected)  # عدد البرامج المختارة للفحص
        if skipped:  # إذا تم تخطي بعض البرامج
            key_hint = "أضف NVD_API_KEY لرفع الحد تلقائيًا أو عدّل VULNTRACKER_MAX_QUERIES." if not config.NVD_API_KEY else "يمكنك رفع الحد عبر VULNTRACKER_MAX_QUERIES."  # نص إرشادي
            warnings.append(f"تم اقتصار الفحص على {total} برنامجًا من أصل {len(candidates)} برنامجًا فريدًا. {key_hint}")  # إضافة تحذير الحد
        _update_job(job_id, progress={"current": 0, "total": total, "currentApp": ""}, message=f"بدء فحص {total} برنامجًا...")  # تحديث الحالة قبل البدء
        attempted = 0  # عدد البرامج التي جرى محاولة فحصها فعليًا
        network_failures = 0  # عدد محاولات الاتصال الفاشلة المتتالية
        for index, app_item in enumerate(selected, start=1):  # المرور على البرامج المختارة مع الترقيم
            attempted = index  # تحديث عدد البرامج التي بدأ فحصها
            _update_job(  # تحديث حالة التقدم الحالية
                job_id,  # معرف المهمة
                progress={"current": index - 1, "total": total, "currentApp": app_item.get("name", "")},  # معلومات التقدم
                message=f"جارٍ فحص ({index}/{total}): {app_item.get('name', '')}",  # رسالة الحالة
            )  # نهاية التحديث
            try:  # محاولة فحص البرنامج الحالي
                query = matcher.build_query(app_item)  # بناء استعلام NVD
                cves = nvd.search_cves(query)  # البحث في NVD
                if not cves:  # إذا لم توجد نتائج
                    fallback = matcher.build_fallback_query(app_item)  # بناء استعلام احتياطي دون إصدار
                    if fallback and fallback.lower() != query.lower():  # التأكد من اختلاف الاستعلام الاحتياطي
                        cves = nvd.search_cves(fallback)  # إعادة البحث بالاستعلام الاحتياطي
                findings.extend(matcher.match_cves(app_item, cves, provider="nvd"))  # مطابقة النتائج وإضافتها
                network_failures = 0  # إعادة تصفير عدّاد الفشل بعد نجاح الاتصال
            except nvd.NvdError as exc:  # في حال فشل الاتصال بـ NVD
                warnings.append(f"تعذر فحص {app_item.get('name', '')}: {exc}")  # تسجيل التحذير والمتابعة
                network_failures += 1  # زيادة عدّاد الفشل المتتالي
                if network_failures >= 2:  # إذا تكرر فشل الاتصال مرتين متتاليتين
                    warnings.append("تم إيقاف الفحص مبكرًا لأن خادم NVD لا يستجيب حاليًا. أعد المحاولة لاحقًا أو تحقق من الاتصال بالإنترنت.")  # إضافة سبب التوقف
                    break  # الخروج من حلقة الفحص لتوفير الوقت
            except Exception as exc:  # في حال حدوث خطأ غير متوقع لبرنامج واحد
                warnings.append(f"خطأ غير متوقع أثناء فحص {app_item.get('name', '')}: {exc}")  # تسجيل الخطأ والمتابعة
            _update_job(job_id, progress={"current": index, "total": total, "currentApp": app_item.get("name", "")}, message=f"اكتمل فحص ({index}/{total}): {app_item.get('name', '')}")  # تحديث التقدم بعد البرنامج
        findings.sort(key=lambda item: (item.get("score") or 0.0, item.get("published") or ""), reverse=True)  # ترتيب المؤشرات حسب الخطورة
        result: dict[str, Any] = {  # تجهيز نتيجة الفحص النهائية
            "provider": provider,  # مصدر البيانات
            "scannedAt": _now_iso(),  # وقت الفحص
            "scannedItems": attempted,  # عدد البرامج التي جرى فحصها فعليًا
            "totalInstalled": total_installed,  # إجمالي البرامج المثبتة
            "durationMs": int((time.monotonic() - started_at) * 1000),  # مدة الفحص بالمللي ثانية
            "warnings": warnings,  # التحذيرات
            "findings": findings,  # المؤشرات
        }  # نهاية قاموس النتيجة
        result["id"] = database.save_scan(result)  # حفظ الفحص في قاعدة البيانات
        _update_job(job_id, status="completed", message=f"اكتمل الفحص: {len(findings)} مؤشرًا محتملًا.", result=result, progress={"current": total, "total": total})  # إعلان اكتمال المهمة
    except Exception as exc:  # في حال فشل الفحص بالكامل
        _update_job(job_id, status="failed", error=f"فشل الفحص: {exc}", message="تعذر إكمال الفحص.")  # إعلان فشل المهمة


@app.get("/")  # مسار الصفحة الرئيسية للواجهة
def index() -> Any:  # دالة إرجاع ملف الواجهة
    return send_from_directory(str(config.FRONTEND_DIR), "index.html")  # إرسال ملف index.html


@app.after_request  # دالة تُنفذ بعد كل طلب لضبط ترويسات الأمان
def add_security_headers(response: Any) -> Any:  # استقبال الاستجابة وإرجاعها معدلة
    response.headers.setdefault("X-Content-Type-Options", "nosniff")  # منع تخمين أنواع الملفات
    response.headers.setdefault("Referrer-Policy", "no-referrer")  # منع إرسال عنوان الصفحة لمواقع أخرى
    if request.path.startswith("/api/"):  # إذا كان الطلب لواجهة API
        response.headers["Cache-Control"] = "no-store"  # منع تخزين استجابات API مؤقتًا
    return response  # إرجاع الاستجابة


@app.get("/api/health")  # نقطة فحص جاهزية الخادم
def health() -> Any:  # دالة إرجاع حالة الخادم
    with _jobs_lock:  # الدخول إلى القسم الحرج
        scanning = bool(_current_job_id and _jobs.get(_current_job_id, {}).get("status") == "running")  # هل يوجد فحص جارٍ
    return jsonify({  # إرجاع حالة الخادم
        "status": "ok",  # الخادم يعمل
        "provider": _configured_provider(),  # المصدر المحفوظ
        "apiKeyConfigured": bool(config.NVD_API_KEY),  # هل مفتاح NVD متوفر
        "maxQueriesPerScan": config.MAX_QUERIES_PER_SCAN,  # حد البرامج في الفحص
        "scanning": scanning,  # هل يوجد فحص قيد التنفيذ
    })  # نهاية الاستجابة


@app.get("/api/settings")  # نقطة قراءة الإعدادات
def get_settings() -> Any:  # دالة إرجاع الإعدادات المتاحة
    return jsonify({  # إرجاع الإعدادات
        "provider": _configured_provider(),  # المصدر الحالي
        "providers": [  # قائمة المصادر المتاحة
            {"id": "nvd", "label": "NVD — فحص البرامج المثبتة", "available": True},  # المصدر المتاح حاليًا
            {"id": "osv", "label": "OSV — فحص الحزم والاعتماديات (لاحقًا)", "available": False},  # مصدر مستقبلي
        ],  # نهاية قائمة المصادر
        "nvdApiKeyConfigured": bool(config.NVD_API_KEY),  # حالة مفتاح NVD
        "maxQueriesPerScan": config.MAX_QUERIES_PER_SCAN,  # حد البرامج
    })  # نهاية الاستجابة


@app.post("/api/settings")  # نقطة حفظ الإعدادات
def update_settings() -> Any:  # دالة حفظ إعدادات المستخدم
    payload = request.get_json(silent=True) or {}  # قراءة جسم الطلب
    provider = str(payload.get("provider") or "").strip().lower()  # قراءة المصدر المطلوب
    if provider not in config.ALLOWED_PROVIDERS:  # التحقق من صحة المصدر
        return jsonify({"error": "مصدر البيانات غير معروف."}), 400  # إرجاع خطأ
    if provider != "nvd":  # المصدر الوحيد المفعل حاليًا هو NVD
        return jsonify({"error": "مصدر OSV مخصص لفحص الحزم والاعتماديات لاحقًا، والفحص الحالي يدعم NVD فقط."}), 400  # إرجاع خطأ واضح
    database.set_setting("provider", provider)  # حفظ المصدر في قاعدة البيانات
    return jsonify({"provider": provider, "saved": True})  # إرجاع تأكيد الحفظ


@app.post("/api/scan")  # نقطة بدء فحص جديد
def start_scan() -> Any:  # دالة إنشاء مهمة فحص
    global _current_job_id  # الإشارة إلى متغير المهمة الحالية
    payload = request.get_json(silent=True) or {}  # قراءة جسم الطلب
    provider = str(payload.get("provider") or _configured_provider()).strip().lower()  # تحديد المصدر
    if provider not in config.ALLOWED_PROVIDERS:  # التحقق من صحة المصدر
        return jsonify({"error": "مصدر البيانات غير معروف."}), 400  # إرجاع خطأ
    if provider != "nvd":  # OSV غير مفعل للبرامج المثبتة
        return jsonify({"error": "فحص البرامج المثبتة يدعم NVD حاليًا. مصدر OSV سيُستخدم لملفات الاعتماديات لاحقًا."}), 400  # إرجاع خطأ
    with _jobs_lock:  # الدخول إلى القسم الحرج
        previous = _jobs.get(_current_job_id) if _current_job_id else None  # جلب المهمة السابقة
        if previous and previous.get("status") == "running":  # إذا كان هناك فحص جارٍ
            return jsonify({"error": "يوجد فحص قيد التنفيذ بالفعل. انتظر انتهاءه."}), 409  # منع تشغيل فحص متزامن
        job_id = uuid.uuid4().hex  # توليد معرف فريد للمهمة
        _jobs[job_id] = {  # إنشاء سجل المهمة
            "jobId": job_id,  # معرف المهمة
            "status": "running",  # حالة المهمة
            "provider": provider,  # مصدر البيانات
            "createdAt": _now_iso(),  # وقت الإنشاء
            "progress": {"current": 0, "total": 0, "currentApp": ""},  # تقدم الفحص
            "message": "جارٍ تجهيز الفحص...",  # رسالة الحالة
            "error": None,  # خطأ إن وجد
            "result": None,  # نتيجة الفحص عند الاكتمال
        }  # نهاية سجل المهمة
        _current_job_id = job_id  # حفظ معرف المهمة الحالية
    thread = threading.Thread(target=_run_scan_job, args=(job_id, provider), daemon=True, name=f"scan-{job_id[:8]}")  # إنشاء خيط الفحص
    thread.start()  # بدء الخيط
    return jsonify({"jobId": job_id, "status": "running"}), 202  # إرجاع قبول الطلب مع معرف المهمة


@app.get("/api/scan/status/<job_id>")  # نقطة متابعة حالة مهمة فحص
def scan_status(job_id: str) -> Any:  # دالة إرجاع حالة المهمة
    with _jobs_lock:  # الدخول إلى القسم الحرج
        job = _jobs.get(job_id)  # جلب المهمة
        snapshot = copy.deepcopy(job) if job else None  # نسخة آمنة من بيانات المهمة
    if snapshot is None:  # إذا لم توجد المهمة
        return jsonify({"error": "مهمة الفحص غير موجودة."}), 404  # إرجاع خطأ
    return jsonify(snapshot)  # إرجاع حالة المهمة


@app.get("/api/scans/latest")  # نقطة جلب آخر فحص محفوظ
def latest_scan() -> Any:  # دالة إرجاع آخر فحص
    return jsonify({"scan": database.get_latest_scan()})  # إرجاع الفحص أو None


@app.get("/api/scans")  # نقطة جلب قائمة الفحوصات المختصرة
def list_scans() -> Any:  # دالة إرجاع قائمة الفحوصات
    try:  # محاولة قراءة حد العرض
        limit = int(request.args.get("limit", "10"))  # قراءة المعامل limit
    except ValueError:  # في حال قيمة غير رقمية
        limit = 10  # استخدام القيمة الافتراضية
    return jsonify({"scans": database.list_scans(limit)})  # إرجاع القائمة


@app.get("/api/scans/<int:scan_id>")  # نقطة جلب فحص محدد
def get_scan(scan_id: int) -> Any:  # دالة إرجاع فحص بمعرفه
    scan = database.get_scan(scan_id)  # قراءة الفحص من قاعدة البيانات
    if scan is None:  # إذا لم يوجد الفحص
        return jsonify({"error": "الفحص المطلوب غير موجود."}), 404  # إرجاع خطأ
    return jsonify({"scan": scan})  # إرجاع الفحص


def run_server(host: str | None = None, port: int | None = None, open_browser: bool = False) -> None:  # دالة تشغيل خادم Flask
    host = host or config.HOST  # تحديد عنوان الاستماع
    port = int(port or config.PORT)  # تحديد المنفذ
    url = f"http://{host}:{port}/"  # بناء رابط الواجهة
    if open_browser:  # إذا طُلب فتح المتصفح تلقائيًا
        browser_timer = threading.Timer(1.2, lambda: webbrowser.open(url))  # مؤقت لفتح المتصفح بعد بدء الخادم
        browser_timer.daemon = True  # جعل المؤقت خفيًا عند الإغلاق
        browser_timer.start()  # بدء المؤقت
    print(f"VulnTracker يعمل على {url}")  # طباعة رابط الواجهة
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)  # تشغيل خادم Flask متعدد الخيوط


if __name__ == "__main__":  # عند تشغيل الملف مباشرة
    run_server(open_browser=True)  # تشغيل الخادم وفتح المتصفح
