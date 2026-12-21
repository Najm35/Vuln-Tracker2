from __future__ import annotations  # تفعيل تأجيل تقييم الأنواع في بايثون
import argparse  # استيراد مكتبة تحليل معاملات سطر الأوامر
import sys  # استيراد مكتبة نظام بايثون
import urllib.request  # استيراد أداة إرسال طلبات HTTP للتحقق من الخادم
import webbrowser  # استيراد مكتبة فتح المتصفح
from pathlib import Path  # استيراد أداة مسارات الملفات

BASE_DIR = Path(__file__).resolve().parent  # المسار الجذري للمشروع
if str(BASE_DIR) not in sys.path:  # التأكد من إضافة جذر المشروع إلى مسار الاستيراد
    sys.path.insert(0, str(BASE_DIR))  # إضافة المسار في بداية القائمة

from backend import config  # استيراد إعدادات المشروع
from backend.main import run_server  # استيراد دالة تشغيل خادم Flask


def _is_running(base_url: str) -> bool:  # دالة للتحقق مما إذا كان VulnTracker يعمل مسبقًا
    try:  # محاولة الاتصال بنقطة الصحة
        with urllib.request.urlopen(f"{base_url}api/health", timeout=1.5) as response:  # إرسال طلب سريع
            return response.status == 200  # إرجاع نجاح الاتصال
    except Exception:  # في حال فشل الاتصال
        return False  # الخادم غير مشغل


def main() -> None:  # الدالة الرئيسية لنقطة التشغيل
    parser = argparse.ArgumentParser(description="تشغيل VulnTracker وفتح الواجهة في المتصفح")  # إنشاء محلل معاملات سطر الأوامر
    parser.add_argument("--no-browser", action="store_true", help="تشغيل الخادم دون فتح المتصفح تلقائيًا")  # خيار منع فتح المتصفح
    args = parser.parse_args()  # تحليل المعاملات الممررة
    base_url = f"http://{config.HOST}:{config.PORT}/"  # بناء رابط الخادم المحلي
    if _is_running(base_url):  # إذا كان الخادم يعمل بالفعل
        print(f"VulnTracker يعمل بالفعل على {base_url}")  # طباعة رسالة توضيحية
        if not args.no_browser:  # إذا لم يُطلب تعطيل المتصفح
            webbrowser.open(base_url)  # فتح الواجهة في المتصفح
        return  # إنهاء البرنامج دون تشغيل خادم جديد
    try:  # محاولة تشغيل الخادم
        run_server(host=config.HOST, port=config.PORT, open_browser=not args.no_browser)  # بدء الخادم مع خيار المتصفح
    except SystemExit as exc:  # معالجة خروج Flask عند فشل الربط مثلًا
        if exc.code not in (0, None):  # إذا كان الخروج بسبب خطأ
            print(f"تعذر تشغيل الخادم على {base_url}. قد يكون المنفذ {config.PORT} مستخدمًا من برنامج آخر.")  # طباعة سبب محتمل
            raise  # إعادة رفع الخروج
    except KeyboardInterrupt:  # عند إيقاف البرنامج يدويًا
        print("\nتم إيقاف VulnTracker.")  # طباعة رسالة إيقاف


if __name__ == "__main__":  # عند تشغيل الملف مباشرة
    main()  # استدعاء الدالة الرئيسية
