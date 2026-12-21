from __future__ import annotations  # تفعيل تأجيل تقييم الأنواع في بايثون
import os  # استيراد مكتبة متغيرات البيئة
from pathlib import Path  # استيراد أداة التعامل مع مسارات الملفات

BASE_DIR = Path(__file__).resolve().parent.parent  # المسار الجذري لمشروع VulnTracker
FRONTEND_DIR = BASE_DIR / "frontend"  # مجلد واجهة المستخدم الثابتة
DATA_DIR = Path(os.environ.get("VULNTRACKER_DATA_DIR", str(BASE_DIR / "data"))).expanduser()  # مجلد قاعدة البيانات المحلية
DATABASE_PATH = DATA_DIR / "vulntracker.db"  # المسار الكامل لملف قاعدة SQLite


def _load_dotenv(path: Path) -> None:  # دالة لتحميل متغيرات ملف .env يدويًا دون مكتبات خارجية
    if not path.is_file():  # التحقق من وجود ملف .env
        return  # الخروج مباشرة إذا لم يوجد الملف
    try:  # محاولة قراءة الملف بأمان
        lines = path.read_text(encoding="utf-8").splitlines()  # قراءة الأسطر مع فك الترميز
    except OSError:  # تجاهل أخطاء القراءة إن وجدت
        return  # الخروج دون إيقاف التطبيق
    for line in lines:  # المرور على أسطر ملف .env
        line = line.strip()  # إزالة الفراغات من بداية السطر ونهايته
        if not line or line.startswith("#") or "=" not in line:  # تخطي الأسطر الفارغة والتعليقات
            continue  # الانتقال إلى السطر التالي
        key, _, value = line.partition("=")  # تقسيم السطر إلى اسم المتغير وقيمته
        value = value.strip().strip('"').strip("'")  # تنظيف القيمة من الفراغات وعلامات التنصيص
        if key.strip():  # التأكد من أن اسم المتغير غير فارغ
            os.environ.setdefault(key.strip(), value)  # تعيين المتغير دون تجاوز قيمة موجودة مسبقًا


_load_dotenv(BASE_DIR / ".env")  # تحميل ملف .env إن وجد في جذر المشروع

HOST = os.environ.get("VULNTRACKER_HOST", "127.0.0.1")  # عنوان استماع الخادم المحلي (محلي فقط افتراضيًا)
PORT = int(os.environ.get("VULNTRACKER_PORT", "8765"))  # منفذ الخادم المحلي

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"  # رابط واجهة NVD API الإصدار الثاني
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()  # مفتاح NVD الاختياري من متغيرات البيئة
NVD_TIMEOUT = int(os.environ.get("VULNTRACKER_NVD_TIMEOUT", "20"))  # المهلة الزمنية لطلب NVD بالثواني
NVD_PAGE_SIZE = int(os.environ.get("VULNTRACKER_NVD_PAGE_SIZE", "100"))  # عدد النتائج المطلوبة في الصفحة الواحدة
NVD_MAX_RESULTS = int(os.environ.get("VULNTRACKER_NVD_MAX_RESULTS", "200"))  # أقصى عدد CVEs يُفحص لكل برنامج
NVD_CACHE_TTL_HOURS = int(os.environ.get("VULNTRACKER_CACHE_HOURS", "24"))  # مدة صلاحية كاش NVD بالساعات
NVD_INTERVAL_WITH_KEY = float(os.environ.get("VULNTRACKER_NVD_INTERVAL_KEY", "0.7"))  # الفاصل بين الطلبات مع مفتاح API
NVD_INTERVAL_WITHOUT_KEY = float(os.environ.get("VULNTRACKER_NVD_INTERVAL", "6.2"))  # الفاصل بين الطلبات بدون مفتاح API

OSV_API_URL = "https://api.osv.dev/v1/query"  # رابط واجهة OSV لاستعلام الحزم
OSV_TIMEOUT = int(os.environ.get("VULNTRACKER_OSV_TIMEOUT", "20"))  # المهلة الزمنية لطلب OSV بالثواني

MAX_QUERIES_PER_SCAN = int(os.environ.get("VULNTRACKER_MAX_QUERIES", "30" if NVD_API_KEY else "8"))  # أقصى عدد برامج تُستعلم في الفحص الواحد
MAX_FINDINGS_PER_APP = int(os.environ.get("VULNTRACKER_MAX_FINDINGS", "12"))  # أقصى عدد مؤشرات محفوظة لكل برنامج
ALLOWED_PROVIDERS = ("nvd", "osv")  # مصادر بيانات الثغرات المسموح بها
DEFAULT_PROVIDER = "nvd"  # مصدر البيانات الافتراضي للفحص
