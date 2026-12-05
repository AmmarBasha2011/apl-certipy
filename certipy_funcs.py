"""مولّد تلقائياً — مكتبة certipy لـ APL.

مكتبة certipy للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية certipy، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

CERTIPY_FUNCS = {
    "سيرتيبي_سيرتيبي_TLS_ملف": "certipy.certipy.TLSFile",
    "سيرتيبي_سيرتيبي_TLS_ملف_بوندل": "certipy.certipy.TLSFileBundle",
    "سيرتيبي_سيرتيبي_TLS_ملف_بوندل_إلى_ريكورد": "certipy.certipy.TLSFileBundle.to_record",
    "سيرتيبي_سيرتيبي_TLS_ملف_بوندل_حمّل_كل": "certipy.certipy.TLSFileBundle.load_all",
    "سيرتيبي_سيرتيبي_TLS_ملف_بوندل_ساف_كس_509_س": "certipy.certipy.TLSFileBundle.save_x509s",
    "سيرتيبي_سيرتيبي_TLS_ملف_بوندل_فروم_ريكورد": "certipy.certipy.TLSFileBundle.from_record",
    "سيرتيبي_سيرتيبي_TLS_ملف_بوندل_هل_كا": "certipy.certipy.TLSFileBundle.is_ca",
    "سيرتيبي_سيرتيبي_TLS_ملف_جلب_يكستينسيون_قيمة": "certipy.certipy.TLSFile.get_extension_value",
    "سيرتيبي_سيرتيبي_TLS_ملف_حمّل": "certipy.certipy.TLSFile.load",
    "سيرتيبي_سيرتيبي_TLS_ملف_ساف": "certipy.certipy.TLSFile.save",
    "سيرتيبي_سيرتيبي_TLS_ملف_نوع": "certipy.certipy.TLSFileType",
    "سيرتيبي_سيرتيبي_TLS_ملف_هل_بريفات": "certipy.certipy.TLSFile.is_private",
    "سيرتيبي_سيرتيبي_TLS_ملف_هل_كا": "certipy.certipy.TLSFile.is_ca",
    "سيرتيبي_سيرتيبي_افتح_تلس_ملف": "certipy.certipy.open_tls_file",
    "سيرتيبي_سيرتيبي_سيرت_ستور": "certipy.certipy.CertStore",
    "سيرتيبي_سيرتيبي_سيرت_ستور_أضف_ريكورد": "certipy.certipy.CertStore.add_record",
    "سيرتيبي_سيرتيبي_سيرت_ستور_أضف_سيجن_لينك": "certipy.certipy.CertStore.add_sign_link",
    "سيرتيبي_سيرتيبي_سيرت_ستور_أضف_فيليس": "certipy.certipy.CertStore.add_files",
    "سيرتيبي_سيرتيبي_سيرت_ستور_احذف_ريكورد": "certipy.certipy.CertStore.remove_record",
    "سيرتيبي_سيرتيبي_سيرت_ستور_احذف_سيجن_لينك": "certipy.certipy.CertStore.remove_sign_link",
    "سيرتيبي_سيرتيبي_سيرت_ستور_احذف_فيليس": "certipy.certipy.CertStore.remove_files",
    "سيرتيبي_سيرتيبي_سيرت_ستور_جلب_ريكورد": "certipy.certipy.CertStore.get_record",
    "سيرتيبي_سيرتيبي_سيرت_ستور_جلب_فيليس": "certipy.certipy.CertStore.get_files",
    "سيرتيبي_سيرتيبي_سيرت_ستور_حدّث_ريكورد": "certipy.certipy.CertStore.update_record",
    "سيرتيبي_سيرتيبي_سيرت_ستور_حمّل": "certipy.certipy.CertStore.load",
    "سيرتيبي_سيرتيبي_سيرت_ستور_ساف": "certipy.certipy.CertStore.save",
    "سيرتيبي_سيرتيبي_سيرت_نوت_فاوند_خطأ": "certipy.certipy.CertNotFoundError",
    "سيرتيبي_سيرتيبي_سيرت_يكسيستس_خطأ": "certipy.certipy.CertExistsError",
    "سيرتيبي_سيرتيبي_سيرتيبي": "certipy.certipy.Certipy",
    "سيرتيبي_سيرتيبي_سيرتيبي_إنشاء_بوندل": "certipy.certipy.Certipy.create_bundle",
    "سيرتيبي_سيرتيبي_سيرتيبي_إنشاء_ريكويست": "certipy.certipy.Certipy.create_request",
    "سيرتيبي_سيرتيبي_سيرتيبي_إنشاء_سيجنيد_زوج": "certipy.certipy.Certipy.create_signed_pair",
    "سيرتيبي_سيرتيبي_سيرتيبي_إنشاء_كا": "certipy.certipy.Certipy.create_ca",
    "سيرتيبي_سيرتيبي_سيرتيبي_إنشاء_كا_بوندل": "certipy.certipy.Certipy.create_ca_bundle",
    "سيرتيبي_سيرتيبي_سيرتيبي_إنشاء_كا_بوندل_فور_ناميس": "certipy.certipy.Certipy.create_ca_bundle_for_names",
    "سيرتيبي_سيرتيبي_سيرتيبي_إنشاء_مفتاح_زوج": "certipy.certipy.Certipy.create_key_pair",
    "سيرتيبي_سيرتيبي_سيرتيبي_تروست_فروم_جراف": "certipy.certipy.Certipy.trust_from_graph",
    "سيرتيبي_سيرتيبي_سيرتيبي_سيجن": "certipy.certipy.Certipy.sign",
    "سيرتيبي_سيرتيبي_سيرتيفيكات_اوثوريتي_ين_وس_خطأ": "certipy.certipy.CertificateAuthorityInUseError",
    "سيرتيبي_سيرتيبي_مفتاح_نوع": "certipy.certipy.KeyType",
    "سيرتيبي_كوماند_سطر_مين": "certipy.command_line.main",
}

CERTIPY_CONSTS = {
}

IMPORT_MODULES = ['certipy', 'certipy.certipy', 'certipy.command_line']
IMPORT_CHECK = r"(?<![\w.])(?:certipy)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

CERTIPY_HELP = [
    "# certipy - مكتبة certipy للغة APL",
]

_CERTIPY_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _certipy_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in CERTIPY_CONSTS:
        return CERTIPY_CONSTS[word]
    if word in CERTIPY_FUNCS:
        return CERTIPY_FUNCS[word] + (open_paren or "")
    return match.group(0)


def CERTIPY_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _CERTIPY_TOKEN.sub(_certipy_replace, text)
