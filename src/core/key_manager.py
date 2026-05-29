# key_manager.py
"""
מנהל מפתחות הצפנה - KeyManager
=====================================
מטרה: ביצוע כל פעולות ההצפנה והפענוח בצורה מאובטחת
תפקיד: ניהול מפתחות RSA ו-AES, הצפנה/פענוח קבצים
קשור ל: server_kms.py, client_gui.py
ראה README: סעיף 6.3, 10
"""

# ==========================================
# Imports - הסבר מפורט
# ==========================================

# cryptography.hazmat.primitives.asymmetric.rsa
# מטרה: יצירת מפתחות RSA (asymmetric encryption - הצפנה א-סימטרית)
# שימוש: generate_rsa_keys() - יצירת זוג מפתחות פרטי/ציבורי
# ראה README: סעיף 7.1
from cryptography.hazmat.primitives.asymmetric import rsa, padding

# cryptography.hazmat.primitives.serialization
# מטרה: המרת מפתחות לפורמטים שונים (PEM, DER)
# שימוש: get_public_key_pem() - המרת מפתח ציבורי ל-PEM לשליחה ברשת
# ראה README: סעיף 7.1
from cryptography.hazmat.primitives import serialization, hashes

# cryptography.hazmat.backends.default_backend
# מטרה: ספק ה-backend להצפנה (implementation של האלגוריתמים)
# שימוש: כל פונקציות ההצפנה דורשות backend
# ראה README: סעיף 7.1
from cryptography.hazmat.backends import default_backend

# cryptography.fernet.Fernet
# מטרה: הצפנה סימטרית (AES-128 CBC + HMAC SHA256)
# שימוש: encrypt_file, decrypt_file - הצפנת נתונים עם מפתח משותף
# ראה README: סעיף 7.1
from cryptography.fernet import Fernet

# os - מודול מערכת הפעלה
# מטרה: בדיקת קיום קבצים, עבודה עם נתיבים
# שימוש: os.path.exists(), os.path.splitext()
# ראה README: סעיף 7.6
import os

# logging - מודול תיעוד פעולות
# מטרה: רישום לוגים לניפוי שגיאות ומעקב
# שימוש: logger.info(), logger.error()
# ראה README: סעיף 7.6
import logging

# הגדרת מערכת logging למודול זה
# basicConfig: הגדרה ברמת INFO (מידע כללי)
# שימוש: כל פעולה חשובה מתועדת
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)  # יוצר logger ייחודי לקובץ זה


class KeyManager:
    """
    מחלקה לניהול מפתחות הצפנה
    ===================================
    מטרה: ריכוז כל פעולות ההצפנה והפענוח במקום אחד
    תפקידים:
    1. יצירה וניהול של מפתחות RSA (asymmetric)
    2. יצירה וניהול של מפתחות AES (symmetric)
    3. הצפנת ופענוח קבצים עם מפתחות מוטמעים
    4. הצפנת ופענוח נתונים עם RSA
    """

    def __init__(self):
        """
        אתחול המחלקה
        ==============
        מטרה: יצירת אובייקט KeyManager חדש עם מפתחות ריקים
        פרמטרים: אין
        החזרה: אין

        משתנים:
        - self.private_key: מפתח RSA פרטי (לפענוח)
        - self.public_key: מפתח RSA ציבורי (להצפנה)

        הערה: המפתחות יוצרים בפועל רק ב-generate_rsa_keys()
        """
        self.private_key = None  # מפתח פרטי - חשאי, לא עוזב את השרת
        self.public_key = None  # מפתח ציבורי - מופץ ללקוחות

    def generate_rsa_keys(self, key_size=2048):
        """
        יצירת זוג מפתחות RSA
        =======================
        מטרה: יצירת מפתח פרטי וציבורי להצפנה א-סימטרית
        פרמטרים:
            key_size (int): גודל המפתח בביטים (ברירת מחדל: 2048)
        החזרה: אין (שומר במשתני המחלקה)

        אלגוריתם:
        1. יצירת מפתח פרטי באמצעות RSA
        2. הפקת מפתח ציבורי מהמפתח הפרטי

        אבטחה:
        - public_exponent=65537: סטנדרט תעשייתי (מהיר ובטוח)
        - key_size=2048: מינימום מומלץ כיום (עמיד בפני כוח גס)

        שימוש: נקרא בהפעלת השרת ב-server_kms.py
        """
        try:
            # יצירת מפתח פרטי
            # rsa.generate_private_key = פונקציה המייצרת מפתח RSA חדש
            # public_exponent: חלק מהאלגוריתם, 65537 הוא סטנדרט
            # key_size: אורך המפתח (יותר ארוך = יותר בטוח אך יותר איטי)
            # backend: המנגנון שמבצע את ההצפנה בפועל
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size,
                backend=default_backend()
            )

            # הפקת מפתח ציבורי מהפרטי
            # המפתח הציבורי נגזר מתמטית מהפרטי
            self.public_key = self.private_key.public_key()

            # רישום הצלחה ללוג
            logger.info(f"מפתחות RSA נוצרו בהצלחה (גודל: {key_size} ביט)")

        except Exception as e:
            # במקרה של שגיאה - רישום ללוג והעלאת השגיאה
            logger.error(f"שגיאה ביצירת מפתחות RSA: {e}")
            raise  # העלאת השגיאה שוב כדי שהקוד הקורא יטפל בה

    def load_or_create_rsa_keys(self, private_key_path, key_size=2048):
        if private_key_path and os.path.exists(private_key_path):
            self.load_private_key(private_key_path)
            return

        self.generate_rsa_keys(key_size=key_size)
        if private_key_path:
            self.save_private_key(private_key_path)

    def load_private_key(self, private_key_path):
        try:
            with open(private_key_path, "rb") as f:
                private_key_data = f.read()
            self.private_key = serialization.load_pem_private_key(
                private_key_data,
                password=None,
                backend=default_backend()
            )
            self.public_key = self.private_key.public_key()
            logger.info(f"מפתח RSA נטען מהקובץ: {private_key_path}")
        except Exception as e:
            logger.error(f"שגיאה בטעינת מפתח RSA: {e}")
            raise

    def save_private_key(self, private_key_path):
        if not self.private_key:
            raise ValueError("אין מפתח פרטי לשמירה")

        try:
            folder = os.path.dirname(os.path.abspath(private_key_path))
            if folder:
                os.makedirs(folder, exist_ok=True)
            private_key_data = self.private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            with open(private_key_path, "wb") as f:
                f.write(private_key_data)
            try:
                os.chmod(private_key_path, 0o600)
            except Exception:
                pass
            logger.info(f"מפתח RSA נשמר בקובץ: {private_key_path}")
        except Exception as e:
            logger.error(f"שגיאה בשמירת מפתח RSA: {e}")
            raise

    def get_public_key_pem(self):
        """
        המרת מפתח ציבורי לפורמט PEM
        ================================
        מטרה: המרת המפתח הציבורי לפורמט טקסט שניתן לשלוח ברשת
        פרמטרים: אין
        החזרה: bytes - מפתח ציבורי בפורמט PEM

        PEM (Privacy Enhanced Mail):
        - פורמט טקסט base64 להעברת מפתחות
        - מתחיל ב-"-----BEGIN PUBLIC KEY-----"
        - קל לשליחה ברשת ושמירה בקבצים

        זרימה:
        1. אם אין מפתח - יוצר אחד חדש
        2. ממיר את המפתח לפורמט PEM
        3. מחזיר כ-bytes

        שימוש: נקרא כאשר לקוח מבקש את המפתח הציבורי (CMD_GET_PUBLIC_KEY)
        """
        # אם עדיין לא יצרנו מפתחות - צור עכשיו
        if not self.public_key:
            self.generate_rsa_keys()

        # המרה לפורמט PEM
        # public_bytes: ממיר אובייקט מפתח לבייטים
        # Encoding.PEM: פורמט הקידוד (בניגוד ל-DER שהוא בינארי)
        # PublicFormat: מגדיר את מבנה המפתח הציבורי
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    @staticmethod
    def encrypt_with_rsa(data, public_key_pem):
        """
        הצפנת נתונים עם מפתח RSA ציבורי
        ==================================
        מטרה: הצפנה א-סימטרית של נתונים (בדרך כלל מפתח AES)
        פרמטרים:
            data (bytes): הנתונים להצפנה
            public_key_pem (bytes): מפתח ציבורי בפורמט PEM
        החזרה: bytes - נתונים מוצפנים

        @staticmethod:
        - פונקציה סטטית = לא צריכה instance של המחלקה
        - ניתן לקרוא ישירות: KeyManager.encrypt_with_rsa(...)

        אלגוריתם:
        1. טעינת מפתח PEM לאובייקט מפתח
        2. הצפנה עם OAEP padding (בטוח יותר מ-PKCS1)
        3. החזרת הנתונים המוצפנים

        OAEP (Optimal Asymmetric Encryption Padding):
        - מוסיף randomness להצפנה
        - מונע התקפות על RSA נקי

        שימוש: הצפנת מפתח AES לפני שליחה לשרת או הטמעה בקובץ
        """
        try:
            # טעינת מפתח ציבורי מפורמט PEM
            # load_pem_public_key: ממיר bytes של PEM לאובייקט מפתח
            public_key = serialization.load_pem_public_key(
                public_key_pem,
                backend=default_backend()
            )

            # הצפנת הנתונים
            # encrypt: פונקציית ההצפנה של המפתח הציבורי
            # OAEP: סכמת padding מאובטחת
            # MGF1: Mask Generation Function עם SHA256
            # algorithm: האלגוריתם המשמש ל-OAEP עצמו
            encrypted = public_key.encrypt(
                data,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None  # לא משתמשים ב-label (אופציונלי)
                )
            )
            return encrypted

        except Exception as e:
            logger.error(f"שגיאה בהצפנת RSA: {e}")
            raise

    def decrypt_with_rsa(self, encrypted_data):
        """
        פענוח נתונים עם מפתח RSA פרטי
        ================================
        מטרה: פענוח נתונים שהוצפנו עם המפתח הציבורי התואם
        פרמטרים:
            encrypted_data (bytes): נתונים מוצפנים
        החזרה: bytes - נתונים מפוענחים

        זרימה:
        1. בדיקה שיש מפתח פרטי
        2. פענוח עם אותו padding שבו השתמשנו בהצפנה
        3. החזרת הנתונים הנקיים

        אבטחה:
        - רק בעל המפתח הפרטי יכול לפענח
        - השרת הוא היחיד שמחזיק את המפתח הפרטי

        שימוש: פענוח מפתחות AES שמגיעים מלקוחות
        """
        # בדיקת תקינות - חובה שיהיה מפתח פרטי
        if not self.private_key:
            raise ValueError("אין מפתח פרטי זמין")

        try:
            # פענוח הנתונים
            # decrypt: פונקציית הפענוח של המפתח הפרטי
            # חשוב: אותו padding כמו בהצפנה!
            decrypted = self.private_key.decrypt(
                encrypted_data,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            return decrypted

        except Exception as e:
            logger.error(f"שגיאה בפענוח RSA: {e}")
            raise

    @staticmethod
    def generate_aes_key():
        """
        יצירת מפתח AES אקראי
        ======================
        מטרה: יצירת מפתח סימטרי חדש להצפנת קובץ
        פרמטרים: אין
        החזרה: bytes - מפתח Fernet (AES)

        Fernet:
        - מערכת הצפנה סימטרית של cryptography
        - משתמשת ב-AES-128 CBC + HMAC SHA256
        - מפתח באורך 32 bytes (256 bits)
        - כולל גם אימות (HMAC) - מזהה שינוי בנתונים

        @staticmethod: כי לא תלוי ב-instance של המחלקה

        שימוש: יצירת מפתח חדש לכל קובץ שמוצפן
        """
        # Fernet.generate_key(): יוצר מפתח אקראי מאובטח קריפטוגרפית
        # הפונקציה משתמשת ב-os.urandom() שהוא מקור entropy איכותי
        return Fernet.generate_key()

    @staticmethod
    def encrypt_file(file_path, key):
        """
        הצפנת קובץ עם מפתח AES (פשוט - ללא מפתח מוטמע)
        ===================================================
        מטרה: הצפנה בסיסית של קובץ
        פרמטרים:
            file_path (str): נתיב הקובץ להצפנה
            key (bytes): מפתח Fernet
        החזרה: str - נתיב הקובץ המוצפן

        הערה: פונקציה זו לא בשימוש במערכת הנוכחית
        משתמשים ב-encrypt_file_with_embedded_key במקום
        נשמרת לתאימות לאחור

        זרימה:
        1. בדיקת קיום קובץ
        2. קריאת נתוני הקובץ
        3. הצפנה עם Fernet
        4. שמירה עם סיומת .enc
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"הקובץ לא נמצא: {file_path}")

        try:
            # יצירת אובייקט Fernet עם המפתח
            fernet = Fernet(key)

            # קריאת כל הקובץ לזיכרון
            # 'rb' = read binary (קריאה בינארית)
            with open(file_path, "rb") as f:
                data = f.read()

            # הצפנת הנתונים
            # fernet.encrypt: ממיר cleartext ל-ciphertext
            encrypted = fernet.encrypt(data)

            # יצירת שם קובץ חדש עם סיומת .enc
            enc_path = file_path + ".enc"

            # שמירת הנתונים המוצפנים
            # 'wb' = write binary (כתיבה בינארית)
            with open(enc_path, "wb") as f:
                f.write(encrypted)

            logger.info(f"קובץ הוצפן בהצלחה: {enc_path}")
            return enc_path

        except Exception as e:
            logger.error(f"שגיאה בהצפנת קובץ: {e}")
            raise

    @staticmethod
    def encrypt_file_with_embedded_key(file_path, aes_key, encrypted_aes_key):
        """
        הצפנת קובץ עם הטמעת מפתח מוצפן
        ===================================
        מטרה: יצירת קובץ מוצפן עצמאי שמכיל את המפתח שלו
        פרמטרים:
            file_path (str): נתיב הקובץ המקורי
            aes_key (bytes): מפתח AES נקי (לשימוש מיידי)
            encrypted_aes_key (bytes): מפתח AES מוצפן ב-RSA (להטמעה)
        החזרה: str - נתיב הקובץ המוצפן

        מבנה הקובץ הסופי:
        [4 bytes: אורך המפתח המוצפן]
        [N bytes: המפתח המוצפן]
        [M bytes: הנתונים המוצפנים]

        יתרון: הקובץ עצמאי - ניתן להעביר אותו בלי תלות בשרת

        זרימה:
        1. קריאת קובץ מקורי (CLEARTEXT)
        2. הצפנה עם AES (CLEARTEXT → CIPHERTEXT)
        3. הוספת header עם המפתח המוצפן
        4. שמירה לקובץ .enc

        שימוש: הפונקציה הראשית להצפנה בפרויקט
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"הקובץ לא נמצא: {file_path}")

        try:
            # יצירת מצפין Fernet
            fernet = Fernet(aes_key)

            # קריאת הקובץ המקורי (CLEARTEXT - נתונים נקיים)
            with open(file_path, "rb") as f:
                data = f.read()

            # הצפנת הנתונים (CLEARTEXT → CIPHERTEXT)
            # זה הופך את הנתונים לבלתי קריאים
            encrypted_data = fernet.encrypt(data)

            # חישוב אורך המפתח המוצפן
            # נשמר בהתחלה כדי לדעת כמה bytes לקרוא בפענוח
            key_length = len(encrypted_aes_key)

            # יצירת שם קובץ מוצפן
            enc_path = file_path + ".enc"

            # כתיבת הקובץ המוצפן עם המבנה:
            with open(enc_path, "wb") as f:
                # 1. כתיבת אורך המפתח (4 bytes, big-endian)
                # to_bytes: ממיר int ל-bytes
                # 4: מספר בייטים
                # 'big': סדר הבייטים (תקן ברשת)
                f.write(key_length.to_bytes(4, byteorder='big'))

                # 2. כתיבת המפתח המוצפן
                f.write(encrypted_aes_key)

                # 3. כתיבת הנתונים המוצפנים (CIPHERTEXT)
                f.write(encrypted_data)

            logger.info(f"קובץ הוצפן עם מפתח מוטמע: {enc_path}")
            return enc_path

        except Exception as e:
            logger.error(f"שגיאה בהצפנת קובץ עם מפתח מוטמע: {e}")
            raise

    @staticmethod
    def decrypt_file(enc_path, key):
        """
        פענוח קובץ עם מפתח AES (פשוט - ללא מפתח מוטמע)
        ==================================================
        מטרה: פענוח בסיסי של קובץ מוצפן
        פרמטרים:
            enc_path (str): נתיב הקובץ המוצפן
            key (bytes): מפתח Fernet
        החזרה: str - נתיב הקובץ המפוענח

        הערה: לתאימות לאחור, לא בשימוש עיקרי

        זרימה:
        1. קריאת קובץ מוצפן
        2. פענוח עם Fernet
        3. שמירה עם סיומת _decrypted
        """
        if not os.path.exists(enc_path):
            raise FileNotFoundError(f"הקובץ המוצפן לא נמצא: {enc_path}")

        try:
            fernet = Fernet(key)

            # קריאת קובץ מוצפן
            with open(enc_path, 'rb') as f:
                encrypted = f.read()

            # פענוח הנתונים (CIPHERTEXT → CLEARTEXT)
            decrypted = fernet.decrypt(encrypted)

            # יצירת שם קובץ מפוענח
            # הסרת .enc ו הוספת _decrypted
            if enc_path.endswith('.enc'):
                base_path = enc_path[:-4]
                file_ext = os.path.splitext(base_path)[1]
                dec_path = base_path.replace(file_ext, f'_decrypted{file_ext}')
            else:
                dec_path = enc_path + '_decrypted'

            # שמירת קובץ מפוענח
            with open(dec_path, 'wb') as f:
                f.write(decrypted)

            logger.info(f"קובץ פוענח בהצלחה: {dec_path}")
            return dec_path

        except Exception as e:
            logger.error(f"שגיאה בפענוח קובץ: {e}")
            raise

    @staticmethod
    def decrypt_file_with_embedded_key(enc_path, client):
        """
        פענוח קובץ עם מפתח מוטמע
        ============================
        מטרה: פענוח קובץ שנוצר ב-encrypt_file_with_embedded_key
        פרמטרים:
            enc_path (str): נתיב הקובץ המוצפן
            client: אובייקט ClientGUI (לתקשורת עם שרת)
        החזרה: str - נתיב הקובץ המפוענח

        זרימה:
        1. קריאת header (אורך מפתח)
        2. קריאת מפתח מוצפן
        3. שליחת מפתח לשרת לפענוח
        4. קבלת מפתח AES נקי
        5. פענוח הנתונים (CIPHERTEXT → CLEARTEXT)
        6. שמירה לתיקיית Decrypted

        תקשורת:
        - שולח ב-CMD_GET_KEY עם קידומת EMBEDDED|
        - השרת מזהה ומפענח עם המפתח הפרטי שלו

        שימוש: הפונקציה הראשית לפענוח בפרויקט
        """
        if not os.path.exists(enc_path):
            raise FileNotFoundError(f"הקובץ המוצפן לא נמצא: {enc_path}")

        try:
            with open(enc_path, 'rb') as f:
                # קריאת 4 bytes ראשונים = אורך המפתח
                key_length_bytes = f.read(4)
                if len(key_length_bytes) < 4:
                    raise Exception("הקובץ לא מכיל מפתח מוטמע תקין")

                # המרת bytes למספר
                # from_bytes: ההפך מ-to_bytes
                key_length = int.from_bytes(key_length_bytes, byteorder='big')

                # קריאת המפתח המוצפן
                encrypted_aes_key = f.read(key_length)
                if len(encrypted_aes_key) < key_length:
                    raise Exception("שגיאה בקריאת המפתח המוטמע")

                # קריאת שאר הקובץ = הנתונים המוצפנים (CIPHERTEXT)
                encrypted_data = f.read()

            # שליחת בקשה לשרת לפענוח המפתח
            # EMBEDDED| = סימן לשרת שזה מפתח מוטמע (לא user_id)
            aes_key = client.send_recv(
                client.CMD_GET_KEY,
                b'EMBEDDED|' + encrypted_aes_key
            )

            # בדיקת תשובה מהשרת
            if not aes_key or b"No key" in aes_key or b"error" in aes_key.lower():
                raise Exception("השרת לא הצליח לפענח את המפתח")

            # פענוח הנתונים (CIPHERTEXT → CLEARTEXT)
            fernet = Fernet(aes_key)
            decrypted = fernet.decrypt(encrypted_data)

            # יצירת שם קובץ מפוענח
            if enc_path.endswith('.enc'):
                base_path = enc_path[:-4]
                file_ext = os.path.splitext(base_path)[1]
                dec_path = base_path.replace(file_ext, f'_decrypted{file_ext}')
            else:
                dec_path = enc_path + '_decrypted'

            # שמירת קובץ מפוענח (CLEARTEXT - קריא!)
            with open(dec_path, 'wb') as f:
                f.write(decrypted)

            logger.info(f"קובץ פוענח בהצלחה עם מפתח מוטמע: {dec_path}")
            return dec_path

        except Exception as e:
            logger.error(f"שגיאה בפענוח קובץ עם מפתח מוטמע: {e}")
            raise
