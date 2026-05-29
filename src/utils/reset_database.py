# reset_database.py
"""
כלי איפוס מסד נתונים
======================
מטרה: מחיקה ויצירה מחדש של מסד הנתונים
שימוש: פתרון בעיות, התחלה מחדש, ניקוי
ראה README: סעיף 11
"""

# ==========================================
# Imports - הסבר מפורט
# ==========================================

# os - מערכת הפעלה
# מטרה: בדיקת קיום קבצים ומחיקתם
# שימוש: os.path.exists(), os.remove()
# ראה README: סעיף 7.6
import os

# sys - מערכת Python
# מטרה: יציאה מהתוכנית
# שימוש: sys.exit()
# ראה README: סעיף 7.6
import sys

project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(project_root, 'core'))
from database_manager import DatabaseManager


def reset_database():
    """
    איפוס מסד נתונים
    ==================
    מטרה: מחיקת kms_database.db ויצירה מחדש
    פרמטרים: אין
    החזרה: bool - True אם הצליח

    שימושים:
    1. פתרון שגיאות "no such column"
    2. התחלה מחדש (מחיקת כל המשתמשים)
    3. ניקוי לפני פרסום

    זרימה:
    1. הצגת כותרת
    2. בדיקת קיום קובץ
    3. בקשת אישור ממשתמש
    4. מחיקה אם אושר
    5. הודעת הצלחה/כישלון
    """
    # שם קובץ מסד הנתונים
    # חייב להיות זהה ל-DatabaseManager
    db_file = os.path.join(project_root, 'data', 'kms_database.db')

    # כותרת
    print("=" * 50)
    print("   איפוס מסד נתונים KMS")
    print("=" * 50)
    print()

    # בדיקת קיום
    # os.path.exists(): True אם הקובץ קיים
    if os.path.exists(db_file):
        print(f"✓ נמצא מסד נתונים: {db_file}")
        print()
        print("⚠️  אזהרה: פעולה זו תמחק את כל המשתמשים והמפתחות!")
        print()

        # בקשת אישור
        # input(): קבלת קלט מהמשתמש
        # strip(): הסרת רווחים
        # lower(): המרה לאותיות קטנות
        response = input("האם אתה בטוח? (כן/לא): ").strip().lower()

        # בדיקת תשובה
        # תומך ב: כן, yes, y, ken
        if response in ['כן', 'yes', 'y', 'ken']:
            try:
                for path in [db_file, db_file + '-wal', db_file + '-shm']:
                    if os.path.exists(path):
                        os.remove(path)

                db = DatabaseManager(db_file)
                db.close()

                print()
                print("✓ מסד הנתונים אופס ונוצר מחדש עם כל הטבלאות")
                print()
                print("כעת הפעל את השרת: python server_kms.py")
                print("=" * 50)
                return True

            except Exception as e:
                # שגיאה במחיקה
                # עלולה לקרות אם:
                # 1. השרת רץ ומחזיק את הקובץ
                # 2. אין הרשאות
                # 3. הקובץ לא קיים יותר
                print()
                print(f"✗ שגיאה במחיקת הקובץ: {e}")
                print("✗ וודא שהשרת לא רץ ונסה שוב")
                print()
                print("טיפ: סגור את server_kms.py ונסה שוב")
                return False
        else:
            # ביטול
            print()
            print("✗ הפעולה בוטלה")
            print("✗ מסד הנתונים נשאר ללא שינוי")
            return False
    else:
        # הקובץ לא קיים
        print(f"✓ לא נמצא מסד נתונים קיים")
        db = DatabaseManager(db_file)
        db.close()
        print("✓ נוצר מסד נתונים נקי עם כל הטבלאות")
        print()
        print("כעת הפעל את השרת: python server_kms.py")
        print("=" * 50)
        return True


def main():
    """
    פונקציה ראשית
    ==============
    מטרה: הרצת התוכנית עם טיפול בשגיאות
    פרמטרים: אין
    החזרה: אין

    KeyboardInterrupt:
    - נזרק כאשר לוחצים Ctrl+C
    - מאפשר ביטול בטוח
    """
    try:
        # הרצת האיפוס
        success = reset_database()

        # המתנה ללחיצת Enter
        # input(): חוסם עד שמקלידים משהו
        # מאפשר למשתמש לקרוא את ההודעות לפני סגירת החלון
        input("\nלחץ Enter לסיום...")

        # יציאה עם קוד מתאים
        # sys.exit(0): יציאה רגילה (הצלחה)
        # sys.exit(1): יציאה עם שגיאה
        sys.exit(0 if success else 1)

    except KeyboardInterrupt:
        # Ctrl+C נלחץ
        print("\n\n✗ התוכנית בוטלה על ידי המשתמש")
        sys.exit(1)

    except Exception as e:
        # שגיאה לא צפויה
        print(f"\n✗ שגיאה לא צפויה: {e}")
        input("\nלחץ Enter לסיום...")
        sys.exit(1)


# ==========================================
# נקודת כניסה ראשית
# ==========================================
if __name__ == "__main__":
    """
    הרצה ראשית
    ===========
    __name__ == "__main__":
    - מתבצע רק כאשר מריצים את הקובץ ישירות
    - לא מתבצע כאשר מייבאים את הקובץ כמודול

    שימוש:
    python reset_database.py
    """
    main()
