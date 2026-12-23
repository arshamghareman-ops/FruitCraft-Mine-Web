from getpass import getpass
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash
from server import db_connect, init_db

init_db()
print("\nFruitCraft Mine Web - ساخت مدیر\n")
username=input("نام کاربری مدیر: ").strip()
if len(username)<3: raise SystemExit("نام کاربری باید حداقل ۳ کاراکتر باشد.")
password=getpass("رمز عبور (حداقل ۱۲ کاراکتر): ")
confirm=getpass("تکرار رمز عبور: ")
if len(password)<12: raise SystemExit("رمز عبور باید حداقل ۱۲ کاراکتر باشد.")
if password!=confirm: raise SystemExit("رمزها یکسان نیستند.")
with db_connect() as db:
    if db.execute("SELECT 1 FROM admins WHERE username=?",(username,)).fetchone():
        raise SystemExit("این نام کاربری قبلاً وجود دارد.")
    db.execute("INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?)",(username,generate_password_hash(password),datetime.now(timezone.utc).isoformat()))
print("\nمدیر با موفقیت ساخته شد. ورود از مسیر /admin/login")
