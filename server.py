import asyncio, hmac, json, os, secrets, threading, time, sqlite3, hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from flask import Flask, jsonify, render_template, request, session, redirect, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from fruitcraft.client import FruitCraftClient

ROOT=Path(__file__).resolve().parent
HISTORY=ROOT/"mine_history.json"
DB_PATH=ROOT/"mine_panel.db"
MIN_INTERVAL,MAX_INTERVAL=30,86400
app=Flask(__name__)
secret=ROOT/".flask_secret"
if secret.exists(): app.secret_key=secret.read_text().strip()
else:
    app.secret_key=secrets.token_urlsafe(48); secret.write_text(app.secret_key)
    try: secret.chmod(0o600)
    except OSError: pass
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE")=="1")
def db_connect():
    db=sqlite3.connect(DB_PATH); db.row_factory=sqlite3.Row; return db

def init_db():
    with db_connect() as db:
        db.execute("CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, code_hash TEXT UNIQUE NOT NULL, label TEXT DEFAULT '', duration_days INTEGER NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, redeemed_at TEXT, note TEXT DEFAULT '')")
        db.execute("CREATE TABLE IF NOT EXISTS mine_history (id INTEGER PRIMARY KEY AUTOINCREMENT, subscription_id INTEGER NOT NULL, time TEXT NOT NULL, gold INTEGER NOT NULL, balance INTEGER NOT NULL)")

def code_hash(code): return hashlib.sha256(code.strip().upper().encode()).hexdigest()
def is_admin(): return bool(session.get("admin_id"))
def subscription_row():
    sid=session.get("subscription_id")
    if not sid:return None
    now=datetime.now(timezone.utc).isoformat()
    with db_connect() as db: return db.execute("SELECT * FROM subscriptions WHERE id=? AND active=1 AND expires_at>?",(sid,now)).fetchone()
def csrf_valid():
    data=request.get_json(silent=True) or {}
    token=request.headers.get("X-CSRF-Token") or request.form.get("csrf") or data.get("csrf","")
    return bool(session.get("csrf")) and hmac.compare_digest(str(token),str(session.get("csrf")))

init_db()
# Each subscription has its own game client, player state, timer and history.
from types import SimpleNamespace

def new_state():
    return SimpleNamespace(client=None, player=None, connected=False, captcha_required=False,
        auto_enabled=False, auto_interval=180, auto_thread=None, auto_stop=threading.Event(),
        last_result=None, last_error=None, last_status_refresh=0.0, lock=threading.RLock())

_states = {}
_states_lock = threading.RLock()
def get_state(sid=None):
    if sid is None:
        sid=session.get("subscription_id")
    if not sid:
        return None
    with _states_lock:
        return _states.setdefault(int(sid), new_state())

def close_state(st):
    stop_auto(st)
    old=st.client
    st.client=st.player=None
    st.connected=st.captcha_required=False
    st.last_result=st.last_error=None
    st.last_status_refresh=0.0
    if old is not None:
        try: run(old.aclose())
        except Exception: pass

init_db()
loop=asyncio.new_event_loop(); ready=threading.Event()
def loop_main():
    asyncio.set_event_loop(loop); ready.set(); loop.run_forever()
threading.Thread(target=loop_main,daemon=True).start(); ready.wait(10)
async_lock=asyncio.Lock()
def run(coro,timeout=120):
    return asyncio.run_coroutine_threadsafe(coro,loop).result(timeout=timeout)

def csrf_check():
    data=request.get_json(silent=True) or {}
    token=request.headers.get("X-CSRF-Token") or request.form.get("csrf") or data.get("csrf","")
    if not session.get("csrf") or not hmac.compare_digest(str(token),str(session.get("csrf"))):
        return jsonify(ok=False,error="درخواست نامعتبر است؛ صفحه را تازه‌سازی کنید."),403
    return None

def status(st):
    p=st.player
    if not st.connected or p is None: return {"connected":False,"auto":st.auto_enabled}
    return {"connected":True,"name":getattr(p,"name","نامشخص"),"gold":getattr(p,"gold",0),
      "level":getattr(p,"gold_building_level",0),"extraction":getattr(p,"gold_collection_extraction",0),
      "collect_allowed":bool(getattr(p,"gold_collection_allowed",False)),
      "collect_at":getattr(p,"gold_collection_allowed_at",0),"server_now":getattr(p,"now",0),
      "captcha":st.captcha_required,"auto":st.auto_enabled,"interval":st.auto_interval,
      "last_result":st.last_result,"last_error":st.last_error}

def history_read(sid):
    with db_connect() as db:
        rows=db.execute("SELECT time,gold,balance FROM mine_history WHERE subscription_id=? ORDER BY id DESC LIMIT 100",(sid,)).fetchall()
    return [dict(x) for x in rows]

def history_add(sid,gold,balance):
    with db_connect() as db:
        db.execute("INSERT INTO mine_history(subscription_id,time,gold,balance) VALUES(?,?,?,?)",
          (sid,datetime.now().astimezone().isoformat(timespec="seconds"),int(gold or 0),int(balance or 0)))
        db.execute("DELETE FROM mine_history WHERE subscription_id=? AND id NOT IN (SELECT id FROM mine_history WHERE subscription_id=? ORDER BY id DESC LIMIT 100)",(sid,sid))

async def refresh_game(st):
    if st.client is None or not st.connected or not st.client.login_options: raise RuntimeError("حساب بازی متصل نیست.")
    async with async_lock: fresh=await st.client.load_player_with_options(st.client.login_options)
    with st.lock: st.player=fresh; st.captcha_required=bool(getattr(fresh,"needs_captcha",False)); st.last_error=None
    return status(st)

async def collect_game(st,sid):
    s=await refresh_game(st)
    if s.get("captcha"):
        stop_auto(st); return {"ok":False,"captcha":True,"message":"CAPTCHA لازم است؛ معدن خودکار متوقف شد."}
    if not s.get("collect_allowed"): return {"ok":False,"message":"سرور بازی هنوز اجازه برداشت نداده است.","game":s}
    async with async_lock: r=await st.client.collect_gold()
    amount=int(getattr(r,"collected_gold",0) or 0); balance=int(getattr(r,"player_gold",0) or 0)
    needs=bool(getattr(r,"needs_captcha",False))
    with st.lock:
        st.captcha_required=needs
        if amount>0 and not needs:
            try:
                st.player.gold=balance
                st.player.gold_collection_allowed=bool(getattr(r,"gold_collection_allowed",False))
                st.player.gold_collection_allowed_at=getattr(r,"gold_collection_allowed_at",0)
                st.player.gold_collection_extraction=getattr(r,"gold_collection_extraction",0)
            except Exception: pass
            history_add(sid,amount,balance)
        st.last_result={"collected_gold":amount,"player_gold":balance,"captcha":needs,
          "collect_allowed":bool(getattr(r,"gold_collection_allowed",False)),"time":datetime.now().astimezone().isoformat(timespec="seconds")}
        st.last_error=None
    if needs:
        stop_auto(st); return {"ok":False,"captcha":True,"message":"CAPTCHA درخواست شده؛ معدن خودکار متوقف شد.","result":st.last_result}
    if amount<=0:return {"ok":False,"message":"سرور برداشت موفقی گزارش نکرد.","result":st.last_result}
    return {"ok":True,"message":f"برداشت موفق: {amount} طلا","result":st.last_result,"game":status(st)}

def stop_auto(st):
    st.auto_stop.set()
    with st.lock: st.auto_enabled=False

def auto_worker(st,sid):
    while not st.auto_stop.wait(st.auto_interval):
        now=datetime.now(timezone.utc).isoformat()
        with db_connect() as db:
            valid=db.execute("SELECT 1 FROM subscriptions WHERE id=? AND active=1 AND expires_at>?",(sid,now)).fetchone()
        if not valid:
            stop_auto(st)
            break
        with st.lock:
            if not st.auto_enabled: break
        try:
            result=run(collect_game(st,sid),150)
            if result.get("captcha"): break
        except Exception as e:
            with st.lock: st.last_error=type(e).__name__
            break
    with st.lock: st.auto_enabled=False

def start_auto(st,sid,seconds):
    if not st.connected or st.player is None:return False,"ابتدا وارد حساب شوید."
    if st.captcha_required:return False,"ابتدا CAPTCHA را در بازی برطرف کنید."
    if not MIN_INTERVAL<=seconds<=MAX_INTERVAL:return False,f"زمان باید بین {MIN_INTERVAL} تا {MAX_INTERVAL} ثانیه باشد."
    stop_auto(st); st.auto_stop.clear()
    with st.lock: st.auto_interval=seconds; st.auto_enabled=True
    st.auto_thread=threading.Thread(target=auto_worker,args=(st,sid),daemon=True); st.auto_thread.start()
    return True,f"معدن فعال شد؛ بررسی هر {seconds} ثانیه. برداشت فقط با اجازه سرور انجام می‌شود."

@app.before_request
def init_csrf():
    if "csrf" not in session: session["csrf"]=secrets.token_urlsafe(32)

@app.get("/")
def index(): return render_template("index.html",csrf=session["csrf"],min_interval=MIN_INTERVAL,subscription=subscription_row())

@app.post("/api/activate")
def api_activate():
    bad=csrf_check()
    if bad: return bad
    code=str((request.get_json(silent=True) or {}).get("code","")).strip()
    if not code or len(code)>100:return jsonify(ok=False,error="کد اشتراک را وارد کنید."),400
    now=datetime.now(timezone.utc).isoformat()
    with db_connect() as db: row=db.execute("SELECT id FROM subscriptions WHERE code_hash=? AND active=1 AND expires_at>?",(code_hash(code),now)).fetchone()
    if not row:return jsonify(ok=False,error="کد اشتراک نامعتبر، غیرفعال یا منقضی شده است."),401
    # Do not let a browser switch subscriptions while retaining an old game connection.
    old_id=session.get("subscription_id")
    if old_id and int(old_id)!=int(row["id"]): close_state(get_state(old_id))
    session["subscription_id"]=row["id"]
    with db_connect() as db: db.execute("UPDATE subscriptions SET redeemed_at=COALESCE(redeemed_at,?) WHERE id=?",(now,row["id"]))
    return jsonify(ok=True,message="اشتراک فعال شد. حالا حساب بازی را متصل کنید.")

@app.get("/admin")
def admin_home(): return redirect(url_for("admin_dashboard" if is_admin() else "admin_login"))
@app.route("/admin/login",methods=["GET","POST"])
def admin_login():
    if request.method=="GET":return render_template("admin_login.html",csrf=session["csrf"])
    bad=csrf_check()
    if bad:return "درخواست نامعتبر است.",403
    username=request.form.get("username","").strip(); password=request.form.get("password","")
    with db_connect() as db: row=db.execute("SELECT id,password_hash FROM admins WHERE username=?",(username,)).fetchone()
    if not row or not check_password_hash(row["password_hash"],password):return render_template("admin_login.html",csrf=session["csrf"],error="نام کاربری یا رمز عبور اشتباه است."),401
    session.clear();session["admin_id"]=row["id"];session["csrf"]=secrets.token_urlsafe(32)
    return redirect(url_for("admin_dashboard"))
@app.get("/admin/dashboard")
def admin_dashboard():
    if not is_admin():return redirect(url_for("admin_login"))
    now=datetime.now(timezone.utc).isoformat()
    with db_connect() as db:
        total=db.execute("SELECT COUNT(*) FROM subscriptions").fetchone()[0]
        active=db.execute("SELECT COUNT(*) FROM subscriptions WHERE active=1 AND expires_at>?",(now,)).fetchone()[0]
        rows=db.execute("SELECT id,label,duration_days,created_at,expires_at,active,redeemed_at,note FROM subscriptions ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("admin_dashboard.html",csrf=session["csrf"],total=total,active=active,rows=rows,new_code=session.pop("new_subscription_code",None),now=now)
@app.post("/admin/subscription/create")
def admin_create_subscription():
    if not is_admin():return redirect(url_for("admin_login"))
    bad=csrf_check()
    if bad:return "درخواست نامعتبر است.",403
    try: days=int(request.form.get("days","7"))
    except ValueError: days=0
    if not 1<=days<=36500:return "مدت اشتراک باید بین ۱ تا ۳۶۵۰۰ روز باشد.",400
    label=request.form.get("label","").strip()[:80]; note=request.form.get("note","").strip()[:200]
    now=datetime.now(timezone.utc); expires=now+timedelta(days=days)
    code="FC-"+secrets.token_urlsafe(12).replace("-","").replace("_","").upper()
    with db_connect() as db:db.execute("INSERT INTO subscriptions(code_hash,label,duration_days,created_at,expires_at,active,note) VALUES(?,?,?,?,?,1,?)",(code_hash(code),label,days,now.isoformat(),expires.isoformat(),note))
    session["new_subscription_code"]=code
    return redirect(url_for("admin_dashboard"))
@app.post("/admin/subscription/<int:sub_id>/toggle")
def admin_toggle_subscription(sub_id):
    if not is_admin():return redirect(url_for("admin_login"))
    bad=csrf_check()
    if bad:return "درخواست نامعتبر است.",403
    with db_connect() as db:
        row=db.execute("SELECT active FROM subscriptions WHERE id=?",(sub_id,)).fetchone()
        if row:
            new_active=0 if row["active"] else 1
            db.execute("UPDATE subscriptions SET active=? WHERE id=?",(new_active,sub_id))
            if not new_active:
                with _states_lock: st=_states.get(sub_id)
                if st: close_state(st)
    return redirect(url_for("admin_dashboard"))
@app.post("/admin/logout")
def admin_logout():
    bad=csrf_check()
    if bad:return "درخواست نامعتبر است.",403
    session.clear();return redirect(url_for("admin_login"))

@app.get("/api/status")
def api_status():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,subscription=False,error="ابتدا کد اشتراک معتبر را فعال کنید."),401
    st=get_state(sub["id"])
    if st.connected and st.client is not None and time.monotonic()-st.last_status_refresh>=STATUS_REFRESH_TTL:
        st.last_status_refresh=time.monotonic()
        try: run(refresh_game(st),timeout=45)
        except Exception as e: st.last_error=type(e).__name__
    return jsonify(ok=True,game=status(st))
@app.get("/api/history")
def api_history():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,error="اشتراک معتبر نیست."),401
    return jsonify(history=history_read(sub["id"]))
@app.post("/api/login")
def api_login():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,error="ابتدا اشتراک معتبر را فعال کنید."),401
    bad=csrf_check()
    if bad:return bad
    st=get_state(sub["id"])
    key=str((request.get_json(silent=True) or {}).get("restore_key","")).strip()
    if not key or len(key)>500:return jsonify(ok=False,error="Restore Key نامعتبر است."),400
    close_state(st); new=FruitCraftClient()
    try:
        fresh=run(new.load_player(key),150)
        if fresh is None or not getattr(fresh,"id",None):raise RuntimeError("اطلاعات بازیکن دریافت نشد.")
        st.client=new; st.player=fresh; st.connected=True
        st.captcha_required=bool(getattr(fresh,"needs_captcha",False));st.last_result=st.last_error=None
        st.last_status_refresh=time.monotonic()
        return jsonify(ok=True,message="اتصال موفق بود.",game=status(st))
    except Exception as e:
        try:run(new.aclose())
        except Exception:pass
        return jsonify(ok=False,error=f"اتصال ناموفق بود ({type(e).__name__})."),502
@app.post("/api/refresh")
def api_refresh():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,error="اشتراک معتبر نیست."),401
    bad=csrf_check()
    if bad:return bad
    try:return jsonify(ok=True,game=run(refresh_game(get_state(sub["id"]))))
    except Exception as e:return jsonify(ok=False,error=f"به‌روزرسانی ناموفق بود ({type(e).__name__})."),502
@app.post("/api/collect")
def api_collect():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,error="اشتراک معتبر نیست."),401
    bad=csrf_check()
    if bad:return bad
    try:return jsonify(run(collect_game(get_state(sub["id"]),sub["id"])))
    except Exception as e:return jsonify(ok=False,error=f"برداشت ناموفق بود ({type(e).__name__})."),502
@app.post("/api/auto/start")
def api_auto_start():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,error="اشتراک معتبر نیست."),401
    bad=csrf_check()
    if bad:return bad
    try:seconds=int((request.get_json(silent=True) or {}).get("seconds",180))
    except (TypeError,ValueError):return jsonify(ok=False,message="زمان نامعتبر است."),400
    ok,msg=start_auto(get_state(sub["id"]),sub["id"],seconds)
    return jsonify(ok=ok,message=msg),(200 if ok else 400)
@app.post("/api/auto/stop")
def api_auto_stop():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,error="اشتراک معتبر نیست."),401
    bad=csrf_check()
    if bad:return bad
    stop_auto(get_state(sub["id"]))
    return jsonify(ok=True,message="معدن خودکار متوقف شد.")
@app.post("/api/logout")
def api_logout():
    sub=subscription_row()
    if not sub:return jsonify(ok=False,error="اشتراک معتبر نیست."),401
    bad=csrf_check()
    if bad:return bad
    close_state(get_state(sub["id"]))
    return jsonify(ok=True,message="از حساب بازی خارج شدید.")
@app.get("/health")
def health():return jsonify(status="online")
if __name__=="__main__":
    host=os.getenv("FRUITCRAFT_HOST","127.0.0.1");port=int(os.getenv("PORT","8765"))
    print(f"FruitCraft Mine Web: http://{host}:{port}")
    app.run(host=host,port=port,debug=False,threaded=True)
