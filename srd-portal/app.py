"""HomeRO portal: server monitor, account and character lists, sign-up, password change,
and GM-only editors for rates and per-player autoloot.

Runs on the home LAN next to rAthena, reads and writes its database, and reads its
config files and systemd state. Configuration comes from environment variables
(see README.md).
"""

import hashlib
import hmac
import logging
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from functools import lru_cache, wraps
from pathlib import Path

import pymysql
from flask import Flask, abort, g, redirect, render_template, request, session

app = Flask(__name__)
log = logging.getLogger("srd-portal")
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

# Signs the session cookie. deploy.sh generates it into ~/.srd-portal.env.
app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    SESSION_COOKIE_NAME="srd_session",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=16 * 1024,
)

DB = dict(
    host=os.environ.get("DB_HOST", "127.0.0.1"),
    port=int(os.environ.get("DB_PORT", "3306")),
    user=os.environ.get("DB_USER", "ragnarok"),
    password=os.environ["DB_PASS"],
    database=os.environ.get("DB_NAME", "ragnarok"),
    charset="utf8mb4",
    autocommit=True,
)
SERVER_NAME = os.environ.get("SERVER_NAME", "HomeRO")
SERVER_IP = os.environ.get("SERVER_IP", "192.168.47.131")
RATHENA_DIR = Path(os.environ.get("RATHENA_DIR", Path(__file__).resolve().parent.parent))

# rAthena limits: userid varchar(23), user_pass varchar(32).
USERID_RE = re.compile(r"^[A-Za-z0-9_]{4,23}$")
PASS_MIN, PASS_MAX = 6, 32
# Accounts below this id are server accounts (s1 and friends); never show or touch them.
FIRST_PLAYER_ID = 2000000

# conf/groups.yml: id -> (name, level). Level 1+ can use GM commands.
GROUPS = {
    0: ("Player", 0), 1: ("Super Player", 0), 2: ("Support", 1),
    3: ("Script Manager", 1), 4: ("Event Manager", 1), 5: ("VIP", 0),
    10: ("Law Enforcement", 2), 99: ("Admin", 99),
}

JOBS = {
    0: "Novice", 1: "Swordman", 2: "Magician", 3: "Archer", 4: "Acolyte",
    5: "Merchant", 6: "Thief", 7: "Knight", 8: "Priest", 9: "Wizard",
    10: "Blacksmith", 11: "Hunter", 12: "Assassin", 13: "Knight (Peco)",
    14: "Crusader", 15: "Monk", 16: "Sage", 17: "Rogue", 18: "Alchemist",
    19: "Bard", 20: "Dancer", 21: "Crusader (Peco)", 22: "Wedding",
    23: "Super Novice", 24: "Gunslinger", 25: "Ninja", 26: "Xmas",
    4001: "High Novice", 4002: "High Swordman", 4003: "High Magician",
    4004: "High Archer", 4005: "High Acolyte", 4006: "High Merchant",
    4007: "High Thief", 4008: "Lord Knight", 4009: "High Priest",
    4010: "High Wizard", 4011: "Whitesmith", 4012: "Sniper",
    4013: "Assassin Cross", 4014: "Lord Knight (Peco)", 4015: "Paladin",
    4016: "Champion", 4017: "Professor", 4018: "Stalker", 4019: "Creator",
    4020: "Clown", 4021: "Gypsy", 4022: "Paladin (Peco)",
    4045: "Super Baby", 4046: "Taekwon", 4047: "Star Gladiator",
    4048: "Star Gladiator (Union)", 4049: "Soul Linker",
}
for _i, _base in enumerate(["Novice", "Swordman", "Magician", "Archer", "Acolyte",
                            "Merchant", "Thief", "Knight", "Priest", "Wizard",
                            "Blacksmith", "Hunter", "Assassin", "Knight (Peco)",
                            "Crusader", "Monk", "Sage", "Rogue", "Alchemist",
                            "Bard", "Dancer", "Crusader (Peco)"]):
    JOBS[4023 + _i] = f"Baby {_base}"

SERVICES = [("login", "rathena-login", 6900), ("char", "rathena-char", 6121),
            ("map", "rathena-map", 5121), ("database", "mariadb", 3306)]

RATE_KEYS = [
    ("base_exp_rate", "EXP (Base)"), ("job_exp_rate", "EXP (Job)"),
    ("item_rate_common", "Drop ของทั่วไป"), ("item_rate_heal", "Drop ยา"),
    ("item_rate_use", "Drop ของใช้"), ("item_rate_equip", "Drop อุปกรณ์"),
    ("item_rate_card", "Drop การ์ด"), ("item_rate_mvp", "Drop MVP"),
]

# Simple in-memory throttle for the forms: at most N attempts per IP per window.
WINDOW_SEC, MAX_ATTEMPTS = 300, 10
_attempts = defaultdict(deque)


def throttled(key):
    now = time.monotonic()
    q = _attempts[key]
    while q and now - q[0] > WINDOW_SEC:
        q.popleft()
    if len(q) >= MAX_ATTEMPTS:
        return True
    q.append(now)
    return False


def db():
    return pymysql.connect(**DB, cursorclass=pymysql.cursors.DictCursor)


def query(sql, args=()):
    with db() as conn, conn.cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchall()


def render(template, **kw):
    return render_template(template, server_name=SERVER_NAME, active=request.endpoint,
                           admin_user=session.get("admin_user"), **kw)


# ---------- CSRF and GM login ----------

# Only Admin (group 99) may sign in to the admin pages.
ADMIN_GROUP = 99


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    """Every POST must carry the token from this session's forms."""
    if request.method != "POST":
        return
    sent = request.form.get("csrf_token", "").encode()
    want = session.get("csrf", "").encode()
    if not want or not secrets.compare_digest(sent, want):
        abort(400, "ฟอร์มหมดอายุหรือไม่ถูกต้อง โหลดหน้าใหม่แล้วลองอีกครั้ง")


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def http_error(e):
    return render("error.html", code=e.code, message=e.description), e.code


def pw_tag(user_pass):
    """Ties a session to the account's current password without storing it in the cookie."""
    return hmac.new(app.secret_key.encode(), user_pass.encode(), hashlib.sha256).hexdigest()[:32]


def is_admin_row(row, now=None):
    now = now or int(time.time())
    return (row["account_id"] >= FIRST_PLAYER_ID and row["sex"] != "S"
            and row["group_id"] == ADMIN_GROUP and row["state"] == 0
            and not (row["unban_time"] and row["unban_time"] > now))


def current_admin():
    """The signed-in GM, re-checked against the database on every request."""
    aid = session.get("admin_id")
    if not aid:
        return None
    rows = query("SELECT account_id, userid, user_pass, sex, group_id, state, unban_time "
                 "FROM login WHERE account_id = %s", (aid,))
    row = rows[0] if rows else None
    if (not row or not is_admin_row(row)
            or not secrets.compare_digest(pw_tag(row["user_pass"]).encode(),
                                          session.get("pw", "").encode())):
        for k in ("admin_id", "admin_user", "pw"):
            session.pop(k, None)
        return None
    return row


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        g.admin = current_admin()
        if g.admin is None:
            return redirect(f"/login?next={request.path}")
        return view(*args, **kwargs)
    return wrapper


def safe_next(target):
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/admin/rates"


# ---------- helpers for the monitor pages ----------

def group_info(gid):
    name, level = GROUPS.get(gid, (f"Group {gid}", 1 if gid else 0))
    return {"id": gid, "name": name, "is_gm": level >= 1}


def account_status(row, now):
    if row["state"] == 5:
        return "ban ถาวร"
    if row["state"]:
        return f"ระงับ (state {row['state']})"
    if row["unban_time"] and row["unban_time"] > now:
        return "ban ชั่วคราว"
    return "ปกติ"


def service_states():
    names = [s[1] for s in SERVICES]
    try:
        out = subprocess.run(
            ["systemctl", "show", "-p", "Id,ActiveState,ActiveEnterTimestamp", *names],
            capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        out = ""
    info = {}
    for block in out.strip().split("\n\n"):
        d = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if "Id" in d:
            info[d["Id"].removesuffix(".service")] = d
    result = []
    for label, unit, port in SERVICES:
        d = info.get(unit, {})
        result.append({"label": label, "unit": unit, "port": port,
                       "up": d.get("ActiveState") == "active",
                       "state": d.get("ActiveState", "unknown"),
                       "since": d.get("ActiveEnterTimestamp", "")})
    return result


def host_stats():
    stats = {}
    try:
        load = Path("/proc/loadavg").read_text().split()[:3]
        stats["load"] = " / ".join(load)
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, v = line.split(":", 1)
            mem[k] = int(v.split()[0])
        total, avail = mem["MemTotal"], mem["MemAvailable"]
        stats["mem"] = f"{(total - avail) / 1048576:.1f} / {total / 1048576:.1f} GB"
        stats["mem_pct"] = round((total - avail) * 100 / total)
        up = float(Path("/proc/uptime").read_text().split()[0])
        stats["uptime"] = f"{int(up // 86400)} วัน {int(up % 86400 // 3600)} ชม."
    except (OSError, ValueError, KeyError):
        pass
    try:
        du = shutil.disk_usage("/")
        stats["disk"] = f"{du.used / 1e9:.1f} / {du.total / 1e9:.1f} GB"
        stats["disk_pct"] = round(du.used * 100 / du.total)
    except OSError:
        pass
    try:
        t = int(Path("/sys/class/thermal/thermal_zone0/temp").read_text()) / 1000
        stats["temp"] = f"{t:.0f} °C"
    except (OSError, ValueError):
        pass
    return stats


def read_conf_values(files, keys):
    """Read `key: value` lines from rAthena conf files; later files win."""
    values = {}
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            line = line.split("//", 1)[0].strip()
            if ":" not in line:
                continue
            k, v = (s.strip() for s in line.split(":", 1))
            if k in keys:
                values[k] = v
    return values


def server_settings():
    conf = RATHENA_DIR / "conf"
    battle = sorted((conf / "battle").glob("*.conf")) + [conf / "import" / "battle_conf.txt"]
    rates = read_conf_values(battle, {k for k, _ in RATE_KEYS})
    rate_rows = []
    for key, label in RATE_KEYS:
        raw = rates.get(key)
        if raw is None:
            continue
        try:
            shown = f"x{int(raw) / 100:g}"
        except ValueError:
            shown = raw
        rate_rows.append({"label": label, "key": key, "value": shown})
    char = read_conf_values([conf / "char_athena.conf", conf / "import" / "char_conf.txt"],
                            {"start_point_pre", "server_name"})
    packetver = mode = None
    try:
        cfg = (RATHENA_DIR / "src" / "map" / "Makefile").read_text()
        if m := re.search(r"PACKETVER=(\d+)", cfg):
            packetver = m.group(1)
        mode = "Pre-renewal" if "-DPRERE" in cfg else "Renewal"
    except OSError:
        pass
    # Local build overrides, set in the source instead of through ./configure.
    try:
        custom = (RATHENA_DIR / "src" / "custom" / "defines_pre.hpp").read_text()
        if m := re.search(r"^\s*#define\s+PACKETVER\s+(\d+)", custom, re.M):
            packetver = m.group(1)
        if re.search(r"^\s*#define\s+PRERE\b", custom, re.M):
            mode = "Pre-renewal"
    except OSError:
        pass
    return {"rates": rate_rows, "start_point": char.get("start_point_pre"),
            "packetver": packetver, "mode": mode}


# ---------- monitor pages ----------

@app.get("/download", strict_slashes=False)
def download():
    return render("download.html")


@app.get("/")
def dashboard():
    now = int(time.time())
    accounts = query(
        "SELECT l.account_id, l.userid, l.group_id, l.lastlogin, l.state, l.unban_time, "
        "COUNT(c.char_id) AS chars, COALESCE(MAX(c.online), 0) AS online "
        "FROM login l LEFT JOIN `char` c ON c.account_id = l.account_id "
        "WHERE l.account_id >= %s AND l.sex <> 'S' GROUP BY l.account_id ORDER BY l.account_id",
        (FIRST_PLAYER_ID,))
    for a in accounts:
        a["group"] = group_info(a["group_id"])
        a["status"] = account_status(a, now)
    online = query(
        "SELECT c.name, c.class, c.base_level, c.job_level, c.last_map, l.userid "
        "FROM `char` c JOIN login l ON l.account_id = c.account_id "
        "WHERE c.online = 1 ORDER BY c.name")
    for c in online:
        c["job"] = JOBS.get(c["class"], f"Job {c['class']}")
    totals = query("SELECT COUNT(*) AS n FROM `char`")[0]["n"]
    return render("dashboard.html",
                  services=service_states(), host=host_stats(),
                  accounts=accounts, online=online, total_chars=totals,
                  gm_count=sum(a["group"]["is_gm"] for a in accounts),
                  updated=datetime.now().strftime("%H:%M:%S"))


@app.get("/accounts")
def accounts_page():
    now = int(time.time())
    rows = query(
        "SELECT l.account_id, l.userid, l.sex, l.group_id, l.state, l.unban_time, "
        "l.logincount, l.lastlogin, l.last_ip, "
        "COUNT(c.char_id) AS chars, COALESCE(MAX(c.online), 0) AS online "
        "FROM login l LEFT JOIN `char` c ON c.account_id = l.account_id "
        "WHERE l.account_id >= %s AND l.sex <> 'S' GROUP BY l.account_id ORDER BY l.account_id",
        (FIRST_PLAYER_ID,))
    for a in rows:
        a["group"] = group_info(a["group_id"])
        a["status"] = account_status(a, now)
    return render("accounts.html", accounts=rows)


@app.get("/characters")
def characters_page():
    rows = query(
        "SELECT c.char_id, c.name, c.class, c.base_level, c.job_level, c.zeny, "
        "c.last_map, c.last_x, c.last_y, c.online, l.userid "
        "FROM `char` c JOIN login l ON l.account_id = c.account_id "
        "ORDER BY c.online DESC, c.base_level DESC, c.name")
    for c in rows:
        c["job"] = JOBS.get(c["class"], f"Job {c['class']}")
    return render("characters.html", chars=rows)


@app.get("/server")
def server_page():
    return render("server.html", services=service_states(), host=host_stats(),
                  settings=server_settings(), server_ip=SERVER_IP)


# ---------- forms ----------

def check_password(pw, confirm):
    if len(pw) < PASS_MIN or len(pw) > PASS_MAX:
        return f"รหัสผ่านต้องยาว {PASS_MIN}–{PASS_MAX} ตัวอักษร"
    if not pw.isascii() or not pw.isprintable():
        return "รหัสผ่านใช้ได้เฉพาะตัวอักษรภาษาอังกฤษ ตัวเลข และสัญลักษณ์"
    if pw != confirm:
        return "รหัสผ่านทั้งสองช่องไม่ตรงกัน"
    return None


@app.route("/register", methods=["GET", "POST"])
def register():
    def page(**kw):
        return render("register.html", pass_min=PASS_MIN, pass_max=PASS_MAX, **kw)

    if request.method == "GET":
        return page()

    f = request.form
    userid = f.get("userid", "").strip()
    pw, confirm = f.get("password", ""), f.get("confirm", "")
    sex = f.get("sex", "")
    email = f.get("email", "").strip() or "a@a.com"

    def fail(msg):
        return page(error=msg, form=f), 400

    if throttled(request.remote_addr):
        return fail("ลองบ่อยเกินไป รอสักครู่แล้วลองใหม่")
    if not USERID_RE.match(userid):
        return fail("ID ต้องยาว 4–23 ตัว ใช้ได้เฉพาะ a-z, A-Z, 0-9 และ _")
    if err := check_password(pw, confirm):
        return fail(err)
    if sex not in ("M", "F"):
        return fail("เลือกเพศของตัวละคร")
    if len(email) > 39 or "@" not in email:
        return fail("อีเมลไม่ถูกต้อง")

    with db() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM login WHERE userid = %s", (userid,))
        if cur.fetchone():
            return fail("ID นี้มีคนใช้แล้ว")
        cur.execute(
            "INSERT INTO login (userid, user_pass, sex, email, group_id) "
            "VALUES (%s, %s, %s, %s, 0)",
            (userid, pw, sex, email),
        )
    return page(ok=userid)


@app.route("/password", methods=["GET", "POST"])
def change_password():
    def page(**kw):
        return render("password.html", pass_min=PASS_MIN, pass_max=PASS_MAX, **kw)

    if request.method == "GET":
        return page()

    f = request.form
    userid = f.get("userid", "").strip()
    old = f.get("old_password", "")
    pw, confirm = f.get("password", ""), f.get("confirm", "")

    def fail(msg):
        return page(error=msg, form={"userid": userid}), 400

    if throttled(request.remote_addr):
        return fail("ลองบ่อยเกินไป รอสักครู่แล้วลองใหม่")
    if err := check_password(pw, confirm):
        return fail(err)

    with db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT account_id, user_pass, sex FROM login WHERE userid = %s",
            (userid,),
        )
        row = cur.fetchone()
        if (not row or row["account_id"] < FIRST_PLAYER_ID or row["sex"] == "S"
                or not secrets.compare_digest(row["user_pass"].encode(), old.encode())):
            return fail("ID หรือรหัสผ่านเดิมไม่ถูกต้อง")
        cur.execute("UPDATE login SET user_pass = %s WHERE account_id = %s",
                    (pw, row["account_id"]))
    return page(ok=userid)


# ---------- GM login ----------

@app.route("/login", methods=["GET", "POST"])
def login():
    nxt = safe_next(request.values.get("next"))
    if request.method == "GET":
        if current_admin():
            return redirect(nxt)
        return render("login.html", next=nxt)

    userid = request.form.get("userid", "").strip()
    pw = request.form.get("password", "")

    def fail(msg):
        return render("login.html", next=nxt, error=msg, userid=userid), 400

    if throttled(f"login:{request.remote_addr}"):
        return fail("ลองบ่อยเกินไป รอสักครู่แล้วลองใหม่")
    rows = query("SELECT account_id, userid, user_pass, sex, group_id, state, unban_time "
                 "FROM login WHERE userid = %s", (userid,)) if USERID_RE.match(userid) else []
    row = rows[0] if rows else None
    good = row is not None and secrets.compare_digest(row["user_pass"].encode(), pw.encode())
    if not good or not is_admin_row(row):
        log.warning("GM login failed for %r from %s", userid, request.remote_addr)
        return fail("ID หรือรหัสผ่านไม่ถูกต้อง หรือ ID นี้ไม่ใช่ GM (Admin)")
    session.clear()
    session.permanent = True
    session.update(admin_id=row["account_id"], admin_user=row["userid"],
                   pw=pw_tag(row["user_pass"]), csrf=secrets.token_urlsafe(32))
    log.info("GM login: %s from %s", row["userid"], request.remote_addr)
    return redirect(nxt)


@app.post("/logout")
def logout():
    session.clear()
    return redirect("/")


# ---------- rate editor ----------

# Overrides go here; rAthena reads it after conf/battle/*.conf, so it wins.
BATTLE_IMPORT = RATHENA_DIR / "conf" / "import" / "battle_conf.txt"
BACKUPS_KEPT = 20
_rates_lock = threading.Lock()

# Limits are a sane subset of the ones in src/map/battle.cpp.
EXP_MAX, RATE_MAX, CAP_MAX = 1_000_000, 1_000_000, 10_000
EXP_FIELDS = [
    ("base_exp_rate", "EXP (Base)"), ("job_exp_rate", "EXP (Job)"),
    ("mvp_exp_rate", "EXP โบนัส MVP"), ("quest_exp_rate", "EXP จากเควส"),
]
# (label, normal, boss, mvp, cap min, cap max); None = no such key.
DROP_ROWS = [
    ("ของทั่วไป", "item_rate_common", "item_rate_common_boss", "item_rate_common_mvp",
     "item_drop_common_min", "item_drop_common_max"),
    ("ยา", "item_rate_heal", "item_rate_heal_boss", "item_rate_heal_mvp",
     "item_drop_heal_min", "item_drop_heal_max"),
    ("ของใช้", "item_rate_use", "item_rate_use_boss", "item_rate_use_mvp",
     "item_drop_use_min", "item_drop_use_max"),
    ("อุปกรณ์", "item_rate_equip", "item_rate_equip_boss", "item_rate_equip_mvp",
     "item_drop_equip_min", "item_drop_equip_max"),
    ("การ์ด", "item_rate_card", "item_rate_card_boss", "item_rate_card_mvp",
     "item_drop_card_min", "item_drop_card_max"),
    ("รางวัล MVP", "item_rate_mvp", None, None, "item_drop_mvp_min", "item_drop_mvp_max"),
    ("Drop เพิ่มจากการ์ด/ไอเทม", "item_rate_adddrop", None, None,
     "item_drop_add_min", "item_drop_add_max"),
    ("กล่องสมบัติ (WoE)", "item_rate_treasure", None, None,
     "item_drop_treasure_min", "item_drop_treasure_max"),
    ("Item group", "item_group_rate", None, None, "item_group_drop_min", "item_group_drop_max"),
]


def rate_limits():
    """key -> (min, max) for every key the editor manages."""
    lim = {k: (0, EXP_MAX) for k, _ in EXP_FIELDS}
    for _, *keys in DROP_ROWS:
        rate, boss, mvp, lo, hi = keys
        for k in (rate, boss, mvp):
            if k:
                lim[k] = (0, RATE_MAX)
        lim[lo], lim[hi] = (0, CAP_MAX), (1, CAP_MAX)
    return lim


RATE_LIMITS = rate_limits()
CAP_PAIRS = [(row[4], row[5]) for row in DROP_ROWS]


def rate_state():
    """Defaults from conf/battle, overrides from the import file, and the value in effect."""
    keys = set(RATE_LIMITS)
    defaults = read_conf_values(sorted((RATHENA_DIR / "conf" / "battle").glob("*.conf")), keys)
    overrides = read_conf_values([BATTLE_IMPORT], keys)
    state = {}
    for k in keys:
        eff = overrides.get(k, defaults.get(k))
        state[k] = {"key": k, "default": defaults.get(k), "override": overrides.get(k),
                    "effective": eff, "x": fmt_rate(eff)}
    return state


def fmt_rate(raw):
    try:
        return f"x{int(raw) / 100:g}"
    except (TypeError, ValueError):
        return raw or "-"


def parse_rate_form(form, state):
    """Return ({key: int or None}, errors). None means drop the override."""
    values, errors = {}, []
    for k, (lo, hi) in RATE_LIMITS.items():
        raw = form.get(k, "").strip()
        if raw == "":
            values[k] = None
            continue
        if not re.fullmatch(r"\d{1,7}", raw):
            errors.append(f"{k}: ต้องเป็นจำนวนเต็ม")
            continue
        v = int(raw)
        if not lo <= v <= hi:
            errors.append(f"{k}: ต้องอยู่ระหว่าง {lo}–{hi}")
            continue
        values[k] = v
    for lo_k, hi_k in CAP_PAIRS:
        def eff(k):
            v = values.get(k)
            if v is None:
                try:
                    return int(state[k]["default"])
                except (TypeError, ValueError):
                    return None
            return v
        lo_v, hi_v = eff(lo_k), eff(hi_k)
        if lo_v is not None and hi_v is not None and lo_v > hi_v:
            errors.append(f"{lo_k} ({lo_v}) ต้องไม่มากกว่า {hi_k} ({hi_v})")
    return values, errors


def write_overrides(values, who):
    """Rewrite the managed keys in battle_conf.txt, keep every other line, atomic + backup."""
    managed = set(RATE_LIMITS)
    with _rates_lock:
        try:
            old = BATTLE_IMPORT.read_text()
        except FileNotFoundError:
            old = ""
        out, seen = [], set()
        for line in old.splitlines():
            key = line.split("//", 1)[0].split(":", 1)[0].strip()
            if ":" in line.split("//", 1)[0] and key in managed:
                if key in seen or values.get(key) is None:
                    continue  # drop duplicates and cleared overrides
                seen.add(key)
                out.append(f"{key}: {values[key]}")
            else:
                out.append(line)
        added = [k for k in RATE_LIMITS if values.get(k) is not None and k not in seen]
        if added:
            if out and out[-1].strip():
                out.append("")
            out.append(f"// Rates set from the srd-portal by {who}, "
                       f"{datetime.now():%Y-%m-%d %H:%M}")
            out += [f"{k}: {values[k]}" for k in added]
        new = "\n".join(out).rstrip("\n") + "\n" if any(l.strip() for l in out) else ""
        if new == old:
            return False

        BATTLE_IMPORT.parent.mkdir(parents=True, exist_ok=True)
        if BATTLE_IMPORT.exists():
            bdir = BATTLE_IMPORT.parent / "battle_conf.backup"
            bdir.mkdir(mode=0o700, exist_ok=True)
            shutil.copy2(BATTLE_IMPORT, bdir / f"battle_conf.{datetime.now():%Y%m%d-%H%M%S-%f}.txt")
            for stale in sorted(bdir.glob("battle_conf.*.txt"))[:-BACKUPS_KEPT]:
                stale.unlink()
        mode = BATTLE_IMPORT.stat().st_mode & 0o777 if BATTLE_IMPORT.exists() else 0o664
        fd, tmp = tempfile.mkstemp(dir=BATTLE_IMPORT.parent, prefix=".battle_conf.")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(new)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, BATTLE_IMPORT)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        dfd = os.open(BATTLE_IMPORT.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    return True


def map_started_at():
    """Unix time the map-server last started, or None."""
    try:
        out = subprocess.run(["systemctl", "show", "-p", "ActiveEnterTimestamp",
                              "--timestamp=unix", "rathena-map"],
                             capture_output=True, text=True, timeout=5).stdout
        return int(out.strip().split("=@", 1)[1])
    except (OSError, subprocess.SubprocessError, IndexError, ValueError):
        return None


def rates_page(**kw):
    state = rate_state()
    started = map_started_at()
    try:
        changed = int(BATTLE_IMPORT.stat().st_mtime)
    except OSError:
        changed = None
    online = query("SELECT COUNT(*) AS n FROM `char` WHERE online = 1")[0]["n"]
    return render("rates.html", state=state, exp_fields=EXP_FIELDS, drop_rows=DROP_ROWS,
                  limits=RATE_LIMITS, online=online,
                  pending=bool(started and changed and changed > started),
                  map_started=datetime.fromtimestamp(started).strftime("%Y-%m-%d %H:%M:%S")
                  if started else None,
                  import_path=BATTLE_IMPORT, **kw)


@app.get("/admin/rates")
@admin_required
def rates():
    return rates_page(saved=request.args.get("saved"), restarted=request.args.get("restarted"))


@app.post("/admin/rates")
@admin_required
def rates_save():
    values, errors = parse_rate_form(request.form, rate_state())
    if errors:
        return rates_page(errors=errors, form=request.form), 400
    who = g.admin["userid"]
    try:
        changed = write_overrides(values, who)
    except OSError as e:
        log.error("writing %s failed: %s", BATTLE_IMPORT, e)
        return rates_page(errors=[f"เขียนไฟล์ไม่สำเร็จ: {e.strerror}"], form=request.form), 500
    if changed:
        log.info("rates changed by %s: %s", who,
                 {k: v for k, v in values.items() if v is not None})
    return redirect(f"/admin/rates?saved={'1' if changed else '0'}")


@app.post("/admin/restart-map")
@admin_required
def restart_map():
    if request.form.get("confirm") != "yes":
        return rates_page(errors=["ติ๊กยืนยันก่อนกด restart"]), 400
    log.warning("map-server restart requested by %s", g.admin["userid"])
    try:
        r = subprocess.run(["sudo", "-n", "systemctl", "restart", "rathena-map"],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        return rates_page(errors=[f"restart ไม่สำเร็จ: {e}"]), 500
    if r.returncode != 0:
        log.error("restart rathena-map failed: %s", r.stderr.strip())
        return rates_page(errors=["restart ไม่สำเร็จ ดู log: journalctl -u srd-portal"]), 500
    return redirect("/admin/rates?restarted=1")


# ---------- per-player autoloot ----------

# npc/custom/srd_autoloot.txt reads this table and applies it in game. The definition
# is repeated there so either side can start first; keep the two in step.
AUTOLOOT_TABLE = """CREATE TABLE IF NOT EXISTS `srd_autoloot` (
    `account_id` INT UNSIGNED NOT NULL PRIMARY KEY,
    `rate` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    `types` VARCHAR(40) NOT NULL DEFAULT '',
    `items` VARCHAR(120) NOT NULL DEFAULT '',
    `rev` INT UNSIGNED NOT NULL DEFAULT 1,
    `applied_rev` INT UNSIGNED NOT NULL DEFAULT 0,
    `updated_by` VARCHAR(23) NOT NULL DEFAULT '',
    `updated_at` DATETIME NOT NULL)"""

# Numbers accepted by @autoloottype (enum item_types).
LOOT_TYPES = [(0, "ยา"), (2, "ของใช้"), (3, "ของทั่วไป (Etc)"), (4, "เกราะ/เครื่องประดับ"),
              (5, "อาวุธ"), (6, "การ์ด"), (7, "ไข่สัตว์เลี้ยง"), (8, "อุปกรณ์สัตว์เลี้ยง"),
              (10, "ลูกธนู/กระสุน")]
LOOT_ITEMS_MAX = 10  # AUTOLOOTITEM_SIZE in src/config/core.hpp


@lru_cache(maxsize=1)
def item_names():
    """Item id -> name from the item DB of the mode the server is built for."""
    mode = "pre-re" if server_settings()["mode"] == "Pre-renewal" else "re"
    files = sorted((RATHENA_DIR / "db" / mode).glob("item_db_*.yml"))
    files.append(RATHENA_DIR / "db" / "import" / "item_db.yml")
    names = {}
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for m in re.finditer(r"^  - Id: (\d+)[^\n]*\n((?:    [^\n]*\n?)*)", text, re.M):
            name = re.search(r"^    Name: (.+)$", m.group(2), re.M)
            if name:
                names[int(m.group(1))] = name.group(1).strip().strip("\"'")
    return names


def autoloot_rows(account_id=None):
    query(AUTOLOOT_TABLE)
    sql = ("SELECT l.account_id, l.userid, a.rate, a.types, a.items, a.rev, a.applied_rev, "
           "a.updated_by, a.updated_at, "
           "(SELECT GROUP_CONCAT(c.name ORDER BY c.char_num SEPARATOR ', ') FROM `char` c "
           " WHERE c.account_id = l.account_id) AS chars, "
           "EXISTS (SELECT 1 FROM `char` c WHERE c.account_id = l.account_id AND c.online = 1) "
           "AS online "
           "FROM login l LEFT JOIN srd_autoloot a ON a.account_id = l.account_id "
           "WHERE l.account_id >= %s AND l.sex <> 'S'")
    args = [FIRST_PLAYER_ID]
    if account_id is not None:
        sql += " AND l.account_id = %s"
        args.append(account_id)
    rows = query(sql + " ORDER BY l.account_id", args)
    type_names, names = dict(LOOT_TYPES), item_names()
    for r in rows:
        r["configured"] = r["rate"] is not None
        r["type_ids"] = [int(t) for t in (r["types"] or "").split(",") if t]
        r["item_ids"] = [int(i) for i in (r["items"] or "").split(",") if i]
        r["type_labels"] = [type_names.get(t, str(t)) for t in r["type_ids"]]
        r["item_labels"] = [f"{names.get(i, '?')} ({i})" for i in r["item_ids"]]
        r["percent"] = f"{(r['rate'] or 0) / 100:g}"
        r["pending"] = r["configured"] and r["rev"] != r["applied_rev"]
    return rows


def parse_autoloot_form(form):
    """Return (rate, types, items, errors); rate is in 1/100 percent, as in the game."""
    errors, rate = [], 0
    raw = form.get("percent", "").strip() or "0"
    if re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,2})?", raw) and float(raw) <= 100:
        rate = round(float(raw) * 100)
    else:
        errors.append("Drop rate ต้องเป็นตัวเลข 0–100 ทศนิยมไม่เกิน 2 ตำแหน่ง")
    chosen = set(form.getlist("types"))
    types = [t for t, _ in LOOT_TYPES if str(t) in chosen]
    items, names = [], item_names()
    for tok in re.split(r"[\s,]+", form.get("items", "").strip()):
        if not tok:
            continue
        if not re.fullmatch(r"[0-9]{1,10}", tok) or int(tok) not in names:
            errors.append(f"ไม่พบไอเทม ID {tok[:20]}")
        elif int(tok) not in items:
            items.append(int(tok))
    if len(items) > LOOT_ITEMS_MAX:
        errors.append(f"ระบุไอเทมได้ไม่เกิน {LOOT_ITEMS_MAX} ชนิด")
    return rate, types, items, errors


@app.get("/admin/autoloot")
@admin_required
def autoloot_list():
    return render("autoloot.html", rows=autoloot_rows(), saved=request.args.get("saved"))


@app.route("/admin/autoloot/<int:account_id>", methods=["GET", "POST"])
@admin_required
def autoloot_edit(account_id):
    rows = autoloot_rows(account_id)
    if not rows:
        abort(404, "ไม่พบ ID นี้")
    p = rows[0]

    def page(**kw):
        return render("autoloot_edit.html", p=p, loot_types=LOOT_TYPES,
                      items_max=LOOT_ITEMS_MAX, **kw)

    if request.method == "GET":
        return page()
    rate, types, items, errors = parse_autoloot_form(request.form)
    if errors:
        return page(errors=errors, form=request.form), 400
    who = g.admin["userid"]
    # rev goes up on every save; the game script copies it to applied_rev once applied.
    query("INSERT INTO srd_autoloot (account_id, rate, types, items, updated_by, updated_at) "
          "VALUES (%s, %s, %s, %s, %s, NOW()) ON DUPLICATE KEY UPDATE rate = VALUES(rate), "
          "types = VALUES(types), items = VALUES(items), rev = rev + 1, "
          "updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)",
          (account_id, rate, ",".join(map(str, types)), ",".join(map(str, items)), who))
    log.info("autoloot of %s changed by %s: rate=%s types=%s items=%s",
             p["userid"], who, rate, types, items)
    return redirect(f"/admin/autoloot?saved={account_id}")


if __name__ == "__main__":
    app.run(host=os.environ.get("PORTAL_HOST", "127.0.0.1"),
            port=int(os.environ.get("PORTAL_PORT", "8080")))
