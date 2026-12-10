"""TEAM HUB — SaaS / Telegram Mini App платформа для команд переводчиков."""
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.request
from urllib.parse import parse_qsl

from dotenv import load_dotenv

load_dotenv()

from flask import Flask, abort, g, jsonify, render_template_string, request, send_file, session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

POSITIONS = ["Переводчик", "Клиннер", "Тайпер", "Редактор", "Корректор", "Универсал"]
STAGES = ["Перевод", "Клин", "Тайп", "Редактура", "Проверка", "Публикация"]
DEFAULT_RIGHTS = {
    "Переводчик": ["Перевод"],
    "Клиннер": ["Клин"],
    "Тайпер": ["Тайп"],
    "Редактор": ["Редактура"],
    "Корректор": ["Проверка"],
    "Универсал": ["Перевод", "Клин", "Тайп", "Редактура", "Проверка"],
}
STATUSES = ["Ожидает", "В работе", "На проверке", "Готово"]
CHAPTER_STATUSES = ["Планируется", "В работе", "На проверке", "Готово", "Опубликовано"]
RANK = {"member": 1, "manager": 2, "admin": 3, "owner": 4}
ALLOWED_EXT = {"png", "jpg", "jpeg", "webp", "gif", "pdf", "zip", "rar", "7z", "txt", "psd", "docx"}
SIGS = {
    "png": b"\x89PNG",
    "jpg": b"\xff\xd8\xff",
    "jpeg": b"\xff\xd8\xff",
    "pdf": b"%PDF",
    "zip": b"PK\x03\x04",
    "gif": b"GIF8",
    "webp": b"RIFF",
    "7z": b"7z\xbc\xaf",
    "rar": b"Rar!",
    "docx": b"PK\x03\x04",
    "psd": b"8BPS",
}

SCHEMA = """
create table if not exists users(
    id integer primary key,
    username text unique,
    name text not null,
    pw text,
    tg_id integer unique,
    bio text not null default '',
    profile_title text not null default '',
    profile_color text not null default '#8b5cf6',
    profile_status text not null default 'На связи',
    theme text not null default 'cyber',
    tg_notify integer not null default 1,
    is_superadmin integer not null default 0,
    is_banned integer not null default 0,
    created real
);
create table if not exists teams(
    id integer primary key,
    name text not null,
    description text not null default '',
    accent text not null default '#7c3aed',
    is_public integer not null default 1,
    created real
);
create table if not exists members(
    team_id integer not null,
    user_id integer not null,
    role text not null,
    position text not null default 'Универсал',
    joined real,
    primary key(team_id, user_id)
);
create table if not exists requests(
    id integer primary key,
    team_id integer not null,
    user_id integer not null,
    message text not null default '',
    status text not null default 'pending',
    created real
);
create table if not exists invites(
    token text primary key,
    team_id integer not null,
    created_by integer,
    expires real,
    max_uses integer,
    uses integer not null default 0
);
create table if not exists stage_rights(
    team_id integer not null,
    position text not null,
    stage text not null,
    primary key(team_id, position, stage)
);
create table if not exists activity(
    id integer primary key,
    team_id integer not null,
    user_id integer,
    msg text not null,
    created real,
    task_id integer,
    project_id integer
);
create table if not exists projects(
    id integer primary key,
    team_id integer not null,
    section text not null default 'Основные',
    title text not null,
    description text not null default '',
    status text not null default 'Активен',
    created real
);
create table if not exists chapters(
    id integer primary key,
    team_id integer not null,
    project_id integer not null,
    number text not null,
    title text not null default '',
    status text not null default 'В работе',
    due text not null default '',
    lead_id integer,
    created real
);
create table if not exists tasks(
    id integer primary key,
    team_id integer not null,
    chapter_id integer not null,
    stage text not null,
    assignee integer,
    status text not null default 'Ожидает',
    due text not null default '',
    details text not null default '',
    created real,
    updated real
);
create table if not exists files(
    id integer primary key,
    team_id integer not null,
    project_id integer,
    chapter_id integer,
    name text not null,
    visibility text not null default 'team',
    uploader integer not null,
    created real
);
create table if not exists file_versions(
    id integer primary key,
    file_id integer not null,
    version integer not null,
    stored text not null,
    size integer not null,
    user_id integer not null,
    created real
);
create table if not exists file_log(
    id integer primary key,
    file_id integer,
    team_id integer not null,
    user_id integer not null,
    action text not null,
    detail text not null default '',
    created real
);
create table if not exists comments(
    id integer primary key,
    task_id integer not null,
    team_id integer not null,
    user_id integer not null,
    body text not null,
    created real
);
create table if not exists team_messages(
    id integer primary key,
    team_id integer not null,
    user_id integer not null,
    body text not null,
    created real not null
);
create index if not exists idx_team_messages_team_id on team_messages(team_id, id);
create table if not exists direct_messages(
    id integer primary key,
    sender_id integer not null,
    recipient_id integer not null,
    body text not null,
    created real not null,
    is_read integer not null default 0,
    check(sender_id != recipient_id)
);
create index if not exists idx_dm_pair_id on direct_messages(sender_id, recipient_id, id);
create index if not exists idx_dm_recipient_unread on direct_messages(recipient_id, is_read, id);
create table if not exists notes(
    id integer primary key,
    user_id integer not null,
    kind text not null default 'info',
    msg text not null,
    created real,
    read integer not null default 0
);
create table if not exists auth_attempts(
    attempt_key text primary key,
    attempts integer not null default 0,
    window_start real not null,
    blocked_until real not null default 0
);
"""


def verify_telegram(init_data, bot_token, max_age=3600):
    """Проверка подписи Telegram Mini App (initData)."""
    try:
        data = dict(parse_qsl(init_data, keep_blank_values=True))
        got = data.pop("hash", None)
        if not got or not bot_token:
            return None
        check = "\n".join(f"{k}={v}" for k, v in sorted(data.items()))
        secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(hmac.new(secret, check.encode(), hashlib.sha256).hexdigest(), got):
            return None
        auth_date = int(data.get("auth_date", "0"))
        now = int(time.time())
        if auth_date > now + 60 or now - auth_date > max_age:
            return None
        return json.loads(data["user"])
    except (ValueError, KeyError, TypeError):
        return None


def send_telegram_push(bot_token, tg_id, text_msg):
    """Неблокирующая попытка отправить уведомление в Telegram пользователю."""
    if not bot_token or not tg_id:
        return
    try:
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = json.dumps({"chat_id": tg_id, "text": f"🚀 TEAM HUB\n{text_msg}"}).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass


def create_app(db_path=None, bot_token=None, quota_bytes=None):
    app = Flask(__name__)
    if os.environ.get("TRUST_PROXY") == "1":
        # Включать только при запуске за доверенным прокси (например, Render).
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app_env = (os.environ.get("APP_ENV") or "development").strip().lower()
    os.makedirs(app.instance_path, exist_ok=True)

    # Render по умолчанию использует временную файловую систему. Для постоянного
    # хранения задайте TEAMHUB_DATA_DIR=/var/data или отдельные DATABASE_PATH/UPLOAD_DIR.
    data_dir = os.path.abspath(os.environ.get("TEAMHUB_DATA_DIR") or app.instance_path)
    os.makedirs(data_dir, exist_ok=True)
    db_path = db_path or os.environ.get("DATABASE_PATH") or os.path.join(data_dir, "teamhub.db")
    if db_path != ":memory:":
        db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

    bot_token = bot_token if bot_token is not None else (os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("BOT_TOKEN", ""))
    key_file = os.environ.get("SECRET_KEY_FILE") or os.path.join(data_dir, "secret.key")
    secret = os.environ.get("SECRET_KEY")
    if not secret:
        if app_env == "production":
            raise RuntimeError("В production необходимо задать сильный SECRET_KEY в переменных окружения.")
        os.makedirs(os.path.dirname(os.path.abspath(key_file)), exist_ok=True)
        try:
            with open(key_file, "x", encoding="utf-8") as f:
                f.write(secrets.token_urlsafe(48))
        except FileExistsError:
            pass
        with open(key_file, encoding="utf-8") as f:
            secret = f.read().strip()
    if len(secret) < 32:
        raise RuntimeError("SECRET_KEY слишком короткий: используйте случайную строку не короче 32 символов.")

    cross = os.environ.get("COOKIE_CROSS_SITE") == "1"
    # SameSite=None без Secure современные браузеры не принимают.
    secure_cookies = app_env == "production" or cross or os.environ.get("COOKIE_SECURE") == "1"
    app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="None" if cross else "Lax",
        SESSION_COOKIE_SECURE=secure_cookies,
        MAX_CONTENT_LENGTH=500 * 1024 * 1024,
    )
    default_upload_base = data_dir if db_path == ":memory:" else os.path.dirname(os.path.abspath(db_path))
    upload_dir = os.path.abspath(os.environ.get("UPLOAD_DIR") or os.path.join(default_upload_base, "uploads"))
    os.makedirs(upload_dir, exist_ok=True)
    quota = quota_bytes or int(os.environ.get("TEAM_QUOTA_MB", "2048")) * 1024 * 1024

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(db_path, timeout=20)
            g.db.row_factory = sqlite3.Row
            g.db.execute("pragma busy_timeout=20000")
        return g.db

    def q(sql, *a):
        return db().execute(sql, a)

    with sqlite3.connect(db_path, timeout=20) as c:
        c.execute("pragma journal_mode=WAL")
        c.execute("pragma busy_timeout=20000")
        c.executescript(SCHEMA)
        migrations = [
            "alter table users add column bio text not null default ''",
            "alter table users add column profile_title text not null default ''",
            "alter table users add column profile_color text not null default '#8b5cf6'",
            "alter table users add column profile_status text not null default 'На связи'",
            "alter table users add column theme text not null default 'cyber'",
            "alter table users add column tg_notify integer not null default 1",
            "alter table users add column is_superadmin integer not null default 0",
            "alter table users add column is_banned integer not null default 0",
            "alter table teams add column accent text not null default '#7c3aed'",
            "alter table teams add column is_public integer not null default 1",
            "alter table requests add column message text not null default ''",
            "alter table activity add column task_id integer",
            "alter table activity add column project_id integer",
            "alter table projects add column section text not null default 'Основные'",
            "alter table projects add column status text not null default 'Активен'",
            "alter table chapters add column status text not null default 'В работе'",
            "alter table chapters add column due text not null default ''",
            "alter table chapters add column lead_id integer",
            "alter table files add column project_id integer",
        ]
        for sql_m in migrations:
            try:
                c.execute(sql_m)
            except sqlite3.OperationalError as exc:
                # Повторный запуск безопасен: игнорируем только уже существующий столбец.
                if "duplicate column name" not in str(exc).lower():
                    raise
        c.execute("delete from auth_attempts where window_start < ?", (time.time() - 86400,))

    @app.after_request
    def harden(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if secure_cookies:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    @app.teardown_appcontext
    def close(_):
        d = g.pop("db", None)
        if d:
            d.close()

    @app.errorhandler(HTTPException)
    def on_err(e):
        if request.path.startswith("/api/"):
            return jsonify(error=e.description), e.code
        return render_template_string(INDEX_HTML, bot_configured=bool(bot_token), mini_mode=request.path == "/miniapp"), e.code

    @app.before_request
    def csrf():
        if request.method in ("GET", "HEAD", "OPTIONS") or not session.get("uid"):
            return
        if not hmac.compare_digest(request.headers.get("X-CSRF-Token", ""), session.get("csrf", "")):
            abort(403, "Неверный CSRF-токен.")

    def body():
        payload = request.get_json(silent=True)
        if payload is None:
            return {}
        if not isinstance(payload, dict):
            abort(400, "Тело JSON-запроса должно быть объектом.")
        return payload

    def text(v, lo, hi, what):
        v = (v or "").strip() if isinstance(v, str) else ""
        if not lo <= len(v) <= hi:
            abort(400, f"{what}: от {lo} до {hi} символов.")
        return v

    def me():
        u = q("select * from users where id=?", session["uid"]).fetchone() if session.get("uid") else None
        if not u:
            abort(401, "Нужно войти в аккаунт.")
        if u["is_banned"]:
            session.clear()
            abort(403, "Аккаунт заблокирован администратором платформы.")
        return u

    def login(uid):
        session.clear()
        session.update(uid=uid, csrf=secrets.token_hex(16))

    def need(team_id, min_role="member"):
        u = me()
        m = q("select * from members where team_id=? and user_id=?", team_id, u["id"]).fetchone()
        if not m:
            abort(404, "Команда не найдена.")
        if RANK[m["role"]] < RANK[min_role]:
            abort(403, "Недостаточно прав.")
        return m

    def act(team_id, msg, task_id=None, project_id=None):
        q(
            "insert into activity(team_id,user_id,msg,created,task_id,project_id) values(?,?,?,?,?,?)",
            team_id,
            session.get("uid"),
            msg,
            time.time(),
            task_id,
            project_id,
        )

    def notify(user_id, msg, kind="info"):
        q("insert into notes(user_id,kind,msg,created) values(?,?,?,?)", user_id, kind, msg, time.time())
        u = q("select tg_id, tg_notify from users where id=?", user_id).fetchone()
        if u and u["tg_id"] and u["tg_notify"]:
            send_telegram_push(bot_token, u["tg_id"], msg)

    def add_member(team_id, user_id, role="member"):
        q("insert or ignore into members(team_id,user_id,role,joined) values(?,?,?,?)", team_id, user_id, role, time.time())

    def public_user(u):
        return {
            "id": u["id"],
            "name": u["name"],
            "username": u["username"],
            "bio": u["bio"],
            "profile_title": u["profile_title"],
            "profile_color": u["profile_color"],
            "profile_status": u["profile_status"],
            "theme": u["theme"],
            "tg_notify": bool(u["tg_notify"]),
            "created": u["created"],
        }

    def today():
        return datetime.date.today().isoformat()

    def soon_deadline():
        return (datetime.date.today() + datetime.timedelta(days=2)).isoformat()

    def date_or_empty(v):
        if not v:
            return ""
        try:
            return datetime.date.fromisoformat(v).isoformat()
        except (ValueError, TypeError):
            abort(400, "Дата должна быть в формате ГГГГ-ММ-ДД.")

    def one(sql, *a, what="Не найдено."):
        r = q(sql, *a).fetchone()
        if not r:
            abort(404, what)
        return r

    # ---------- Веб-интерфейс (Mini App + Desktop/Mobile) ----------
    @app.get("/")
    def index():
        return render_template_string(INDEX_HTML, bot_configured=bool(bot_token), mini_mode=False)

    @app.get("/miniapp")
    def miniapp():
        # Облегчённая оболочка использует те же API, аккаунты и базу данных.
        return render_template_string(INDEX_HTML, bot_configured=bool(bot_token), mini_mode=True)

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", service="TEAM HUB", version="0.11.0-beta", tg_configured=bool(bot_token))

    def auth_attempt_key(username, purpose="login"):
        raw = f"{purpose}\0{(username or '').strip().lower()}\0{request.remote_addr or 'unknown'}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def check_auth_limit(key):
        row = q("select blocked_until from auth_attempts where attempt_key=?", key).fetchone()
        if row and row["blocked_until"] > time.time():
            abort(429, "Слишком много попыток. Подождите 15 минут.")

    def record_auth_attempt(key):
        now = time.time()
        row = q("select attempts,window_start from auth_attempts where attempt_key=?", key).fetchone()
        if not row or now - row["window_start"] >= 900:
            q("insert into auth_attempts(attempt_key,attempts,window_start,blocked_until) values(?,1,?,0) "
              "on conflict(attempt_key) do update set attempts=1,window_start=excluded.window_start,blocked_until=0", key, now)
            return
        attempts = row["attempts"] + 1
        blocked_until = now + 900 if attempts >= 10 else 0
        q("update auth_attempts set attempts=?,blocked_until=? where attempt_key=?", attempts, blocked_until, key)

    # ---------- Аккаунт и личный кабинет ----------
    @app.post("/api/auth/register")
    def register():
        b = body()
        name = text(b.get("name"), 1, 40, "Имя")
        raw_username = b.get("username")
        username = raw_username.strip().lower() if isinstance(raw_username, str) else ""
        if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
            abort(400, "Логин: 3-32 символа, латиница, цифры и _.")
        password = b.get("password")
        if not isinstance(password, str) or not 8 <= len(password) <= 128:
            abort(400, "Пароль: от 8 до 128 символов.")
        reg_key = auth_attempt_key("", "register")
        check_auth_limit(reg_key)
        try:
            cur = q(
                "insert into users(username,name,pw,created) values(?,?,?,?)",
                username,
                name,
                generate_password_hash(password),
                time.time(),
            )
        except sqlite3.IntegrityError:
            record_auth_attempt(reg_key)
            db().commit()
            abort(409, "Логин уже занят.")
        record_auth_attempt(reg_key)
        db().commit()
        login(cur.lastrowid)
        return jsonify(ok=True, csrf=session["csrf"]), 201

    @app.post("/api/auth/login")
    def do_login():
        b = body()
        raw_username = b.get("username")
        username = raw_username.strip().lower() if isinstance(raw_username, str) else ""
        password = b.get("password")
        if not isinstance(password, str) or len(password) > 128:
            abort(401, "Неверный логин или пароль.")
        key = auth_attempt_key(username)
        ip_key = auth_attempt_key("", "login-ip")
        check_auth_limit(key)
        check_auth_limit(ip_key)
        u = q("select * from users where username=?", username).fetchone()
        if not u or not u["pw"] or not check_password_hash(u["pw"], password):
            record_auth_attempt(key)
            record_auth_attempt(ip_key)
            db().commit()
            abort(401, "Неверный логин или пароль.")
        if u["is_banned"]:
            abort(403, "Аккаунт заблокирован.")
        q("delete from auth_attempts where attempt_key in (?,?)", key, ip_key)
        db().commit()
        login(u["id"])
        return jsonify(ok=True, csrf=session["csrf"])

    @app.post("/api/auth/telegram")
    def telegram():
        max_age = min(max(int(os.environ.get("TELEGRAM_INITDATA_MAX_AGE", "3600")), 60), 86400)
        tg = verify_telegram(body().get("initData") or "", bot_token, max_age=max_age)
        if not tg or "id" not in tg:
            abort(401, "Не удалось подтвердить вход через Telegram.")
        u = q("select * from users where tg_id=?", tg["id"]).fetchone()
        if not u:
            name = (tg.get("first_name") or tg.get("username") or "Участник")[:40]
            uname = (tg.get("username") or "").lower()
            if not re.fullmatch(r"[a-z0-9_]{3,32}", uname):
                uname = ""
            if uname and q("select 1 from users where username=?", uname).fetchone():
                uname = None
            cur = q(
                "insert into users(username,name,tg_id,created) values(?,?,?,?)",
                uname or None,
                name,
                tg["id"],
                time.time(),
            )
            db().commit()
            uid = cur.lastrowid
        else:
            if u["is_banned"]:
                abort(403, "Аккаунт заблокирован.")
            uid = u["id"]
        login(uid)
        return jsonify(ok=True, csrf=session["csrf"])

    @app.post("/api/auth/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/me")
    def whoami():
        if not session.get("uid"):
            return jsonify(user=None, tg_configured=bool(bot_token))
        u = me()
        teams = q(
            """select t.id,t.name,t.description,t.accent,m.role,m.position,
               (select count(*) from members where team_id=t.id) as members_count
               from teams t join members m on m.team_id=t.id where m.user_id=? order by t.name""",
            u["id"],
        ).fetchall()
        my_tasks = q(
            """select k.*, c.number as chapter_number, p.id as project_id, p.title as project_title, t.name as team_name
               from tasks k join chapters c on c.id=k.chapter_id join projects p on p.id=c.project_id join teams t on t.id=k.team_id
               where k.assignee=?
                 and exists(select 1 from members m where m.team_id=k.team_id and m.user_id=?)
               order by k.status='Готово', k.due='', k.due, k.id desc limit 100""",
            u["id"],
            u["id"],
        ).fetchall()
        my_projects = q(
            """select distinct p.*, t.name as team_name from projects p
               join teams t on t.id=p.team_id
               join members m on m.team_id=t.id and m.user_id=?
               order by p.id desc limit 50""",
            u["id"],
        ).fetchall()
        done_history = q(
            """select k.id,k.stage,k.updated,c.number as chapter_number,p.title as project_title,t.name as team_name
               from tasks k join chapters c on c.id=k.chapter_id join projects p on p.id=c.project_id join teams t on t.id=k.team_id
               where k.assignee=? and k.status='Готово'
                 and exists(select 1 from members m where m.team_id=k.team_id and m.user_id=?)
               order by k.updated desc limit 50""",
            u["id"],
            u["id"],
        ).fetchall()
        unread = q("select count(*) as c from notes where user_id=? and read=0", u["id"]).fetchone()["c"]
        t_list = []
        for t_row in my_tasks:
            d = dict(t_row)
            d["overdue"] = bool(d["due"]) and d["due"] < today() and d["status"] != "Готово"
            d["due_soon"] = bool(d["due"]) and today() <= d["due"] <= soon_deadline() and d["status"] != "Готово"
            t_list.append(d)
        return jsonify(
            user=public_user(u),
            platform_admin=bool(u["is_superadmin"]),
            csrf=session["csrf"],
            teams=[dict(t) for t in teams],
            my_tasks=t_list,
            my_projects=[dict(p) for p in my_projects],
            done_history=[dict(h) for h in done_history],
            unread_notes=unread,
            positions=POSITIONS,
            stages=STAGES,
            statuses=STATUSES,
            chapter_statuses=CHAPTER_STATUSES,
        )

    @app.patch("/api/me")
    def update_me():
        u = me()
        b = body()
        if "name" in b:
            nm = text(b.get("name"), 1, 40, "Имя")
            q("update users set name=? where id=?", nm, u["id"])
        if "bio" in b:
            q("update users set bio=? where id=?", (b.get("bio") or "").strip()[:240], u["id"])
        if "profile_title" in b:
            q("update users set profile_title=? where id=?", (b.get("profile_title") or "").strip()[:60], u["id"])
        if "profile_status" in b:
            status = (b.get("profile_status") or "На связи").strip()
            if status not in ("На связи", "Занят", "Не беспокоить", "В отпуске"):
                abort(400, "Недопустимый статус профиля.")
            q("update users set profile_status=? where id=?", status, u["id"])
        if "profile_color" in b:
            color = (b.get("profile_color") or "").lower()
            if not re.fullmatch(r"#[0-9a-f]{6}", color):
                abort(400, "Цвет профиля должен быть в формате HEX.")
            q("update users set profile_color=? where id=?", color, u["id"])
        if "theme" in b and b["theme"] in ("light", "dark", "rgb", "cyber", "emerald", "crimson", "amber"):
            q("update users set theme=? where id=?", b["theme"], u["id"])
        if "tg_notify" in b:
            q("update users set tg_notify=? where id=?", 1 if b["tg_notify"] else 0, u["id"])
        if "password" in b and b["password"] not in (None, ""):
            new_password = b["password"]
            if not isinstance(new_password, str) or not 8 <= len(new_password) <= 128:
                abort(400, "Новый пароль должен содержать от 8 до 128 символов.")
            q("update users set pw=? where id=?", generate_password_hash(new_password), u["id"])
        db().commit()
        return jsonify(ok=True)

    # ---------- Команды и поиск ----------
    @app.post("/api/teams")
    def create_team():
        u, b = me(), body()
        accent = b.get("accent") if b.get("accent") in ("#7c3aed", "#06b6d4", "#10b981", "#f43f5e", "#f59e0b") else "#7c3aed"
        cur = q(
            "insert into teams(name,description,accent,is_public,created) values(?,?,?,?,?)",
            text(b.get("name"), 2, 60, "Название команды"),
            (b.get("description") or "").strip()[:300],
            accent,
            1 if b.get("is_public", True) else 0,
            time.time(),
        )
        tid = cur.lastrowid
        add_member(tid, u["id"], "owner")
        for pos, sts in DEFAULT_RIGHTS.items():
            for s in sts:
                q("insert into stage_rights values(?,?,?)", tid, pos, s)
        act(tid, "создал(а) команду")
        db().commit()
        return jsonify(id=tid), 201

    @app.get("/api/teams/leaderboard")
    def team_leaderboard():
        me()
        rows = q("""select t.id,t.name,t.accent,count(distinct m.user_id) as members,
            count(distinct p.id) as projects,
            (select count(*) from tasks k where k.team_id=t.id and k.status='Готово') as completed,
            (count(distinct m.user_id)*3 + count(distinct p.id)*5 +
             (select count(*) from tasks k where k.team_id=t.id and k.status='Готово')*2) as score
            from teams t left join members m on m.team_id=t.id left join projects p on p.team_id=t.id
            where t.is_public=1 group by t.id order by score desc,t.name limit 50""").fetchall()
        return jsonify([dict(r, rank=i+1) for i,r in enumerate(rows)])

    @app.get("/api/teams/<int:tid>/leaderboard")
    def member_leaderboard(tid):
        need(tid)
        rows = q("""select u.id,u.name,u.username,u.profile_title,u.profile_color,u.profile_status,m.position,
            sum(case when k.status='Готово' then 1 else 0 end) as completed,
            sum(case when k.status!='Готово' then 1 else 0 end) as active,
            (coalesce(sum(case when k.status='Готово' then 1 else 0 end),0)*10 + count(k.id)) as score
            from members m join users u on u.id=m.user_id
            left join tasks k on k.team_id=m.team_id and k.assignee=m.user_id
            where m.team_id=? group by u.id order by score desc,u.name""",tid).fetchall()
        result=[]
        for i,r in enumerate(rows):
            d=dict(r); d["rank"]=i+1
            done=d["completed"] or 0
            d["achievements"]=[x for x,n in (("Первый шаг",1),("В деле",10),("Мастер процесса",50),("Легенда команды",100)) if done>=n]
            result.append(d)
        return jsonify(result)

    @app.get("/api/teams/search")
    def search_teams():
        u = me()
        s = "%" + (request.args.get("q") or "").strip().replace("%", "").replace("_", "") + "%"
        rows = q(
            """select t.id,t.name,t.description,t.accent,
               (select count(*) from members where team_id=t.id) as members,
               (select count(*) from projects where team_id=t.id) as projects,
               exists(select 1 from members where team_id=t.id and user_id=?) as is_member,
               exists(select 1 from requests where team_id=t.id and user_id=? and status='pending') as is_pending
               from teams t where t.is_public=1 and (t.name like ? or t.description like ?) order by members desc, t.name limit 30""",
            u["id"],
            u["id"],
            s,
            s,
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.get("/api/teams/<int:tid>")
    def get_team(tid):
        m = need(tid)
        t = q("select id,name,description,accent,is_public,created from teams where id=?", tid).fetchone()
        return jsonify(**dict(t), my_role=m["role"], my_position=m["position"])

    @app.patch("/api/teams/<int:tid>")
    def update_team(tid):
        need(tid, "admin")
        b = body()
        if "name" in b:
            q("update teams set name=? where id=?", text(b.get("name"), 2, 60, "Название"), tid)
        if "description" in b:
            q("update teams set description=? where id=?", (b.get("description") or "").strip()[:300], tid)
        if "accent" in b and b["accent"] in ("#7c3aed", "#06b6d4", "#10b981", "#f43f5e", "#f59e0b"):
            q("update teams set accent=? where id=?", b["accent"], tid)
        if "is_public" in b:
            q("update teams set is_public=? where id=?", 1 if b["is_public"] else 0, tid)
        act(tid, "обновил(а) настройки команды")
        db().commit()
        return jsonify(ok=True)

    # ---------- Заявки и приглашения ----------
    @app.post("/api/teams/<int:tid>/join")
    def join_team(tid):
        u = me()
        t = q("select id,name,is_public from teams where id=?", tid).fetchone()
        if not t or not t["is_public"]:
            abort(404, "Команда не найдена или закрыта для заявок.")
        if q("select 1 from members where team_id=? and user_id=?", tid, u["id"]).fetchone():
            abort(409, "Вы уже в этой команде.")
        if q("select 1 from requests where team_id=? and user_id=? and status='pending'", tid, u["id"]).fetchone():
            abort(409, "Заявка уже отправлена.")
        msg = (body().get("message") or "").strip()[:200]
        q("insert into requests(team_id,user_id,message,created) values(?,?,?,?)", tid, u["id"], msg, time.time())
        for m in q("select user_id from members where team_id=? and role in ('owner','admin','manager')", tid).fetchall():
            notify(m["user_id"], f"Новая заявка в «{t['name']}» от {u['name']}", "request")
        db().commit()
        return jsonify(ok=True), 201

    @app.get("/api/teams/<int:tid>/requests")
    def requests_list(tid):
        need(tid, "manager")
        rows = q(
            "select r.id,r.message,r.created,u.id as user_id,u.name,u.username,u.bio from requests r join users u on u.id=r.user_id where r.team_id=? and r.status='pending' order by r.created",
            tid,
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/api/requests/<int:rid>/<verdict>")
    def resolve_request(rid, verdict):
        if verdict not in ("approve", "decline"):
            abort(404)
        r = q("select * from requests where id=? and status='pending'", rid).fetchone()
        if not r:
            abort(404, "Заявка не найдена.")
        need(r["team_id"], "manager")
        name = q("select name from teams where id=?", r["team_id"]).fetchone()["name"]
        if verdict == "approve":
            add_member(r["team_id"], r["user_id"])
        q("update requests set status=? where id=?", "approved" if verdict == "approve" else "declined", rid)
        notify(r["user_id"], f"Заявка в команду «{name}» {'принята' if verdict == 'approve' else 'отклонена'}", "request")
        act(r["team_id"], "принял(а) заявку" if verdict == "approve" else "отклонил(а) заявку")
        db().commit()
        return jsonify(ok=True)

    @app.post("/api/teams/<int:tid>/invites")
    def make_invite(tid):
        need(tid, "manager")
        b = body()
        try:
            days = min(max(int(b.get("days") or 7), 1), 30)
            uses = int(b["max_uses"]) if b.get("max_uses") not in (None, "") else None
        except (TypeError, ValueError):
            abort(400, "Срок и лимит приглашения должны быть числами.")
        if uses is not None and not 1 <= uses <= 1000:
            abort(400, "Лимит использований: от 1 до 1000.")
        token = secrets.token_urlsafe(12)
        q("insert into invites values(?,?,?,?,?,0)", token, tid, session["uid"], time.time() + days * 86400, uses)
        db().commit()
        return jsonify(token=token), 201

    @app.get("/api/teams/<int:tid>/invites")
    def list_invites(tid):
        need(tid, "manager")
        rows = q("select token,expires,max_uses,uses from invites where team_id=? and expires>? order by expires desc", tid, time.time()).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/api/invites/<token>/accept")
    def accept_invite(token):
        # Приглашение НЕ выдаёт доступ автоматически: оно создаёт заявку,
        # которую должен одобрить менеджер команды.
        u = me()
        inv = q("select * from invites where token=?", token).fetchone()
        now = time.time()
        if not inv or inv["expires"] < now or (inv["max_uses"] and inv["uses"] >= inv["max_uses"]):
            abort(404, "Приглашение недействительно или истекло.")
        if q("select 1 from members where team_id=? and user_id=?", inv["team_id"], u["id"]).fetchone():
            abort(409, "Вы уже состоите в этой команде.")
        if q("select 1 from requests where team_id=? and user_id=? and status='pending'", inv["team_id"], u["id"]).fetchone():
            abort(409, "Заявка в эту команду уже отправлена.")

        # Условное обновление защищает лимит использований при одновременных запросах.
        cur = q(
            """update invites set uses=uses+1
               where token=? and expires>? and (max_uses is null or uses<max_uses)""",
            token, now
        )
        if cur.rowcount != 1:
            abort(409, "Лимит приглашения исчерпан или оно истекло.")
        q(
            "insert into requests(team_id,user_id,message,status,created) values(?,?,?,'pending',?)",
            inv["team_id"], u["id"], "Заявка по приглашению", now
        )
        team = q("select name from teams where id=?", inv["team_id"]).fetchone()
        for manager in q(
            "select user_id from members where team_id=? and role in ('owner','admin','manager')",
            inv["team_id"]
        ).fetchall():
            notify(manager["user_id"], f"Новая заявка по приглашению в «{team['name']}» от {u['name']}", "request")
        db().commit()
        return jsonify(ok=True, pending=True, team_id=inv["team_id"]), 202

    # ---------- Участники, профили и права ----------
    @app.get("/api/teams/<int:tid>/members")
    def members(tid):
        need(tid)
        rows = q(
            """select u.id,u.name,u.username,u.bio,m.role,m.position,m.joined,
               (select count(*) from tasks where team_id=? and assignee=u.id and status='Готово') as done_tasks,
               (select count(*) from tasks where team_id=? and assignee=u.id and status!='Готово') as active_tasks
               from members m join users u on u.id=m.user_id where m.team_id=? order by m.joined""",
            tid,
            tid,
            tid,
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.patch("/api/teams/<int:tid>/members/<int:uid>")
    def update_member(tid, uid):
        caller = need(tid, "manager")
        t = q("select * from members where team_id=? and user_id=?", tid, uid).fetchone()
        if not t:
            abort(404, "Участник не найден.")
        b = body()
        if t["role"] == "owner" or (uid != session["uid"] and RANK[t["role"]] >= RANK[caller["role"]]):
            abort(403, "Недостаточно прав.")
        if "role" in b:
            if RANK[caller["role"]] < RANK["admin"] or uid == session["uid"]:
                abort(403, "Менять роли может администратор, и не себе.")
            if b["role"] not in ("member", "manager", "admin") or (b["role"] == "admin" and caller["role"] != "owner"):
                abort(403, "Недопустимая роль.")
            q("update members set role=? where team_id=? and user_id=?", b["role"], tid, uid)
        if "position" in b:
            if b["position"] not in POSITIONS:
                abort(400, "Неизвестная должность.")
            q("update members set position=? where team_id=? and user_id=?", b["position"], tid, uid)
        act(tid, "изменил(а) роль или должность участника")
        db().commit()
        return jsonify(ok=True)

    @app.delete("/api/teams/<int:tid>/members/<int:uid>")
    def remove_member(tid, uid):
        caller = need(tid)
        t = q("select * from members where team_id=? and user_id=?", tid, uid).fetchone()
        if not t:
            abort(404, "Участник не найден.")
        if t["role"] == "owner":
            abort(403, "Владелец не может покинуть команду.")
        if uid != session["uid"] and (RANK[caller["role"]] < RANK["manager"] or RANK[t["role"]] >= RANK[caller["role"]]):
            abort(403, "Недостаточно прав.")
        q("delete from members where team_id=? and user_id=?", tid, uid)
        act(tid, "покинул(а) команду" if uid == session["uid"] else "исключил(а) участника")
        db().commit()
        return jsonify(ok=True)

    @app.get("/api/teams/<int:tid>/permissions")
    def get_rights(tid):
        need(tid)
        out = {p: [] for p in POSITIONS}
        for r in q("select position,stage from stage_rights where team_id=?", tid).fetchall():
            out.setdefault(r["position"], []).append(r["stage"])
        return jsonify(out)

    @app.put("/api/teams/<int:tid>/permissions")
    def set_rights(tid):
        need(tid, "admin")
        b = body()
        if set(b) - set(POSITIONS) or any(not isinstance(v, list) or set(v) - set(STAGES) for v in b.values()):
            abort(400, "Неверный формат прав.")
        for pos, sts in b.items():
            q("delete from stage_rights where team_id=? and position=?", tid, pos)
            for s in set(sts):
                q("insert into stage_rights values(?,?,?)", tid, pos, s)
        act(tid, "изменил(а) права должностей")
        db().commit()
        return jsonify(ok=True)

    # ---------- Личные сообщения ----------
    def can_direct_message(user_a, user_b):
        if user_a == user_b:
            return False
        return bool(q(
            """select 1 from members a join members b on b.team_id=a.team_id
               where a.user_id=? and b.user_id=? limit 1""",
            user_a, user_b,
        ).fetchone())

    @app.get("/api/messages")
    def direct_message_inbox():
        uid = me()["id"]
        rows = q(
            """select u.id,u.name,u.username,u.profile_title,u.profile_color,u.profile_status,
               (select d.body from direct_messages d
                where (d.sender_id= u.id and d.recipient_id=?) or (d.sender_id=? and d.recipient_id=u.id)
                order by d.id desc limit 1) as last_body,
               (select d.created from direct_messages d
                where (d.sender_id=u.id and d.recipient_id=?) or (d.sender_id=? and d.recipient_id=u.id)
                order by d.id desc limit 1) as last_created,
               (select count(*) from direct_messages d where d.sender_id=u.id and d.recipient_id=? and d.is_read=0) as unread
               from users u where u.id in (
                 select b.user_id from members a join members b on b.team_id=a.team_id
                 where a.user_id=? and b.user_id!=?
               )
               order by coalesce(last_created,0) desc,u.name collate nocase""",
            uid, uid, uid, uid, uid, uid, uid,
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.get("/api/messages/<int:uid>")
    def direct_message_history(uid):
        current = me()["id"]
        if not can_direct_message(current, uid):
            abort(404, "Личные сообщения доступны только общим участникам одной команды.")
        rows = q(
            """select d.id,d.sender_id,d.recipient_id,d.body,d.created,d.is_read,
               u.name,u.profile_title,u.profile_color
               from direct_messages d join users u on u.id=d.sender_id
               where (d.sender_id=? and d.recipient_id=?) or (d.sender_id=? and d.recipient_id=?)
               order by d.id desc limit 100""",
            current, uid, uid, current,
        ).fetchall()
        q("update direct_messages set is_read=1 where sender_id=? and recipient_id=? and is_read=0", uid, current)
        db().commit()
        return jsonify([dict(r) for r in reversed(rows)])

    @app.post("/api/messages/<int:uid>")
    def direct_message_send(uid):
        current = me()["id"]
        if not can_direct_message(current, uid):
            abort(404, "Нельзя отправить сообщение этому пользователю.")
        b = body()
        message = text(b.get("body"), 1, 2000, "Сообщение")
        now = time.time()
        cur = q(
            "insert into direct_messages(sender_id,recipient_id,body,created) values(?,?,?,?)",
            current, uid, message, now,
        )
        sender = q("select name from users where id=?", current).fetchone()
        notify(uid, f"Новое личное сообщение от {sender['name']}", "message")
        db().commit()
        return jsonify(ok=True, id=cur.lastrowid, created=now), 201

    # ---------- Аналитика и история ----------
    @app.get("/api/teams/<int:tid>/analytics")
    def team_analytics(tid):
        need(tid)
        td = today()
        total_chapters = q("select count(*) as c from chapters where team_id=?", tid).fetchone()["c"]
        done_chapters = q("select count(*) as c from chapters where team_id=? and status in ('Готово','Опубликовано')", tid).fetchone()["c"]
        total_tasks = q("select count(*) as c from tasks where team_id=?", tid).fetchone()["c"]
        done_tasks = q("select count(*) as c from tasks where team_id=? and status='Готово'", tid).fetchone()["c"]
        overdue_tasks = q("select count(*) as c from tasks where team_id=? and due!='' and due<? and status!='Готово'", tid, td).fetchone()["c"]
        per_member = q(
            """select u.id,u.name,m.position,m.role,
               (select count(*) from tasks where team_id=? and assignee=u.id and status='Готово') as done,
               (select count(*) from tasks where team_id=? and assignee=u.id and status!='Готово') as in_progress,
               (select count(*) from tasks where team_id=? and assignee=u.id and due!='' and due<? and status!='Готово') as overdue
               from members m join users u on u.id=m.user_id where m.team_id=? order by done desc, in_progress desc""",
            tid,
            tid,
            tid,
            td,
            tid,
        ).fetchall()
        per_project = q(
            """select p.id,p.title,p.section,
               (select count(*) from chapters where project_id=p.id) as chapters,
               (select count(*) from chapters where project_id=p.id and status in ('Готово','Опубликовано')) as done_chapters,
               (select count(*) from tasks k join chapters c on c.id=k.chapter_id where c.project_id=p.id) as tasks,
               (select count(*) from tasks k join chapters c on c.id=k.chapter_id where c.project_id=p.id and k.status='Готово') as done_tasks
               from projects p where p.team_id=? order by p.id desc""",
            tid,
        ).fetchall()
        return jsonify(
            summary={
                "total_chapters": total_chapters,
                "done_chapters": done_chapters,
                "total_tasks": total_tasks,
                "done_tasks": done_tasks,
                "overdue_tasks": overdue_tasks,
            },
            members=[dict(r) for r in per_member],
            projects=[dict(r) for r in per_project],
        )

    @app.get("/api/notifications")
    def notes():
        rows = q("select id,kind,msg,created,read from notes where user_id=? order by id desc limit 100", me()["id"]).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/api/notifications/read")
    def notes_read():
        q("update notes set read=1 where user_id=?", me()["id"])
        db().commit()
        return jsonify(ok=True)

    @app.get("/api/teams/<int:tid>/chat")
    def team_chat_list(tid):
        need(tid)
        rows = q(
            """select x.id,x.body,x.created,x.user_id,u.name,u.username,
                      u.profile_title,u.profile_color,u.profile_status
               from team_messages x join users u on u.id=x.user_id
               where x.team_id=? order by x.id desc limit 100""",
            tid,
        ).fetchall()
        return jsonify([dict(r) for r in reversed(rows)])

    @app.post("/api/teams/<int:tid>/chat")
    def team_chat_send(tid):
        member = need(tid)
        u = me()
        b = body()
        message = text(b.get("body"), 1, 2000, "Сообщение")
        now = time.time()
        cur = q(
            "insert into team_messages(team_id,user_id,body,created) values(?,?,?,?)",
            tid, u["id"], message, now,
        )
        db().commit()
        return jsonify(
            id=cur.lastrowid, body=message, created=now, user_id=u["id"],
            name=u["name"], username=u["username"],
            profile_title=u["profile_title"], profile_color=u["profile_color"],
            profile_status=u["profile_status"],
        ), 201

    @app.get("/api/teams/<int:tid>/activity")
    def activity(tid):
        need(tid)
        pid = request.args.get("project_id", type=int)
        if pid:
            rows = q(
                "select a.msg,a.created,u.name from activity a left join users u on u.id=a.user_id where a.team_id=? and a.project_id=? order by a.id desc limit 100",
                tid,
                pid,
            ).fetchall()
        else:
            rows = q(
                "select a.msg,a.created,u.name from activity a left join users u on u.id=a.user_id where a.team_id=? order by a.id desc limit 100",
                tid,
            ).fetchall()
        return jsonify([dict(r) for r in rows])

    # ---------- Проекты и главы ----------
    @app.get("/api/teams/<int:tid>/projects")
    def projects(tid):
        need(tid)
        rows = q(
            """select p.*,
               (select count(*) from chapters where project_id=p.id) as chapters,
               (select count(*) from chapters where project_id=p.id and status in ('Готово','Опубликовано')) as done_chapters,
               (select count(*) from tasks k join chapters c on c.id=k.chapter_id where c.project_id=p.id) as tasks,
               (select count(*) from tasks k join chapters c on c.id=k.chapter_id where c.project_id=p.id and k.status='Готово') as done
               from projects p where p.team_id=? order by p.section, p.id desc""",
            tid,
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/api/teams/<int:tid>/projects")
    def add_project(tid):
        need(tid, "manager")
        b = body()
        section = (b.get("section") or "Основные").strip()[:40] or "Основные"
        title = text(b.get("title"), 2, 120, "Название проекта")
        cur = q(
            "insert into projects(team_id,section,title,description,created) values(?,?,?,?,?)",
            tid,
            section,
            title,
            (b.get("description") or "").strip()[:500],
            time.time(),
        )
        act(tid, f"создал(а) проект «{title}» [{section}]", project_id=cur.lastrowid)
        db().commit()
        return jsonify(id=cur.lastrowid), 201

    @app.patch("/api/projects/<int:pid>")
    def edit_project(pid):
        p = one("select * from projects where id=?", pid)
        need(p["team_id"], "manager")
        b = body()
        if "title" in b:
            q("update projects set title=? where id=?", text(b.get("title"), 2, 120, "Название"), pid)
        if "section" in b:
            q("update projects set section=? where id=?", (b.get("section") or "Основные").strip()[:40] or "Основные", pid)
        if "description" in b:
            q("update projects set description=? where id=?", (b.get("description") or "").strip()[:500], pid)
        if "status" in b:
            q("update projects set status=? where id=?", (b.get("status") or "Активен").strip()[:30], pid)
        act(p["team_id"], f"обновил(а) проект «{p['title']}»", project_id=pid)
        db().commit()
        return jsonify(ok=True)

    @app.delete("/api/projects/<int:pid>")
    def del_project(pid):
        p = one("select * from projects where id=?", pid)
        need(p["team_id"], "admin")
        purge_files([r["id"] for r in q("select id from chapters where project_id=?", pid).fetchall()])
        q("delete from comments where task_id in (select k.id from tasks k join chapters c on c.id=k.chapter_id where c.project_id=?)", pid)
        q("delete from tasks where chapter_id in (select id from chapters where project_id=?)", pid)
        q("delete from chapters where project_id=?", pid)
        q("delete from projects where id=?", pid)
        act(p["team_id"], f"удалил(а) проект «{p['title']}»")
        db().commit()
        return jsonify(ok=True)

    @app.get("/api/projects/<int:pid>/chapters")
    def chapters(pid):
        p = one("select * from projects where id=?", pid)
        need(p["team_id"])
        rows = q(
            """select c.*, u.name as lead_name,
               (select count(*) from tasks where chapter_id=c.id) as tasks,
               (select count(*) from tasks where chapter_id=c.id and status='Готово') as done
               from chapters c left join users u on u.id=c.lead_id where c.project_id=? order by c.id desc""",
            pid,
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["overdue"] = bool(d["due"]) and d["due"] < today() and d["status"] not in ("Готово", "Опубликовано")
            out.append(d)
        return jsonify(out)

    @app.post("/api/projects/<int:pid>/chapters")
    def add_chapter(pid):
        p = one("select * from projects where id=?", pid)
        need(p["team_id"], "manager")
        b = body()
        num = text(str(b.get("number") or ""), 1, 30, "Номер главы")
        if q("select 1 from chapters where project_id=? and number=?", pid, num).fetchone():
            abort(409, "Такая глава уже есть в проекте.")
        lead_id = assignee_ok(p["team_id"], b.get("lead_id"))
        due = date_or_empty(b.get("due"))
        cur = q(
            "insert into chapters(team_id,project_id,number,title,status,due,lead_id,created) values(?,?,?,?,?,?,?,?)",
            p["team_id"],
            pid,
            num,
            (b.get("title") or "").strip()[:160],
            b.get("status") if b.get("status") in CHAPTER_STATUSES else "В работе",
            due,
            lead_id,
            time.time(),
        )
        if b.get("auto_pipeline"):
            for stg in STAGES:
                q(
                    "insert into tasks(team_id,chapter_id,stage,due,created,updated) values(?,?,?,?,?,?)",
                    p["team_id"],
                    cur.lastrowid,
                    stg,
                    due,
                    time.time(),
                    time.time(),
                )
        if lead_id and lead_id != session["uid"]:
            notify(lead_id, f"Вы назначены ответственным за главу {num} («{p['title']}»)", "chapter")
        act(p["team_id"], f"добавил(а) главу {num} в «{p['title']}»", project_id=pid)
        db().commit()
        return jsonify(id=cur.lastrowid), 201

    @app.patch("/api/chapters/<int:cid>")
    def update_chapter(cid):
        c = one("select * from chapters where id=?", cid)
        need(c["team_id"], "manager")
        b = body()
        if "status" in b and b["status"] in CHAPTER_STATUSES:
            q("update chapters set status=? where id=?", b["status"], cid)
        if "due" in b:
            q("update chapters set due=? where id=?", date_or_empty(b["due"]), cid)
        if "lead_id" in b:
            lid = assignee_ok(c["team_id"], b["lead_id"])
            q("update chapters set lead_id=? where id=?", lid, cid)
            if lid and lid != session["uid"]:
                notify(lid, f"Вы назначены ответственным за главу {c['number']}", "chapter")
        if "title" in b:
            q("update chapters set title=? where id=?", (b.get("title") or "").strip()[:160], cid)
        act(c["team_id"], f"обновил(а) главу {c['number']}", project_id=c["project_id"])
        db().commit()
        return jsonify(ok=True)

    @app.delete("/api/chapters/<int:cid>")
    def del_chapter(cid):
        c = one("select * from chapters where id=?", cid)
        need(c["team_id"], "admin")
        purge_files([cid])
        q("delete from comments where task_id in (select id from tasks where chapter_id=?)", cid)
        q("delete from tasks where chapter_id=?", cid)
        q("delete from chapters where id=?", cid)
        act(c["team_id"], f"удалил(а) главу {c['number']}", project_id=c["project_id"])
        db().commit()
        return jsonify(ok=True)

    # ---------- Задачи и канбан ----------
    def assignee_ok(tid, uid):
        if uid in (None, ""):
            return None
        try:
            uid = int(uid)
        except (ValueError, TypeError):
            abort(400, "Некорректный ID участника.")
        if not q("select 1 from members where team_id=? and user_id=?", tid, uid).fetchone():
            abort(400, "Исполнитель должен быть участником команды.")
        return uid

    TASK_SQL = """select k.*, c.number as chapter_number, p.id as project_id, p.title as project_title, u.name as assignee_name, m.position as assignee_position
        from tasks k join chapters c on c.id=k.chapter_id join projects p on p.id=c.project_id
        left join users u on u.id=k.assignee left join members m on m.team_id=k.team_id and m.user_id=k.assignee"""

    def task_dict(r):
        d = dict(r)
        d["overdue"] = bool(d["due"]) and d["due"] < today() and d["status"] != "Готово"
        d["due_soon"] = bool(d["due"]) and today() <= d["due"] <= soon_deadline() and d["status"] != "Готово"
        return d

    def get_task(task_id):
        r = one(TASK_SQL + " where k.id=?", task_id)
        return r, need(r["team_id"])

    def may_update_status(m, t):
        if RANK[m["role"]] >= RANK["manager"]:
            return True
        return t["assignee"] == session["uid"] and bool(
            q("select 1 from stage_rights where team_id=? and position=? and stage=?", t["team_id"], m["position"], t["stage"]).fetchone()
        )

    @app.post("/api/chapters/<int:cid>/tasks")
    def add_task(cid):
        c = one("select * from chapters where id=?", cid)
        tid = c["team_id"]
        need(tid, "manager")
        b = body()
        if b.get("stage") not in STAGES:
            abort(400, "Неизвестный этап.")
        who = assignee_ok(tid, b.get("assignee"))
        if not who and b.get("by_position") in POSITIONS:
            cand = q(
                """select m.user_id from members m where m.team_id=? and m.position=?
                   order by (select count(*) from tasks k where k.team_id=? and k.assignee=m.user_id and k.status!='Готово') asc limit 1""",
                tid,
                b["by_position"],
                tid,
            ).fetchone()
            if cand:
                who = cand["user_id"]
        cur = q(
            "insert into tasks(team_id,chapter_id,stage,assignee,due,details,created,updated) values(?,?,?,?,?,?,?,?)",
            tid,
            cid,
            b["stage"],
            who,
            date_or_empty(b.get("due")),
            (b.get("details") or "").strip()[:1000],
            time.time(),
            time.time(),
        )
        act(tid, f"создал(а) задачу «{b['stage']}», глава {c['number']}", cur.lastrowid, c["project_id"])
        if who and who != session["uid"]:
            notify(who, f"Новая задача «{b['stage']}» (глава {c['number']})", "task")
        db().commit()
        return jsonify(id=cur.lastrowid), 201

    @app.get("/api/teams/<int:tid>/tasks")
    def tasks(tid):
        need(tid)
        sql, a = TASK_SQL + " where k.team_id=?", [tid]
        for arg, col in (("project_id", "p.id"), ("chapter_id", "k.chapter_id"), ("assignee", "k.assignee"), ("status", "k.status"), ("stage", "k.stage")):
            if request.args.get(arg):
                sql += f" and {col}=?"
                a.append(request.args[arg])
        if request.args.get("mine"):
            sql += " and k.assignee=?"
            a.append(session["uid"])
        out = [task_dict(r) for r in q(sql + " order by k.status='Готово', k.due='', k.due, k.id desc", *a).fetchall()]
        if request.args.get("overdue"):
            out = [t for t in out if t["overdue"]]
        return jsonify(out)

    @app.get("/api/teams/<int:tid>/board")
    def board(tid):
        need(tid)
        sql, a = TASK_SQL + " where k.team_id=?", [tid]
        if request.args.get("project_id"):
            sql += " and p.id=?"
            a.append(request.args["project_id"])
        cols = {s: [] for s in STATUSES}
        for r in q(sql + " order by k.id desc", *a).fetchall():
            cols[r["status"]].append(task_dict(r))
        return jsonify(cols)

    @app.get("/api/tasks/<int:task_id>")
    def task(task_id):
        t, _ = get_task(task_id)
        cm = q("select c.id,c.body,c.created,u.name from comments c join users u on u.id=c.user_id where c.task_id=? order by c.id", task_id).fetchall()
        hist = q("select a.msg,a.created,u.name from activity a left join users u on u.id=a.user_id where a.task_id=? order by a.id desc limit 50", task_id).fetchall()
        return jsonify(**task_dict(t), comments=[dict(r) for r in cm], history=[dict(r) for r in hist])

    @app.patch("/api/tasks/<int:task_id>")
    def update_task(task_id):
        t, m = get_task(task_id)
        b = body()
        manager = RANK[m["role"]] >= RANK["manager"]
        if set(b) - {"status"} and not manager:
            abort(403, "Менять задачу целиком может менеджер.")
        if "status" in b:
            if b["status"] not in STATUSES:
                abort(400, "Неизвестный статус.")
            if not may_update_status(m, t):
                abort(403, "Эта задача недоступна вашей должности.")
            if b["status"] != t["status"]:
                q("update tasks set status=?,updated=? where id=?", b["status"], time.time(), task_id)
                act(t["team_id"], f"перевёл(а) «{t['stage']}» в статус «{b['status']}» (глава {t['chapter_number']})", task_id, t["project_id"])
                if t["assignee"] and t["assignee"] != session["uid"]:
                    notify(t["assignee"], f"Статус задачи «{t['stage']}» (глава {t['chapter_number']}): {b['status']}", "status")
        if "assignee" in b:
            who = assignee_ok(t["team_id"], b["assignee"])
            q("update tasks set assignee=?,updated=? where id=?", who, time.time(), task_id)
            if who and who != session["uid"] and who != t["assignee"]:
                notify(who, f"Вам назначена задача «{t['stage']}» (глава {t['chapter_number']})", "task")
        if "due" in b:
            q("update tasks set due=?,updated=? where id=?", date_or_empty(b["due"]), time.time(), task_id)
        if "details" in b:
            q("update tasks set details=?,updated=? where id=?", (b["details"] or "").strip()[:1000], time.time(), task_id)
        if "stage" in b:
            if b["stage"] not in STAGES:
                abort(400, "Неизвестный этап.")
            q("update tasks set stage=?,updated=? where id=?", b["stage"], time.time(), task_id)
        db().commit()
        return jsonify(ok=True)

    @app.delete("/api/tasks/<int:task_id>")
    def del_task(task_id):
        t = one("select * from tasks where id=?", task_id)
        need(t["team_id"], "manager")
        q("delete from comments where task_id=?", task_id)
        q("delete from tasks where id=?", task_id)
        db().commit()
        return jsonify(ok=True)

    @app.post("/api/tasks/<int:task_id>/comments")
    def comment(task_id):
        t, _ = get_task(task_id)
        txt = text(body().get("body"), 1, 2000, "Комментарий")
        q("insert into comments(task_id,team_id,user_id,body,created) values(?,?,?,?,?)", task_id, t["team_id"], session["uid"], txt, time.time())
        act(t["team_id"], f"прокомментировал(а) задачу «{t['stage']}»", task_id, t["project_id"])
        if t["assignee"] and t["assignee"] != session["uid"]:
            notify(t["assignee"], f"Новый комментарий к задаче «{t['stage']}» (глава {t['chapter_number']})", "comment")
        db().commit()
        return jsonify(ok=True), 201

    # ---------- Файлы и материалы ----------
    def purge_files(chapter_ids):
        for cid in chapter_ids:
            for f in q("select id,team_id from files where chapter_id=?", cid).fetchall():
                for v in q("select stored from file_versions where file_id=?", f["id"]).fetchall():
                    try:
                        os.remove(os.path.join(upload_dir, str(f["team_id"]), v["stored"]))
                    except OSError:
                        pass
                q("delete from file_versions where file_id=?", f["id"])
                q("delete from files where id=?", f["id"])

    def flog(fid, tid, action, detail=""):
        q("insert into file_log(file_id,team_id,user_id,action,detail,created) values(?,?,?,?,?,?)", fid, tid, session["uid"], action, detail, time.time())

    def is_mgr(m):
        return RANK[m["role"]] >= RANK["manager"]

    def assigned(chapter_id):
        if not chapter_id:
            return False
        return bool(q("select 1 from tasks where chapter_id=? and assignee=?", chapter_id, session["uid"]).fetchone())

    def can_upload(m, chapter_id):
        return is_mgr(m) or assigned(chapter_id)

    def can_see(m, f):
        return is_mgr(m) or f["visibility"] == "team" or assigned(f["chapter_id"])

    def get_file(fid):
        f = one("select * from files where id=?", fid)
        m = need(f["team_id"])
        if not can_see(m, f):
            abort(404, "Файл не найден.")
        return f, m

    def store_file(tid, fs):
        name = os.path.basename((fs.filename or "").replace("\\", "/"))
        name = re.sub(r"[\x00-\x1f<>:\"|?*]", "", name).strip(". ")[:120]
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        if ext not in ALLOWED_EXT:
            abort(400, "Недопустимый тип файла. Разрешено: " + ", ".join(sorted(ALLOWED_EXT)) + ".")
        head = fs.stream.read(8)
        fs.stream.seek(0)
        if ext in SIGS and not head.startswith(SIGS[ext]):
            abort(400, "Содержимое файла не соответствует расширению.")
        folder = os.path.join(upload_dir, str(tid))
        os.makedirs(folder, exist_ok=True)
        stored = secrets.token_hex(16)
        path = os.path.join(folder, stored)
        fs.save(path)
        size = os.path.getsize(path)
        used = q("select coalesce(sum(v.size),0) as s from file_versions v join files f on f.id=v.file_id where f.team_id=?", tid).fetchone()["s"]
        if used + size > quota:
            os.remove(path)
            abort(413, "Превышена квота хранилища команды.")
        return name, stored, size

    @app.post("/api/chapters/<int:cid>/files")
    def upload_chapter_file(cid):
        c = one("select * from chapters where id=?", cid)
        tid = c["team_id"]
        m = need(tid)
        if not can_upload(m, cid):
            abort(403, "Загружать файлы может менеджер или исполнитель задачи этой главы.")
        vis = request.form.get("visibility", "team")
        if vis not in ("team", "restricted") or (vis == "restricted" and not is_mgr(m)):
            abort(403 if vis == "restricted" else 400, "Недопустимая видимость файла.")
        fs = request.files.get("file")
        if not fs or not fs.filename:
            abort(400, "Файл не выбран.")
        name, stored, size = store_file(tid, fs)
        cur = q(
            "insert into files(team_id,project_id,chapter_id,name,visibility,uploader,created) values(?,?,?,?,?,?,?)",
            tid,
            c["project_id"],
            cid,
            name,
            vis,
            session["uid"],
            time.time(),
        )
        q("insert into file_versions(file_id,version,stored,size,user_id,created) values(?,?,?,?,?,?)", cur.lastrowid, 1, stored, size, session["uid"], time.time())
        flog(cur.lastrowid, tid, "upload", f"{name} (глава {c['number']})")
        act(tid, f"загрузил(а) файл «{name}» (глава {c['number']})", project_id=c["project_id"])
        db().commit()
        return jsonify(id=cur.lastrowid), 201

    FILE_SQL = """select f.id,f.project_id,f.chapter_id,f.name,f.visibility,f.created,f.uploader,
        u.name as uploader_name, c.number as chapter_number, p.title as project_title,
        v.version,v.size,v.created as updated
        from files f join users u on u.id=f.uploader
        left join chapters c on c.id=f.chapter_id
        left join projects p on p.id=f.project_id
        join file_versions v on v.file_id=f.id and v.version=(select max(version) from file_versions where file_id=f.id)"""

    @app.get("/api/teams/<int:tid>/files")
    def team_files(tid):
        m = need(tid)
        sql, a = FILE_SQL + " where f.team_id=?", [tid]
        if request.args.get("chapter_id"):
            sql += " and f.chapter_id=?"
            a.append(request.args["chapter_id"])
        if request.args.get("project_id"):
            sql += " and f.project_id=?"
            a.append(request.args["project_id"])
        rows = q(sql + " order by f.id desc", *a).fetchall()
        return jsonify([dict(r) for r in rows if can_see(m, r)])

    @app.get("/api/files/<int:fid>/download")
    def download(fid):
        f, _ = get_file(fid)
        ver = q(
            "select * from file_versions where file_id=? and version=coalesce(?,(select max(version) from file_versions where file_id=?))",
            fid,
            request.args.get("v", type=int),
            fid,
        ).fetchone()
        if not ver:
            abort(404, "Версия файла не найдена.")
        flog(fid, f["team_id"], "download", f"{f['name']} v{ver['version']}")
        db().commit()
        return send_file(
            os.path.join(upload_dir, str(f["team_id"]), ver["stored"]),
            as_attachment=True,
            download_name=f["name"],
            mimetype="application/octet-stream",
        )

    @app.delete("/api/files/<int:fid>")
    def del_file(fid):
        f, m = get_file(fid)
        if not (is_mgr(m) or f["uploader"] == session["uid"]):
            abort(403, "Удалить файл может автор или менеджер.")
        for v in q("select stored from file_versions where file_id=?", fid).fetchall():
            try:
                os.remove(os.path.join(upload_dir, str(f["team_id"]), v["stored"]))
            except OSError:
                pass
        q("delete from file_versions where file_id=?", fid)
        q("delete from files where id=?", fid)
        flog(fid, f["team_id"], "delete", f["name"])
        db().commit()
        return jsonify(ok=True)

    @app.get("/api/teams/<int:tid>/file-log")
    def file_log(tid):
        need(tid, "manager")
        rows = q(
            "select l.action,l.detail,l.created,u.name from file_log l join users u on u.id=l.user_id where l.team_id=? order by l.id desc limit 200",
            tid,
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    # ---------- Системная панель платформы (Superadmin) ----------
    def need_superadmin():
        u = me()
        if not u["is_superadmin"]:
            abort(403, "Доступ только для системного администратора платформы.")
        return u

    @app.get("/api/platform/stats")
    def platform_stats():
        need_superadmin()
        stats = {
            "users": q("select count(*) as c from users").fetchone()["c"],
            "teams": q("select count(*) as c from teams").fetchone()["c"],
            "projects": q("select count(*) as c from projects").fetchone()["c"],
            "chapters": q("select count(*) as c from chapters").fetchone()["c"],
            "tasks": q("select count(*) as c from tasks").fetchone()["c"],
            "files": q("select count(*) as c from files").fetchone()["c"],
        }
        teams_list = q(
            """select t.id,t.name,t.description,t.is_public,t.created,
               (select count(*) from members where team_id=t.id) as members,
               (select count(*) from projects where team_id=t.id) as projects
               from teams t order by t.id desc limit 100"""
        ).fetchall()
        users_list = q(
            "select id,username,name,tg_id,is_superadmin,is_banned,created from users order by id desc limit 100"
        ).fetchall()
        return jsonify(stats=stats, teams=[dict(t) for t in teams_list], users=[dict(u) for u in users_list])

    @app.post("/api/platform/users/<int:uid>/toggle-ban")
    def platform_toggle_ban(uid):
        admin_u = need_superadmin()
        if uid == admin_u["id"]:
            abort(400, "Нельзя заблокировать самого себя.")
        target = one("select * from users where id=?", uid)
        new_state = 0 if target["is_banned"] else 1
        q("update users set is_banned=? where id=?", new_state, uid)
        db().commit()
        return jsonify(ok=True, is_banned=bool(new_state))

    @app.cli.command("promote-superadmin")
    def promote_superadmin_command():
        """Назначить системного администратора по username (только локальная CLI)."""
        import click
        username = click.prompt("Username существующего пользователя").strip().lower()
        target = q("select id from users where username=?", username).fetchone()
        if not target:
            raise click.ClickException("Пользователь не найден. Сначала зарегистрируйте аккаунт.")
        q("update users set is_superadmin=1 where id=?", target["id"])
        db().commit()
        click.echo(f"Системный администратор назначен: {username}")

    return app


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="ru" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>TEAM HUB — Платформа для команд переводчиков</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
:root {
  --bg: #090b10;
  --bg-elev: #111520;
  --bg-card: #161b28;
  --bg-hover: #1e2536;
  --border: #252d42;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --accent: #7c3aed;
  --accent-glow: rgba(124, 58, 237, 0.25);
  --ok: #10b981;
  --warn: #f59e0b;
  --danger: #ef4444;
  --radius: 14px;
}
[data-theme="emerald"] { --accent: #10b981; --accent-glow: rgba(16, 185, 129, 0.25); }
[data-theme="crimson"] { --accent: #f43f5e; --accent-glow: rgba(244, 63, 94, 0.25); }
[data-theme="amber"]   { --accent: #f59e0b; --accent-glow: rgba(245, 158, 11, 0.25); }
[data-theme="dark"] { --bg:#090b10; --bg-elev:#111520; --bg-card:#161b28; --bg-hover:#1e2536; --border:#252d42; --text:#f1f5f9; --muted:#94a3b8; --accent:#7c3aed; --accent-glow:rgba(124,58,237,.25); }
[data-theme="light"] { --bg:#f3f5fa; --bg-elev:#ffffff; --bg-card:#ffffff; --bg-hover:#e9edf6; --border:#d8deea; --text:#182033; --muted:#64748b; --accent:#6d43d8; --accent-glow:rgba(109,67,216,.12); }
[data-theme="rgb"] { --bg:#080a12; --bg-elev:#111525; --bg-card:#151b2c; --bg-hover:#202942; --border:#3b4161; --text:#f4f6ff; --muted:#aab3cc; --accent:#a855f7; --accent-glow:rgba(168,85,247,.3); }
[data-theme="rgb"] .card, [data-theme="rgb"] .stat-box { border-color:transparent; animation: rgb-border 7s linear infinite; }
[data-theme="rgb"] .btn-primary { box-shadow:0 0 16px rgba(168,85,247,.28); }
@keyframes rgb-border { 0%{box-shadow:inset 0 0 0 1px #a855f7,0 0 10px #a855f733} 33%{box-shadow:inset 0 0 0 1px #06b6d4,0 0 10px #06b6d433} 66%{box-shadow:inset 0 0 0 1px #22c55e,0 0 10px #22c55e33} 100%{box-shadow:inset 0 0 0 1px #a855f7,0 0 10px #a855f733} }
@media (prefers-reduced-motion: reduce) { [data-theme="rgb"] * { animation:none !important; transition:none !important; } }
/* В Mini App оставляем быстрые повседневные разделы; полная админка доступна в браузере. */
body[data-app-mode="mini"] #nav-platform,
body[data-app-mode="mini"] #ws-tab-admin,
body[data-app-mode="mini"] #ws-tab-analytics,
body[data-app-mode="mini"] #view-platform,
body[data-app-mode="mini"] #ws-analytics { display:none !important; }
body[data-app-mode="mini"] .container { padding:12px; }
body[data-app-mode="mini"] .kanban { grid-template-columns:repeat(4,minmax(220px,1fr)); }

* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  background: radial-gradient(circle at top right, var(--accent-glow), transparent 40%), var(--bg);
  color: var(--text);
  min-height: 100vh;
  padding-bottom: 82px;
}
a { color: var(--accent); text-decoration: none; }
button, input, select, textarea {
  font: inherit;
  color: var(--text);
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
  outline: none;
  transition: .18s ease;
}
input:focus, select:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-glow); }
button { cursor: pointer; font-weight: 600; background: var(--bg-card); }
button:hover { background: var(--bg-hover); }
.btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
.btn-primary:hover { filter: brightness(1.1); background: var(--accent); }
.btn-danger { background: rgba(239,68,68,.15); border-color: rgba(239,68,68,.4); color: #fca5a5; }
.btn-sm { padding: 6px 10px; font-size: 13px; border-radius: 8px; }

.topbar {
  position: sticky; top: 0; z-index: 30;
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 12px 16px;
  background: rgba(9, 11, 16, 0.86);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border);
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 800; letter-spacing: .4px; font-size: 17px; }
.brand-badge {
  background: linear-gradient(135deg, var(--accent), #06b6d4);
  padding: 4px 8px; border-radius: 8px; font-size: 12px; color: #fff;
}
.container { max-width: 1120px; margin: 0 auto; padding: 16px; }
.card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  margin-bottom: 14px;
  animation: fadeUp .22s ease;
}
@keyframes fadeUp { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }

.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 14px; }
.grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 10px; }
.stat-box { background: var(--bg-elev); border: 1px solid var(--border); border-radius: 12px; padding: 12px; }
.stat-val { font-size: 24px; font-weight: 800; margin-top: 4px; }
.muted { color: var(--muted); font-size: 13px; }
.row { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.stack { display: flex; flex-direction: column; gap: 10px; }
.pill {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 3px 9px; border-radius: 999px; font-size: 12px; font-weight: 600;
  background: var(--bg-elev); border: 1px solid var(--border);
}
.pill.ok { border-color: rgba(16,185,129,.4); color: #6ee7b7; background: rgba(16,185,129,.12); }
.pill.warn { border-color: rgba(245,158,11,.4); color: #fcd34d; background: rgba(245,158,11,.12); }
.pill.danger { border-color: rgba(239,68,68,.4); color: #fca5a5; background: rgba(239,68,68,.15); }
.pill.accent { border-color: var(--accent); color: #ddd6fe; background: var(--accent-glow); }

.tabs { display: flex; gap: 6px; overflow-x: auto; padding-bottom: 6px; margin-bottom: 14px; scrollbar-width: none; }
.tabs::-webkit-scrollbar { display: none; }
.tab-btn { white-space: nowrap; border-radius: 999px; padding: 8px 14px; font-size: 13px; }
.tab-btn.active { background: var(--accent); border-color: var(--accent); color: #fff; }

.kanban { display: grid; grid-template-columns: repeat(4, minmax(250px, 1fr)); gap: 12px; overflow-x: auto; padding-bottom: 8px; }
.k-col { background: var(--bg-elev); border: 1px solid var(--border); border-radius: 14px; padding: 10px; min-height: 320px; }
.k-col.drag-over { border-color: var(--accent); box-shadow: inset 0 0 0 2px var(--accent-glow); }
.k-card {
  background: var(--bg-card); border: 1px solid var(--border); border-radius: 11px;
  padding: 11px; margin-bottom: 9px; cursor: grab;
}
.k-card:active { cursor: grabbing; }

.progress { height: 7px; background: var(--bg-elev); border-radius: 999px; overflow: hidden; margin-top: 8px; }
.progress > div { height: 100%; background: linear-gradient(90deg, var(--accent), #06b6d4); transition: width .3s; }

.bottom-nav {
  position: fixed; bottom: 0; left: 0; right: 0; z-index: 40;
  display: flex; justify-content: space-around;
  background: rgba(17, 21, 32, 0.94);
  backdrop-filter: blur(12px);
  border-top: 1px solid var(--border);
  padding: 8px 6px;
}
.nav-item {
  background: transparent; border: none; color: var(--muted);
  display: flex; flex-direction: column; align-items: center; gap: 3px;
  font-size: 11px; padding: 4px 10px;
}
.nav-item.active { color: var(--text); }
.nav-item.active span:first-child { transform: scale(1.12); }

.modal-bg {
  position: fixed; inset: 0; background: rgba(0,0,0,.72); z-index: 60;
  display: none; align-items: center; justify-content: center; padding: 16px;
}
.modal-bg.open { display: flex; }
.modal {
  background: var(--bg-card); border: 1px solid var(--border); border-radius: 16px;
  width: 100%; max-width: 520px; max-height: 88vh; overflow-y: auto; padding: 18px;
}
.toast {
  position: fixed; top: 68px; right: 16px; z-index: 80;
  background: var(--bg-card); border: 1px solid var(--accent);
  padding: 10px 14px; border-radius: 10px; box-shadow: 0 10px 30px rgba(0,0,0,.5);
  display: none; font-size: 13px;
}
.hidden { display: none !important; }

/* TEAM HUB 0.6 — modern responsive UI layer */
:root {
  --bg:#080b14; --bg-elev:#101727; --bg-card:#121c2e; --bg-hover:#1a2940;
  --border:rgba(148,163,184,.14); --text:#edf3ff; --muted:#91a1ba;
  --accent:#8b5cf6; --accent-glow:rgba(139,92,246,.22); --radius:18px;
  color-scheme:dark;
}
html { background:var(--bg); }
body {
  background: radial-gradient(ellipse at 78% -10%, rgba(91,73,190,.23), transparent 38%),
              radial-gradient(ellipse at 0% 40%, rgba(14,165,233,.08), transparent 32%), var(--bg);
  letter-spacing:.005em; padding-bottom:100px;
}
.topbar {
  min-height:70px; padding:12px clamp(16px,3vw,36px);
  background:rgba(8,11,20,.78); border-bottom:1px solid rgba(148,163,184,.12);
  box-shadow:0 8px 30px rgba(0,0,0,.12);
}
.brand { font-size:19px; letter-spacing:-.035em; }
.brand-badge { padding:5px 9px; border:1px solid rgba(255,255,255,.12); background:rgba(139,92,246,.16); color:#c4b5fd; font-size:10px; letter-spacing:.1em; }
.container { max-width:1440px; padding:clamp(16px,2.5vw,34px); }
h1,h2,h3 { letter-spacing:-.035em; }
h2 { font-size:clamp(21px,2vw,28px); }
h3 { font-size:17px; }
.card {
  background:linear-gradient(145deg,rgba(20,31,51,.96),rgba(14,22,37,.96));
  border:1px solid rgba(148,163,184,.13); border-radius:20px; padding:clamp(16px,2vw,24px);
  box-shadow:0 12px 34px rgba(0,0,0,.14); margin-bottom:18px;
}
.stat-box { border-radius:15px; padding:15px; background:rgba(8,14,26,.58); border-color:rgba(148,163,184,.11); }
.stat-val { font-size:clamp(23px,2vw,30px); letter-spacing:-.05em; }
button,input,select,textarea { border-radius:12px; }
button { min-height:40px; }
.btn-primary { box-shadow:0 7px 20px var(--accent-glow); }
.btn-primary:hover { transform:translateY(-1px); box-shadow:0 10px 26px var(--accent-glow); }
.tabs { gap:8px; padding:5px; border:1px solid rgba(148,163,184,.10); background:rgba(5,10,20,.35); border-radius:15px; }
.tab-btn { border-radius:11px; padding:10px 15px; }
.tab-btn.active { box-shadow:0 5px 18px var(--accent-glow); }
.pill { padding:5px 10px; border-radius:9px; }
.k-col { border-radius:17px; background:rgba(9,15,27,.62); }
.k-card { border-radius:14px; background:linear-gradient(145deg,#17243a,#111b2d); }
.modal { border-radius:22px; box-shadow:0 24px 80px rgba(0,0,0,.45); }
.toast { border-radius:14px; backdrop-filter:blur(16px); }
#auth-screen { min-height:calc(100vh - 150px); display:flex; align-items:center; justify-content:center; }
#auth-screen .card { width:100%; padding:clamp(22px,4vw,38px); background:linear-gradient(145deg,rgba(23,32,54,.98),rgba(12,19,33,.98)); }
#auth-screen h2 { font-size:clamp(25px,4vw,34px); }
#auth-screen input { min-height:48px; }
#auth-screen button[type=submit] { min-height:48px; }
/* Desktop: полноценная боковая навигация и широкая рабочая область. */
@media (min-width: 900px) {
  body { padding-bottom:24px; }
  .topbar { padding-left:28px; }
  #bottom-nav {
    position:fixed; left:18px; top:88px; bottom:18px; right:auto; width:218px;
    display:flex; flex-direction:column; justify-content:flex-start; align-items:stretch; gap:8px;
    padding:14px 10px; border:1px solid rgba(148,163,184,.13); border-radius:20px;
    background:rgba(13,20,34,.88); box-shadow:0 18px 45px rgba(0,0,0,.24);
  }
  #bottom-nav .nav-item {
    flex-direction:row; justify-content:flex-start; gap:13px; width:100%; min-height:48px;
    padding:0 14px; border-radius:12px; font-size:14px; text-align:left;
  }
  #bottom-nav .nav-item span:first-child { width:22px; font-size:17px; }
  #bottom-nav .nav-item.active { color:#fff; background:linear-gradient(100deg,rgba(139,92,246,.24),rgba(59,130,246,.10)); box-shadow:inset 2px 0 var(--accent); }
  #app-screen.container { margin-left:236px; max-width:none; padding:28px clamp(24px,3vw,52px); }
  #auth-screen { margin-left:auto; margin-right:auto; }
  .grid-2 { grid-template-columns:repeat(2,minmax(0,1fr)); gap:18px; }
  .grid-4 { grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px; }
  .tabs { flex-wrap:wrap; overflow:visible; }
  .kanban { grid-template-columns:repeat(4,minmax(220px,1fr)); }
  .modal { max-width:620px; }
}
/* Tablet / phone: компактная мобильная навигация и карточки в одну колонку. */

.dm-layout{display:grid;grid-template-columns:minmax(230px, .75fr) minmax(0,1.5fr);gap:14px;min-height:440px}
.dm-contacts{display:flex;flex-direction:column;gap:7px;max-height:68vh;overflow:auto}
.dm-contact{display:flex;align-items:center;gap:10px;width:100%;text-align:left;padding:11px;border:1px solid var(--border);border-radius:14px;background:var(--bg-elev);color:var(--text);cursor:pointer}
.dm-contact.active{border-color:var(--accent);background:var(--bg-card)}
.dm-avatar{width:38px;height:38px;flex:0 0 38px;border-radius:13px;display:grid;place-items:center;background:color-mix(in srgb,var(--dm-accent) 22%,var(--bg-card));color:var(--text);font-weight:800}
.dm-contact-copy{min-width:0;flex:1}.dm-contact-copy b,.dm-contact-copy small{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.dm-contact-copy small{color:var(--muted);margin-top:3px}.dm-unread{min-width:20px;height:20px;padding:0 5px;border-radius:20px;background:var(--accent);color:white;display:grid;place-items:center;font-size:11px}
.dm-thread{display:flex;flex-direction:column;min-height:440px}.dm-stream{flex:1;min-height:300px;max-height:58vh;overflow:auto;display:flex;flex-direction:column;gap:10px;padding:14px 2px}.dm-bubble{max-width:82%;padding:10px 13px;border:1px solid var(--border);border-radius:15px;background:var(--bg-elev);overflow-wrap:anywhere}.dm-bubble.mine{align-self:flex-end;background:color-mix(in srgb,var(--accent) 17%,var(--bg-card));border-color:color-mix(in srgb,var(--accent) 45%,var(--border))}.dm-bubble time{display:block;color:var(--muted);font-size:10px;margin-top:5px;text-align:right}.dm-compose{display:flex;gap:8px;align-items:flex-end}.dm-compose textarea{flex:1;min-width:0;resize:vertical}
@media(max-width:720px){.dm-layout{grid-template-columns:1fr}.dm-contacts{max-height:230px}.dm-thread{min-height:360px}.dm-stream{min-height:230px}.dm-compose{flex-direction:column;align-items:stretch}.dm-compose button{width:100%}}

@media (max-width: 899px) {
  .topbar { min-height:60px; padding:10px 14px; }
  .brand { font-size:16px; }
  .brand-badge { display:none; }
  .container { padding:14px; }
  #app-screen.container { padding-bottom:20px; }
  .card { border-radius:17px; padding:16px; margin-bottom:14px; }
  .grid-2 { grid-template-columns:minmax(0,1fr); }
  .grid-4 { grid-template-columns:repeat(2,minmax(0,1fr)); }
  .stat-box { padding:12px; }
  .stat-val { font-size:23px; }
  .tabs { margin-left:-2px; margin-right:-2px; overflow-x:auto; flex-wrap:nowrap; }
  .tab-btn { flex:0 0 auto; font-size:12px; padding:9px 12px; }
  .row { gap:8px; }
  #view-teams > .card .row { align-items:stretch; }
  #view-teams > .card .row > .row { width:100%; }
  #view-teams input { min-width:0; width:100%; }
  .bottom-nav {
    left:10px; right:10px; bottom:10px; border:1px solid rgba(148,163,184,.16);
    border-radius:18px; padding:7px 5px calc(7px + env(safe-area-inset-bottom));
    background:rgba(12,18,31,.94); box-shadow:0 12px 34px rgba(0,0,0,.36);
  }
  .nav-item { flex:1; padding:6px 3px; font-size:10px; gap:4px; }
  .nav-item span:first-child { font-size:17px; }
  .modal-bg { align-items:flex-end; padding:8px; }
  .modal { max-height:88dvh; border-radius:22px 22px 14px 14px; padding:18px; }
  .toast { left:12px; right:12px; top:68px; text-align:center; }
  body[data-app-mode="mini"] .container { padding:12px; }
}
@media (max-width:380px) {
  .grid-4 { gap:8px; }
  .stat-box { padding:10px; }
  .stat-val { font-size:20px; }
  .nav-item { font-size:9px; }
}
@media (prefers-reduced-motion: reduce) {
  *,*::before,*::after { animation-duration:.01ms !important; transition-duration:.01ms !important; scroll-behavior:auto !important; }
}


/* TEAM HUB 0.7 — polished motion, depth and productivity views */
:root { --surface-glass:rgba(18,28,46,.72); --line-glow:rgba(139,92,246,.34); }
body:before { content:""; position:fixed; inset:0; z-index:-1; pointer-events:none; opacity:.22; background-image:linear-gradient(rgba(148,163,184,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(148,163,184,.035) 1px,transparent 1px); background-size:42px 42px; mask-image:linear-gradient(to bottom,black,transparent 82%); }
.card,.stat-box,.k-col { backdrop-filter:blur(16px); box-shadow:0 12px 34px rgba(0,0,0,.13),inset 0 1px rgba(255,255,255,.025); }
.card { position:relative; overflow:hidden; transition:transform .22s ease,border-color .22s ease,box-shadow .22s ease; }
.card:hover { border-color:rgba(139,92,246,.34); box-shadow:0 18px 42px rgba(0,0,0,.2),0 0 24px rgba(139,92,246,.055); }
.btn-primary { background:linear-gradient(115deg,#7654e8,#9b55e9 55%,#477de8); box-shadow:0 7px 22px rgba(124,58,237,.22),inset 0 1px rgba(255,255,255,.2); transition:transform .18s ease,filter .18s ease,box-shadow .18s ease; }
.btn-primary:hover { transform:translateY(-1px); filter:brightness(1.12); box-shadow:0 10px 28px rgba(124,58,237,.32); }
.tab-btn { transition:background .2s ease,color .2s ease,transform .2s ease; }
.tab-btn:hover { transform:translateY(-1px); }
.stat-box { transition:transform .2s ease,border-color .2s ease; }
.stat-box:hover { transform:translateY(-3px); border-color:var(--line-glow); }
.calendar-filters { display:grid; grid-template-columns:minmax(180px,1fr) 190px 190px; gap:9px; margin-top:16px; }
.calendar-summary { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px; margin-bottom:16px; }
.calendar-day { display:grid; grid-template-columns:150px minmax(0,1fr); gap:14px; margin:0 0 18px; }
.calendar-date { display:flex; align-items:flex-start; justify-content:space-between; gap:8px; padding:14px 0; color:var(--text); font-weight:750; font-variant-numeric:tabular-nums; }
.calendar-events { display:flex; flex-direction:column; gap:8px; }
.calendar-event { display:flex; align-items:center; gap:12px; padding:13px 14px; border:1px solid var(--border); border-radius:14px; background:linear-gradient(110deg,rgba(22,34,55,.88),rgba(15,24,40,.78)); transition:transform .18s ease,border-color .18s ease; }
.calendar-event:hover { transform:translateX(3px); border-color:var(--line-glow); }
.calendar-event.is-overdue { border-color:rgba(239,68,68,.35); }
.event-mark { width:9px; height:9px; flex:0 0 9px; border-radius:50%; background:#a78bfa; box-shadow:0 0 12px currentColor; }
.event-mark.chapter { background:#38bdf8; }
.event-main { min-width:0; flex:1; }
.event-main b { display:block; overflow-wrap:anywhere; }
.empty-state { text-align:center; padding:34px 18px; }
.empty-icon { font-size:30px; margin-bottom:10px; filter:drop-shadow(0 0 16px var(--accent-glow)); }
.chat-shell { overflow:hidden; }
.chat-messages { display:flex; flex-direction:column; gap:13px; max-height:min(62vh,680px); min-height:280px; overflow:auto; padding:18px 4px; margin-top:12px; scroll-behavior:smooth; }
.chat-message { display:flex; align-items:flex-end; gap:9px; max-width:88%; animation:chat-in .22s ease both; }
.chat-message.mine { align-self:flex-end; flex-direction:row-reverse; }
.chat-avatar { width:34px; height:34px; flex:0 0 34px; display:grid; place-items:center; border-radius:12px; color:white; font-weight:800; background:linear-gradient(145deg,var(--chat-accent),#20263a); box-shadow:0 0 18px color-mix(in srgb,var(--chat-accent) 28%,transparent); }
.chat-bubble { min-width:0; padding:10px 13px; border:1px solid var(--border); border-radius:15px 15px 15px 4px; background:var(--bg-elev); }
.chat-message.mine .chat-bubble { border-color:color-mix(in srgb,var(--accent) 48%,var(--border)); background:color-mix(in srgb,var(--accent) 11%,var(--bg-elev)); border-radius:15px 15px 4px 15px; }
.chat-meta { display:flex; align-items:center; flex-wrap:wrap; gap:7px; margin-bottom:5px; font-size:12px; }
.chat-meta span,.chat-meta time { color:var(--muted); font-size:11px; }
.chat-meta time { margin-left:auto; }
.chat-body { overflow-wrap:anywhere; line-height:1.5; font-size:14px; }
.chat-compose { display:flex; align-items:flex-end; gap:10px; border-top:1px solid var(--border); padding-top:14px; }
.chat-compose textarea { flex:1; min-width:0; resize:vertical; min-height:48px; max-height:150px; border-radius:13px; }
.chat-compose button { min-height:46px; white-space:nowrap; }
.chat-hint { font-size:11px; margin-top:7px; }
.chat-empty { margin:auto; text-align:center; padding:35px 12px; }
@keyframes chat-in { from{opacity:0;transform:translateY(5px)} to{opacity:1;transform:translateY(0)} }
@media(max-width:560px) { .chat-message{max-width:96%;}.chat-compose{flex-direction:column;align-items:stretch;}.chat-compose button{width:100%;}.chat-messages{max-height:58vh;padding:12px 0;} }
@media(prefers-reduced-motion:reduce) { .chat-message{animation:none;} }
.activity-stream { position:relative; padding-left:20px; }
.activity-stream:before { content:""; position:absolute; left:7px; top:8px; bottom:8px; width:1px; background:linear-gradient(var(--accent),rgba(148,163,184,.08)); }
.activity-item { position:relative; display:flex; gap:14px; padding:12px 14px 16px 0; animation:fadeUp .28s ease both; }
.activity-dot { z-index:1; width:16px; height:16px; flex:0 0 16px; display:grid; place-items:center; border-radius:50%; color:#ddd6fe; background:#30245b; border:1px solid rgba(167,139,250,.4); font-size:10px; }
.activity-copy { min-width:0; padding:0 0 12px; border-bottom:1px solid var(--border); flex:1; overflow-wrap:anywhere; }
@media(max-width:899px) { .calendar-filters { grid-template-columns:1fr 1fr; } .calendar-filters input { grid-column:1/-1; } .calendar-day { grid-template-columns:1fr; gap:3px; } .calendar-date { padding:8px 2px 4px; } .calendar-event { flex-wrap:wrap; } .event-main { flex-basis:calc(100% - 34px); } .calendar-summary { gap:7px; } .calendar-summary .stat-box { padding:10px; } .calendar-summary .stat-val { font-size:20px; } }
@media(max-width:430px) { .calendar-filters { grid-template-columns:1fr; } .calendar-filters input { grid-column:auto; } .calendar-event .pill { margin-left:21px; } }
@media(prefers-reduced-motion:reduce) { .card,.btn-primary,.tab-btn,.stat-box,.calendar-event { transition:none!important; } }


/* Beta 0.8–0.9 — profiles, leaderboard and team chat */
.leaderboard-hero { display:flex; align-items:center; justify-content:space-between; min-height:150px; background:radial-gradient(circle at 85% 50%,rgba(168,85,247,.24),transparent 34%),linear-gradient(120deg,rgba(33,27,66,.9),rgba(15,24,42,.92)); }
.leaderboard-hero h2 { margin:12px 0 5px; }
.leaderboard-trophy { font-size:clamp(46px,8vw,82px); filter:drop-shadow(0 0 24px rgba(250,204,21,.35)); animation:trophyFloat 4s ease-in-out infinite; }
.leaderboard-list { display:flex; flex-direction:column; gap:10px; }
.leader-row { display:flex; align-items:center; gap:13px; padding:15px; border:1px solid var(--border); border-radius:17px; background:linear-gradient(110deg,rgba(20,31,51,.92),rgba(12,20,35,.88)); transition:transform .2s,border-color .2s,box-shadow .2s; }
.leader-row:hover { transform:translateY(-2px); border-color:rgba(139,92,246,.4); box-shadow:0 12px 28px rgba(0,0,0,.18); }
.leader-rank { width:34px; text-align:center; font-weight:800; font-variant-numeric:tabular-nums; }
.leader-rank.top { font-size:23px; }
.leader-avatar { width:46px;height:46px;flex:0 0 46px;display:grid;place-items:center;border-radius:15px;background:color-mix(in srgb,var(--member-accent) 24%,#101827);border:1px solid color-mix(in srgb,var(--member-accent) 55%,transparent);color:#fff;font-weight:800;font-size:20px;box-shadow:0 0 20px color-mix(in srgb,var(--member-accent) 22%,transparent); }
.leader-info { min-width:0;flex:1; }.leader-info b { display:block; }.leader-stats { display:flex;flex-direction:column;align-items:flex-end;white-space:nowrap; }.leader-stats b { color:#c4b5fd;font-size:16px; }.achievement-tags { display:flex;gap:5px;flex-wrap:wrap;margin-top:6px; }.achievement-tags .pill { font-size:10px;padding:3px 7px; }
@keyframes trophyFloat { 0%,100%{transform:translateY(0) rotate(-4deg)}50%{transform:translateY(-7px) rotate(4deg)} }
@media(max-width:520px) { .leader-row { gap:8px;padding:11px 9px; }.leader-avatar{width:38px;height:38px;flex-basis:38px;border-radius:12px;}.leader-rank{width:24px;font-size:12px;}.leader-rank.top{font-size:19px;}.leader-stats b{font-size:13px;}.leader-info{font-size:13px;} }

</style>
</head>
<body data-app-mode="{{ 'mini' if mini_mode else 'full' }}">

<div class="topbar">
  <div class="brand">
    <span>🚀 TEAM HUB</span>
    <span class="brand-badge">SCANLATION OS</span>
  </div>
  <div id="top-actions" class="row"></div>
</div>

<div id="toast" class="toast"></div>

<!-- ЭКРАН ВХОДА / РЕГИСТРАЦИИ -->
<div id="auth-screen" class="container hidden" style="max-width:440px; padding-top:28px;">
  <div class="card">
    <h2 style="margin:0 0 6px;">Добро пожаловать в TEAM HUB</h2>
    <p class="muted" style="margin:0 0 16px;">Единое рабочее пространство для команд переводчиков манги, манхвы и маньхуа.</p>
    <div id="tg-login-box" class="hidden" style="margin-bottom:14px;">
      <button class="btn-primary" style="width:100%;" onclick="loginTelegram()">⚡ Войти через Telegram Mini App</button>
    </div>
    <div class="tabs">
      <button id="tab-login" class="tab-btn active" onclick="switchAuthTab('login')">Вход</button>
      <button id="tab-reg" class="tab-btn" onclick="switchAuthTab('reg')">Регистрация</button>
    </div>
    <form id="form-login" class="stack" onsubmit="submitLogin(event)">
      <input name="username" placeholder="Логин (латиница)" required>
      <input name="password" type="password" placeholder="Пароль" required>
      <button class="btn-primary" type="submit">Войти</button>
    </form>
    <form id="form-reg" class="stack hidden" onsubmit="submitRegister(event)">
      <input name="name" placeholder="Отображаемое имя / ник" required>
      <input name="username" placeholder="Логин (a-z, 0-9, _)" required>
      <input name="password" type="password" placeholder="Пароль (минимум 8 символов)" required>
      <button class="btn-primary" type="submit">Создать аккаунт</button>
    </form>
  </div>
</div>

<!-- ОСНОВНОЕ ПРИЛОЖЕНИЕ -->
<div id="app-screen" class="container hidden">
  <!-- 1. ЛИЧНЫЙ КАБИНЕТ / МОИ ЗАДАЧИ -->
  <section id="view-cabinet">
    <div class="card">
      <div class="row">
        <div>
          <h2 id="cab-name" style="margin:0;">—</h2>
          <div id="cab-sub" class="muted"></div>
        </div>
        <button class="btn-sm" onclick="openProfileModal()">⚙️ Профиль и тема</button>
      </div>
      <div class="grid-4" style="margin-top:14px;">
        <div class="stat-box"><div class="muted">Мои команды</div><div id="st-teams" class="stat-val">0</div></div>
        <div class="stat-box"><div class="muted">Активные задачи</div><div id="st-active" class="stat-val">0</div></div>
        <div class="stat-box"><div class="muted">Просрочено</div><div id="st-overdue" class="stat-val" style="color:var(--danger)">0</div></div>
        <div class="stat-box"><div class="muted">Выполнено</div><div id="st-done" class="stat-val" style="color:var(--ok)">0</div></div>
      </div>
    </div>

    <div class="tabs">
      <button class="tab-btn active" onclick="setCabSub('tasks', this)">📋 Мои задачи</button>
      <button class="tab-btn" onclick="setCabSub('projects', this)">📚 Текущие проекты</button>
      <button class="tab-btn" onclick="setCabSub('history', this)">✅ История работы</button>
      <button class="tab-btn" onclick="setCabSub('notes', this)">🔔 Уведомления <span id="badge-notes"></span></button>
    </div>

    <div id="cab-tasks"></div>
    <div id="cab-projects" class="hidden"></div>
    <div id="cab-history" class="hidden"></div>
    <div id="cab-notes" class="hidden"></div>
  </section>

  <!-- 2. КОМАНДЫ И ПОИСК -->
  <section id="view-teams" class="hidden">
    <div class="card">
      <div class="row">
        <h2 style="margin:0;">🌐 Команды</h2>
        <div class="row">
          <button class="btn-sm" onclick="openInviteAcceptModal()">🔗 Вступить по коду</button>
          <button class="btn-primary btn-sm" onclick="openCreateTeamModal()">+ Создать команду</button>
        </div>
      </div>
      <div class="row" style="margin-top:12px;">
        <input id="team-search-input" style="flex:1;" placeholder="Поиск открытых команд по названию или описанию..." oninput="searchTeams()">
      </div>
    </div>

    <h3>Мои команды</h3>
    <div id="my-teams-list" class="grid-2"></div>

    <h3 style="margin-top:20px;">Каталог команд</h3>
    <div id="public-teams-list" class="grid-2"></div>
    <h3 style="margin-top:24px;">🏆 Рейтинг команд</h3>
    <div id="team-leaderboard" class="leaderboard-list"></div>
  </section>

  <!-- 3. РАБОЧЕЕ ПРОСТРАНСТВО КОМАНДЫ -->
  <section id="view-workspace" class="hidden">
    <div class="card">
      <div class="row">
        <div>
          <div class="row" style="justify-content:flex-start;">
            <button class="btn-sm" onclick="showMainView('teams')">← Все команды</button>
            <span id="ws-role-pill" class="pill accent"></span>
            <span id="ws-pos-pill" class="pill"></span>
          </div>
          <h2 id="ws-title" style="margin:8px 0 4px;">Команда</h2>
          <div id="ws-desc" class="muted"></div>
        </div>
      </div>
    </div>

    <div class="tabs" id="ws-tabs">
      <button class="tab-btn active" onclick="switchWsTab('projects', this)">📚 Проекты и главы</button>
      <button class="tab-btn" onclick="switchWsTab('board', this)">🗂 Канбан-доска</button>
      <button class="tab-btn" onclick="switchWsTab('calendar', this)">🗓 Календарь</button>
      <button class="tab-btn" onclick="switchWsTab('activity', this)">⚡ Активность</button>
      <button class="tab-btn" onclick="switchWsTab('chat', this)">💬 Чат</button>
      <button class="tab-btn" onclick="switchWsTab('leaderboard', this)">🏆 Рейтинг</button>
      <button class="tab-btn" onclick="switchWsTab('files', this)">📁 Материалы</button>
      <button class="tab-btn" onclick="switchWsTab('members', this)">👥 Участники</button>
      <button class="tab-btn" id="ws-tab-analytics" onclick="switchWsTab('analytics', this)">📊 Статистика</button>
      <button class="tab-btn" id="ws-tab-admin" onclick="switchWsTab('admin', this)">⚙️ Управление</button>
    </div>

    <div id="ws-projects"></div>
    <div id="ws-board" class="hidden"></div>
    <div id="ws-calendar" class="hidden"></div>
    <div id="ws-activity" class="hidden"></div>
    <div id="ws-chat" class="hidden"></div>
    <div id="ws-leaderboard" class="hidden"></div>
    <div id="ws-files" class="hidden"></div>
    <div id="ws-members" class="hidden"></div>
    <div id="ws-analytics" class="hidden"></div>
    <div id="ws-admin" class="hidden"></div>
  </section>

  <!-- ЛИЧНЫЕ СООБЩЕНИЯ -->
  <section id="view-messages" class="hidden">
    <div class="card">
      <div class="row"><div><h2 style="margin:0 0 5px">✉️ Личные сообщения</h2><div class="muted">Переписка с участниками ваших команд. Доступ сохраняется только пока вы состоите хотя бы в одной общей команде.</div></div><button class="btn-sm" onclick="renderDmInbox()">↻ Обновить</button></div>
    </div>
    <div id="dm-root"></div>
  </section>

  <!-- 4. СИСТЕМНАЯ ПАНЕЛЬ ПЛАТФОРМЫ -->
  <section id="view-platform" class="hidden">
    <div class="card">
      <h2 style="margin:0 0 6px;">🛡 Системная панель платформы</h2>
      <p class="muted" style="margin:0;">Глобальный мониторинг всех команд и пользователей TEAM HUB.</p>
      <div id="plat-stats" class="grid-4" style="margin-top:14px;"></div>
    </div>
    <div class="grid-2">
      <div class="card"><h3>Все команды</h3><div id="plat-teams"></div></div>
      <div class="card"><h3>Пользователи</h3><div id="plat-users"></div></div>
    </div>
  </section>
</div>

<!-- НИЖНЯЯ НАВИГАЦИЯ -->
<nav id="bottom-nav" class="bottom-nav hidden">
  <button class="nav-item active" id="nav-cabinet" onclick="showMainView('cabinet')"><span>👤</span><span>Кабинет</span></button>
  <button class="nav-item" id="nav-teams" onclick="showMainView('teams')"><span>🌐</span><span>Команды</span></button>
  <button class="nav-item" id="nav-messages" onclick="showMainView('messages')"><span>✉️</span><span>Сообщения</span></button>
  <button class="nav-item hidden" id="nav-workspace" onclick="showMainView('workspace')"><span>🚀</span><span>Пространство</span></button>
  <button class="nav-item hidden" id="nav-platform" onclick="showMainView('platform')"><span>🛡</span><span>Платформа</span></button>
</nav>

<!-- МОДАЛЬНОЕ ОКНО -->
<div id="modal-bg" class="modal-bg" onclick="if(event.target===this) closeModal()">
  <div class="modal" id="modal-body"></div>
</div>

<script>
let STATE = { user: null, csrf: "", teams: [], my_tasks: [], my_projects: [], done_history: [], positions: [], stages: [], statuses: [], chapter_statuses: [] };
let WS = { teamId: null, team: null, members: [], projects: [], selectedProject: null, chapters: [], selectedChapter: null };
let DM = { userId: null, userName: "", inbox: [] };

const tgApp = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
if (tgApp) { tgApp.ready(); tgApp.expand(); }

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.display = "block";
  clearTimeout(window._tTimer);
  window._tTimer = setTimeout(() => el.style.display = "none", 3200);
}

async function api(url, opts = {}) {
  const headers = opts.headers || {};
  if (STATE.csrf && opts.method && opts.method !== "GET") headers["X-CSRF-Token"] = STATE.csrf;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.json);
  }
  const res = await fetch(url, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Ошибка запроса");
  return data;
}

function fmtDate(ts) {
  if (!ts) return "";
  return new Date(ts * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function fmtSize(b) {
  if (b < 1024) return b + " Б";
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " КБ";
  return (b / 1024 / 1024).toFixed(2) + " МБ";
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function openModal(html) {
  document.getElementById("modal-body").innerHTML = html;
  document.getElementById("modal-bg").classList.add("open");
}
function closeModal() { document.getElementById("modal-bg").classList.remove("open"); }

function switchAuthTab(tab) {
  document.getElementById("tab-login").classList.toggle("active", tab === "login");
  document.getElementById("tab-reg").classList.toggle("active", tab === "reg");
  document.getElementById("form-login").classList.toggle("hidden", tab !== "login");
  document.getElementById("form-reg").classList.toggle("hidden", tab !== "reg");
}

async function submitLogin(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api("/api/auth/login", { method: "POST", json: Object.fromEntries(f) });
    await boot();
  } catch (err) { toast(err.message); }
}

async function submitRegister(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api("/api/auth/register", { method: "POST", json: Object.fromEntries(f) });
    toast("Аккаунт создан!");
    await boot();
  } catch (err) { toast(err.message); }
}

async function loginTelegram() {
  if (!tgApp || !tgApp.initData) return toast("Откройте приложение внутри Telegram.");
  try {
    await api("/api/auth/telegram", { method: "POST", json: { initData: tgApp.initData } });
    await boot();
  } catch (err) { toast(err.message); }
}

async function logout() {
  await api("/api/auth/logout", { method: "POST" });
  STATE.user = null;
  WS.teamId = null;
  await boot();
}

async function boot() {
  const me = await api("/api/me");
  if (!me.user) {
    document.getElementById("auth-screen").classList.remove("hidden");
    document.getElementById("app-screen").classList.add("hidden");
    document.getElementById("bottom-nav").classList.add("hidden");
    document.getElementById("top-actions").innerHTML = "";
    if (tgApp && tgApp.initData) document.getElementById("tg-login-box").classList.remove("hidden");
    return;
  }
  STATE = me;
  document.documentElement.setAttribute("data-theme", me.user.theme || "cyber");
  document.getElementById("auth-screen").classList.add("hidden");
  document.getElementById("app-screen").classList.remove("hidden");
  document.getElementById("bottom-nav").classList.remove("hidden");
  const miniMode = document.body.dataset.appMode === "mini";
  document.getElementById("nav-platform").classList.toggle("hidden", miniMode || !me.platform_admin);
  const adminTab = document.getElementById("ws-tab-admin");
  if (adminTab) adminTab.classList.toggle("hidden", miniMode);
  document.getElementById("top-actions").innerHTML = `
    ${miniMode ? `<button class="btn-sm" onclick="openFullVersion()">Полная версия ↗</button>` : ``}
    <button class="btn-sm" onclick="showMainView('cabinet'); setCabSub('notes')">🔔 ${me.unread_notes || 0}</button>
    <button class="btn-sm" onclick="logout()">Выйти</button>
  `;
  renderCabinet();
  if (!WS.teamId) {
    showMainView(me.teams.length ? "cabinet" : "teams");
  }
}

function openFullVersion() {
  const url = window.location.origin + "/";
  if (tgApp && typeof tgApp.openLink === "function") tgApp.openLink(url);
  else window.location.href = url;
}

function showMainView(name) {
  if (document.body.dataset.appMode === "mini" && name === "platform") name = "cabinet";
  ["cabinet", "teams", "messages", "workspace", "platform"].forEach(v => {
    document.getElementById("view-" + v).classList.toggle("hidden", v !== name);
    const nav = document.getElementById("nav-" + v);
    if (nav) nav.classList.toggle("active", v === name);
  });
  if (name === "teams") { renderMyTeams(); searchTeams(); }
  if (name === "messages") renderDmInbox();
  if (name === "platform") loadPlatform();
}

function setCabSub(sub, btn) {
  if (btn) {
    btn.parentElement.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
  }
  ["tasks", "projects", "history", "notes"].forEach(s => {
    document.getElementById("cab-" + s).classList.toggle("hidden", s !== sub);
  });
  if (sub === "notes") loadNotifications();
}

function renderCabinet() {
  const u = STATE.user;
  document.getElementById("cab-name").textContent = u.name + (u.username ? ` (@${u.username})` : "");
  document.getElementById("cab-sub").textContent = u.bio || "Участник переводческих команд TEAM HUB";
  const active = STATE.my_tasks.filter(t => t.status !== "Готово");
  const overdue = active.filter(t => t.overdue);
  document.getElementById("st-teams").textContent = STATE.teams.length;
  document.getElementById("st-active").textContent = active.length;
  document.getElementById("st-overdue").textContent = overdue.length;
  document.getElementById("st-done").textContent = STATE.done_history.length;
  document.getElementById("badge-notes").textContent = STATE.unread_notes ? `(${STATE.unread_notes})` : "";

  const tBox = document.getElementById("cab-tasks");
  if (!STATE.my_tasks.length) {
    tBox.innerHTML = `<div class="card muted">У вас пока нет назначенных задач.</div>`;
  } else {
    tBox.innerHTML = STATE.my_tasks.map(t => `
      <div class="card">
        <div class="row">
          <div>
            <span class="pill accent">${esc(t.team_name)}</span>
            <span class="pill">${esc(t.stage)}</span>
            ${t.overdue ? '<span class="pill danger">Просрочено</span>' : (t.due_soon ? '<span class="pill warn">Скоро дедлайн</span>' : '')}
            <h4 style="margin:8px 0 4px;">${esc(t.project_title)} — Глава ${esc(t.chapter_number)}</h4>
            <div class="muted">${esc(t.details || "Без описания")} ${t.due ? "• Дедлайн: " + esc(t.due) : ""}</div>
          </div>
          <select onchange="quickTaskStatus(${t.id}, this.value)">
            ${STATE.statuses.map(s => `<option value="${s}" ${s === t.status ? "selected" : ""}>${s}</option>`).join("")}
          </select>
        </div>
      </div>
    `).join("");
  }

  document.getElementById("cab-projects").innerHTML = STATE.my_projects.length
    ? `<div class="grid-2">${STATE.my_projects.map(p => `
        <div class="card" onclick="openWorkspace(${p.team_id})" style="cursor:pointer;">
          <span class="pill accent">${esc(p.team_name)}</span>
          <span class="pill">${esc(p.section)}</span>
          <h4 style="margin:8px 0 4px;">${esc(p.title)}</h4>
          <div class="muted">${esc(p.description || "Открыть рабочее пространство команды →")}</div>
        </div>`).join("")}</div>`
    : `<div class="card muted">Нет активных проектов.</div>`;

  document.getElementById("cab-history").innerHTML = STATE.done_history.length
    ? STATE.done_history.map(h => `
        <div class="card row">
          <div><b>${esc(h.stage)}</b> • ${esc(h.project_title)}, гл. ${esc(h.chapter_number)} <span class="muted">(${esc(h.team_name)})</span></div>
          <span class="pill ok">Готово • ${fmtDate(h.updated)}</span>
        </div>`).join("")
    : `<div class="card muted">История выполненных задач пока пуста.</div>`;
}

async function quickTaskStatus(tid, status) {
  try {
    await api(`/api/tasks/${tid}`, { method: "PATCH", json: { status } });
    toast("Статус обновлён");
    await boot();
  } catch (err) { toast(err.message); }
}

async function loadNotifications() {
  const list = await api("/api/notifications");
  const box = document.getElementById("cab-notes");
  box.innerHTML = `<div class="row" style="margin-bottom:10px;"><span class="muted">Последние оповещения</span><button class="btn-sm" onclick="markNotesRead()">Отметить прочитанными</button></div>` +
    (list.length ? list.map(n => `
      <div class="card row" style="${n.read ? 'opacity:.7' : 'border-color:var(--accent)'}">
        <div>${esc(n.msg)}</div>
        <span class="muted">${fmtDate(n.created)}</span>
      </div>`).join("") : `<div class="card muted">Уведомлений нет.</div>`);
}

async function markNotesRead() {
  await api("/api/notifications/read", { method: "POST" });
  await boot();
  await loadNotifications();
}

function openProfileModal() {
  const u = STATE.user;
  openModal(`
    <h3>⚙️ Настройки аккаунта</h3>
    <form class="stack" onsubmit="saveProfile(event)">
      <label class="muted">Отображаемое имя</label>
      <input name="name" value="${esc(u.name)}" required>
      <label class="muted">О себе / специализация</label>
      <textarea name="bio" rows="2">${esc(u.bio)}</textarea>
      <label class="muted">Заголовок профиля</label>
      <input name="profile_title" maxlength="60" placeholder="Например: Senior Translator" value="${esc(u.profile_title || "")}">
      <label class="muted">Статус</label>
      <select name="profile_status">${["На связи","Занят","Не беспокоить","В отпуске"].map(x=>`<option ${u.profile_status===x?'selected':''}>${x}</option>`).join("")}</select>
      <label class="muted">Акцент профиля</label>
      <input name="profile_color" type="color" value="${esc(u.profile_color || "#8b5cf6")}" style="height:42px;padding:4px;">
      <label class="muted">Тема оформления</label>
      <select name="theme">
        <option value="light" ${u.theme==='light'?'selected':''}>Light — светлая</option>
        <option value="dark" ${u.theme==='dark'?'selected':''}>Dark — тёмная</option>
        <option value="rgb" ${u.theme==='rgb'?'selected':''}>RGB — неоновая</option>
        <option value="cyber" ${u.theme==='cyber'?'selected':''}>Cyber Purple</option>
        <option value="emerald" ${u.theme==='emerald'?'selected':''}>Emerald Matrix</option>
        <option value="crimson" ${u.theme==='crimson'?'selected':''}>Crimson Manga</option>
        <option value="amber" ${u.theme==='amber'?'selected':''}>Amber Gold</option>
      </select>
      <label><input type="checkbox" name="tg_notify" ${u.tg_notify ? "checked" : ""}> Получать уведомления в Telegram</label>
      <input name="password" type="password" placeholder="Новый пароль (если хотите сменить)">
      <div class="row">
        <button type="button" onclick="closeModal()">Отмена</button>
        <button type="submit" class="btn-primary">Сохранить</button>
      </div>
    </form>
  `);
}

async function saveProfile(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  const payload = {
    name: f.get("name"),
    bio: f.get("bio"),
    profile_title: f.get("profile_title"),
    profile_status: f.get("profile_status"),
    profile_color: f.get("profile_color"),
    theme: f.get("theme"),
    tg_notify: !!f.get("tg_notify"),
  };
  if (f.get("password")) payload.password = f.get("password");
  try {
    await api("/api/me", { method: "PATCH", json: payload });
    closeModal();
    toast("Настройки сохранены");
    await boot();
  } catch (err) { toast(err.message); }
}

function renderMyTeams() {
  const box = document.getElementById("my-teams-list");
  if (!STATE.teams.length) {
    box.innerHTML = `<div class="card muted">Вы ещё не состоите ни в одной команде. Создайте свою или подайте заявку!</div>`;
    return;
  }
  box.innerHTML = STATE.teams.map(t => `
    <div class="card" style="border-left: 4px solid ${esc(t.accent)};">
      <div class="row">
        <h3 style="margin:0;">${esc(t.name)}</h3>
        <span class="pill accent">${esc(t.role)} • ${esc(t.position)}</span>
      </div>
      <p class="muted">${esc(t.description || "Рабочее пространство команды")}</p>
      <div class="row">
        <span class="muted">👥 Участников: ${t.members_count}</span>
        <button class="btn-primary btn-sm" onclick="openWorkspace(${t.id})">Открыть пространство →</button>
      </div>
    </div>
  `).join("");
}

async function searchTeams() {
  const q = document.getElementById("team-search-input").value;
  const list = await api("/api/teams/search?q=" + encodeURIComponent(q));
  const box = document.getElementById("public-teams-list");
  box.innerHTML = list.length ? list.map(t => `
    <div class="card">
      <div class="row">
        <h4 style="margin:0;">${esc(t.name)}</h4>
        <span class="muted">👥 ${t.members} • 📚 ${t.projects}</span>
      </div>
      <p class="muted">${esc(t.description || "Без описания")}</p>
      <div>
        ${t.is_member ? `<button class="btn-sm" onclick="openWorkspace(${t.id})">Вы участник • Открыть</button>` :
          t.is_pending ? `<span class="pill warn">Заявка на рассмотрении</span>` :
          `<button class="btn-primary btn-sm" onclick="applyToTeam(${t.id}, '${esc(t.name)}')">Подать заявку</button>`}
      </div>
    </div>
  `).join("") : `<div class="card muted">Открытые команды не найдены.</div>`;
  renderTeamLeaderboard();
}

async function renderTeamLeaderboard() {
  const box=document.getElementById("team-leaderboard");
  if(!box) return;
  try {
    const rows=await api("/api/teams/leaderboard");
    box.innerHTML=rows.length?rows.slice(0,10).map(t=>`<article class="leader-row"><div class="leader-rank ${t.rank<=3?'top':''}">${t.rank<=3?['🥇','🥈','🥉'][t.rank-1]:t.rank}</div><div class="leader-avatar" style="--member-accent:${esc(t.accent)}">${esc(t.name.slice(0,1).toUpperCase())}</div><div class="leader-info"><b>${esc(t.name)}</b><div class="muted">${t.members} участников · ${t.projects} проектов · ${t.completed} задач выполнено</div></div><div class="leader-stats"><b>${t.score} XP</b></div></article>`).join(""):`<div class="card muted">Пока нет открытых команд.</div>`;
  } catch(e) { box.innerHTML=`<div class="card muted">Рейтинг пока недоступен.</div>`; }
}

async function applyToTeam(tid, name) {
  openModal(`
    <h3>Заявка в команду «${esc(name)}»</h3>
    <form class="stack" onsubmit="submitJoin(event, ${tid})">
      <textarea name="message" rows="3" placeholder="Напишите пару слов о вашем опыте (перевод, клин, тайп...)"></textarea>
      <div class="row">
        <button type="button" onclick="closeModal()">Отмена</button>
        <button type="submit" class="btn-primary">Отправить заявку</button>
      </div>
    </form>
  `);
}

async function submitJoin(e, tid) {
  e.preventDefault();
  const msg = new FormData(e.target).get("message");
  try {
    await api(`/api/teams/${tid}/join`, { method: "POST", json: { message: msg } });
    closeModal();
    toast("Заявка отправлена администрации команды!");
    searchTeams();
  } catch (err) { toast(err.message); }
}

function openCreateTeamModal() {
  openModal(`
    <h3>🚀 Создать новую команду</h3>
    <form class="stack" onsubmit="submitCreateTeam(event)">
      <input name="name" placeholder="Название команды (например, Игрушечный кролик)" required>
      <textarea name="description" rows="2" placeholder="Описание команды и тайтлов"></textarea>
      <label class="muted">Акцентный цвет команды</label>
      <select name="accent">
        <option value="#7c3aed">Фиолетовый неон</option>
        <option value="#06b6d4">Кибер-циан</option>
        <option value="#10b981">Изумрудный</option>
        <option value="#f43f5e">Малиновый</option>
        <option value="#f59e0b">Янтарный</option>
      </select>
      <label><input type="checkbox" name="is_public" checked> Показывать в общем поиске команд</label>
      <div class="row">
        <button type="button" onclick="closeModal()">Отмена</button>
        <button type="submit" class="btn-primary">Создать</button>
      </div>
    </form>
  `);
}

async function submitCreateTeam(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    const res = await api("/api/teams", {
      method: "POST",
      json: { name: f.get("name"), description: f.get("description"), accent: f.get("accent"), is_public: !!f.get("is_public") }
    });
    closeModal();
    toast("Команда создана!");
    await boot();
    await openWorkspace(res.id);
  } catch (err) { toast(err.message); }
}

function openInviteAcceptModal() {
  openModal(`
    <h3>🔗 Вступление по приглашению</h3>
    <form class="stack" onsubmit="submitInviteCode(event)">
      <input name="token" placeholder="Вставьте токен приглашения" required>
      <div class="row">
        <button type="button" onclick="closeModal()">Отмена</button>
        <button type="submit" class="btn-primary">Вступить</button>
      </div>
    </form>
  `);
}

async function submitInviteCode(e) {
  e.preventDefault();
  const token = new FormData(e.target).get("token").trim();
  try {
    const res = await api(`/api/invites/${encodeURIComponent(token)}/accept`, { method: "POST" });
    closeModal();
    toast("Заявка отправлена. Доступ появится после одобрения команды.");
    await boot();
  } catch (err) { toast(err.message); }
}

// ---------- РАБОЧЕЕ ПРОСТРАНСТВО КОМАНДЫ ----------
async function openWorkspace(tid) {
  WS.teamId = tid;
  WS.selectedProject = null;
  WS.selectedChapter = null;
  WS.team = await api(`/api/teams/${tid}`);
  WS.members = await api(`/api/teams/${tid}/members`);
  WS.projects = await api(`/api/teams/${tid}/projects`);

  document.getElementById("nav-workspace").classList.remove("hidden");
  document.getElementById("ws-title").textContent = WS.team.name;
  document.getElementById("ws-desc").textContent = WS.team.description || "Изолированное рабочее пространство команды";
  document.getElementById("ws-role-pill").textContent = WS.team.my_role;
  document.getElementById("ws-pos-pill").textContent = WS.team.my_position;

  const isMgr = ["manager", "admin", "owner"].includes(WS.team.my_role);
  document.getElementById("ws-tab-admin").classList.toggle("hidden", !isMgr);

  showMainView("workspace");
  switchWsTab("projects", document.querySelector("#ws-tabs .tab-btn"));
}

function switchWsTab(tab, btn) {
  if (btn) {
    document.querySelectorAll("#ws-tabs .tab-btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
  }
  ["projects", "board", "calendar", "activity", "chat", "leaderboard", "files", "members", "analytics", "admin"].forEach(t => {
    document.getElementById("ws-" + t).classList.toggle("hidden", t !== tab);
  });
  if (tab === "projects") renderWsProjects();
  if (tab === "board") renderWsBoard();
  if (tab === "calendar") renderWsCalendar();
  if (tab === "activity") renderWsActivity();
  if (tab === "chat") renderWsChat();
  if (tab === "leaderboard") renderWsLeaderboard();
  if (tab === "files") renderWsFiles();
  if (tab === "members") renderWsMembers();
  if (tab === "analytics") renderWsAnalytics();
  if (tab === "admin") renderWsAdmin();
}

function isWsManager() {
  return WS.team && ["manager", "admin", "owner"].includes(WS.team.my_role);
}

async function renderWsProjects() {
  const box = document.getElementById("ws-projects");
  if (WS.selectedChapter) {
    return renderChapterDetail(WS.selectedChapter);
  }
  if (WS.selectedProject) {
    const p = WS.projects.find(x => x.id === WS.selectedProject);
    const chapters = await api(`/api/projects/${p.id}/chapters`);
    WS.chapters = chapters;
    box.innerHTML = `
      <div class="card">
        <div class="row">
          <button class="btn-sm" onclick="WS.selectedProject=null; renderWsProjects()">← Все проекты</button>
          ${isWsManager() ? `<button class="btn-primary btn-sm" onclick="openAddChapterModal(${p.id})">+ Добавить главу</button>` : ""}
        </div>
        <h3 style="margin:10px 0 4px;">${esc(p.title)} <span class="pill">${esc(p.section)}</span></h3>
        <div class="muted">${esc(p.description || "")}</div>
      </div>
      ${chapters.length ? chapters.map(c => {
        const pct = c.tasks ? Math.round((c.done / c.tasks) * 100) : 0;
        return `
          <div class="card" onclick="WS.selectedChapter=${c.id}; renderWsProjects()" style="cursor:pointer;">
            <div class="row">
              <div>
                <b>Глава ${esc(c.number)}</b> ${c.title ? "— " + esc(c.title) : ""}
                <div class="muted" style="margin-top:4px;">
                  Статус: <b>${esc(c.status)}</b>
                  ${c.lead_name ? `• Ответственный: ${esc(c.lead_name)}` : ""}
                  ${c.due ? `• Дедлайн: ${esc(c.due)}` : ""}
                </div>
              </div>
              <div class="row">
                ${c.overdue ? '<span class="pill danger">Просрочена</span>' : ''}
                <span class="pill ok">${c.done}/${c.tasks} этапов (${pct}%)</span>
              </div>
            </div>
            <div class="progress"><div style="width:${pct}%"></div></div>
          </div>`;
      }).join("") : `<div class="card muted">В проекте пока нет глав.</div>`}
    `;
    return;
  }

  WS.projects = await api(`/api/teams/${WS.teamId}/projects`);
  const sections = [...new Set(WS.projects.map(p => p.section))];
  box.innerHTML = `
    <div class="row" style="margin-bottom:12px;">
      <span class="muted">Всего проектов: ${WS.projects.length}</span>
      ${isWsManager() ? `<button class="btn-primary btn-sm" onclick="openAddProjectModal()">+ Новый проект</button>` : ""}
    </div>
    ${!WS.projects.length ? `<div class="card muted">Проектов пока нет. Создайте первый тайтл!</div>` :
      sections.map(sec => `
        <h4 style="margin:12px 0 8px; color:var(--muted);">📂 Раздел: ${esc(sec)}</h4>
        <div class="grid-2">
          ${WS.projects.filter(p => p.section === sec).map(p => {
            const pct = p.tasks ? Math.round((p.done / p.tasks) * 100) : 0;
            return `
              <div class="card" onclick="WS.selectedProject=${p.id}; renderWsProjects()" style="cursor:pointer;">
                <div class="row">
                  <h4 style="margin:0;">${esc(p.title)}</h4>
                  <span class="pill">${esc(p.status)}</span>
                </div>
                <p class="muted">${esc(p.description || "Нажмите, чтобы открыть главы")}</p>
                <div class="row muted">
                  <span>Глав: ${p.done_chapters}/${p.chapters}</span>
                  <span>Задач: ${p.done}/${p.tasks} (${pct}%)</span>
                </div>
                <div class="progress"><div style="width:${pct}%"></div></div>
              </div>`;
          }).join("")}
        </div>
      `).join("")}
  `;
}

async function renderChapterDetail(cid) {
  const box = document.getElementById("ws-projects");
  const c = WS.chapters.find(x => x.id === cid);
  const [tasks, files] = await Promise.all([
    api(`/api/teams/${WS.teamId}/tasks?chapter_id=${cid}`),
    api(`/api/teams/${WS.teamId}/files?chapter_id=${cid}`)
  ]);
  box.innerHTML = `
    <div class="card">
      <div class="row">
        <button class="btn-sm" onclick="WS.selectedChapter=null; renderWsProjects()">← К списку глав</button>
        ${isWsManager() ? `
          <div class="row">
            <select onchange="updateChapterMeta(${cid}, {status: this.value})">
              ${STATE.chapter_statuses.map(s => `<option value="${s}" ${s===c.status?'selected':''}>${s}</option>`).join("")}
            </select>
            <button class="btn-primary btn-sm" onclick="openAddTaskModal(${cid})">+ Задача</button>
          </div>` : `<span class="pill accent">${esc(c.status)}</span>`}
      </div>
      <h3 style="margin:10px 0 4px;">Глава ${esc(c.number)} ${c.title ? "— " + esc(c.title) : ""}</h3>
      <div class="muted">${c.lead_name ? "Ответственный: " + esc(c.lead_name) : ""} ${c.due ? "• Дедлайн: " + esc(c.due) : ""}</div>
    </div>

    <h4>📋 Этапы и задачи главы</h4>
    ${tasks.length ? tasks.map(t => `
      <div class="card">
        <div class="row">
          <div>
            <span class="pill accent">${esc(t.stage)}</span>
            <b>${esc(t.assignee_name || "Не назначен")}</b>
            ${t.overdue ? '<span class="pill danger">Просрочено</span>' : ''}
            <div class="muted" style="margin-top:4px;">${esc(t.details || "")} ${t.due ? "• Срок: " + esc(t.due) : ""}</div>
          </div>
          <div class="row">
            <button class="btn-sm" onclick="openTaskModal(${t.id})">💬 Детали</button>
            <select onchange="patchTask(${t.id}, {status: this.value})">
              ${STATE.statuses.map(s => `<option value="${s}" ${s===t.status?'selected':''}>${s}</option>`).join("")}
            </select>
          </div>
        </div>
      </div>`).join("") : `<div class="card muted">Задач по главе пока нет.</div>`}

    <h4>🗂 Файлы главы</h4>
    <div class="card">
      <form class="row" onsubmit="uploadChapterFile(event, ${cid})">
        <input type="file" name="file" required style="flex:1;">
        <button type="submit" class="btn-primary btn-sm">Загрузить</button>
      </form>
    </div>
    ${files.map(f => `
      <div class="card row">
        <div>
          <b>${esc(f.name)}</b> <span class="pill">v${f.version}</span>
          <div class="muted">${fmtSize(f.size)} • Загрузил: ${esc(f.uploader_name)}</div>
        </div>
        <a class="btn-sm" style="background:var(--bg-elev); border:1px solid var(--border); border-radius:8px;" href="/api/files/${f.id}/download">⬇ Скачать</a>
      </div>`).join("")}
  `;
}

async function updateChapterMeta(cid, payload) {
  try {
    await api(`/api/chapters/${cid}`, { method: "PATCH", json: payload });
    toast("Глава обновлена");
    WS.chapters = await api(`/api/projects/${WS.selectedProject}/chapters`);
    renderWsProjects();
  } catch (err) { toast(err.message); }
}

function openAddProjectModal() {
  openModal(`
    <h3>📚 Новый проект</h3>
    <form class="stack" onsubmit="submitAddProject(event)">
      <input name="title" placeholder="Название тайтла" required>
      <input name="section" placeholder="Раздел (например: Манхва, Маньхуа, Ваншоты)" value="Основные">
      <textarea name="description" rows="2" placeholder="Краткое описание"></textarea>
      <div class="row">
        <button type="button" onclick="closeModal()">Отмена</button>
        <button type="submit" class="btn-primary">Создать проект</button>
      </div>
    </form>
  `);
}

async function submitAddProject(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api(`/api/teams/${WS.teamId}/projects`, { method: "POST", json: Object.fromEntries(f) });
    closeModal();
    toast("Проект добавлен");
    renderWsProjects();
  } catch (err) { toast(err.message); }
}

function openAddChapterModal(pid) {
  openModal(`
    <h3>📄 Добавить главу</h3>
    <form class="stack" onsubmit="submitAddChapter(event, ${pid})">
      <input name="number" placeholder="Номер главы (например: 15 или 15.5)" required>
      <input name="title" placeholder="Название главы (необязательно)">
      <label class="muted">Ответственный за главу</label>
      <select name="lead_id">
        <option value="">— Не выбран —</option>
        ${WS.members.map(m => `<option value="${m.id}">${esc(m.name)} (${esc(m.position)})</option>`).join("")}
      </select>
      <label class="muted">Дедлайн главы</label>
      <input name="due" type="date">
      <label><input type="checkbox" name="auto_pipeline" checked> Автоматически создать задачи на все этапы (Перевод → Публикация)</label>
      <div class="row">
        <button type="button" onclick="closeModal()">Отмена</button>
        <button type="submit" class="btn-primary">Добавить</button>
      </div>
    </form>
  `);
}

async function submitAddChapter(e, pid) {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api(`/api/projects/${pid}/chapters`, {
      method: "POST",
      json: {
        number: f.get("number"),
        title: f.get("title"),
        lead_id: f.get("lead_id") || null,
        due: f.get("due"),
        auto_pipeline: !!f.get("auto_pipeline"),
      }
    });
    closeModal();
    toast("Глава создана");
    renderWsProjects();
  } catch (err) { toast(err.message); }
}

function openAddTaskModal(cid) {
  openModal(`
    <h3>📋 Новая задача</h3>
    <form class="stack" onsubmit="submitAddTask(event, ${cid})">
      <label class="muted">Этап работы</label>
      <select name="stage">${STATE.stages.map(s => `<option value="${s}">${s}</option>`).join("")}</select>
      <label class="muted">Конкретный исполнитель</label>
      <select name="assignee">
        <option value="">— Автоподбор по должности ниже —</option>
        ${WS.members.map(m => `<option value="${m.id}">${esc(m.name)} (${esc(m.position)})</option>`).join("")}
      </select>
      <label class="muted">Или назначить по должности (наименьшая загрузка)</label>
      <select name="by_position">
        <option value="">— Не выбирать —</option>
        ${STATE.positions.map(p => `<option value="${p}">${p}</option>`).join("")}
      </select>
      <input name="due" type="date">
      <textarea name="details" rows="2" placeholder="Комментарий / инструкция к задаче"></textarea>
      <div class="row">
        <button type="button" onclick="closeModal()">Отмена</button>
        <button type="submit" class="btn-primary">Создать задачу</button>
      </div>
    </form>
  `);
}

async function submitAddTask(e, cid) {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api(`/api/chapters/${cid}/tasks`, {
      method: "POST",
      json: {
        stage: f.get("stage"),
        assignee: f.get("assignee") ? Number(f.get("assignee")) : null,
        by_position: f.get("by_position"),
        due: f.get("due"),
        details: f.get("details"),
      }
    });
    closeModal();
    toast("Задача создана");
    renderWsProjects();
  } catch (err) { toast(err.message); }
}

async function patchTask(tid, payload) {
  try {
    await api(`/api/tasks/${tid}`, { method: "PATCH", json: payload });
    toast("Задача обновлена");
    if (!document.getElementById("ws-board").classList.contains("hidden")) renderWsBoard();
    else renderWsProjects();
  } catch (err) { toast(err.message); }
}

async function openTaskModal(tid) {
  const t = await api(`/api/tasks/${tid}`);
  openModal(`
    <div class="row">
      <span class="pill accent">${esc(t.stage)}</span>
      <span class="pill">${esc(t.project_title)} • Глава ${esc(t.chapter_number)}</span>
    </div>
    <h3 style="margin:10px 0 4px;">Исполнитель: ${esc(t.assignee_name || "Не назначен")}</h3>
    <p class="muted">${esc(t.details || "Без описания")} ${t.due ? "• Дедлайн: " + esc(t.due) : ""}</p>
    ${isWsManager() ? `
      <div class="card stack">
        <label class="muted">Сменить исполнителя</label>
        <select onchange="patchTask(${t.id}, {assignee: this.value ? Number(this.value) : null})">
          <option value="">— Не назначен —</option>
          ${WS.members.map(m => `<option value="${m.id}" ${m.id===t.assignee?'selected':''}>${esc(m.name)} (${esc(m.position)})</option>`).join("")}
        </select>
      </div>` : ""}
    <h4>💬 Комментарии (${t.comments.length})</h4>
    <div class="stack" style="margin-bottom:10px;">
      ${t.comments.map(c => `<div class="stat-box"><b>${esc(c.name)}</b> <span class="muted">${fmtDate(c.created)}</span><div>${esc(c.body)}</div></div>`).join("") || '<div class="muted">Комментариев пока нет.</div>'}
    </div>
    <form class="row" onsubmit="sendTaskComment(event, ${t.id})">
      <input name="body" placeholder="Написать комментарий..." required style="flex:1;">
      <button type="submit" class="btn-primary btn-sm">Отправить</button>
    </form>
    <h4 style="margin-top:14px;">📜 История изменений</h4>
    <div class="muted">${t.history.map(h => `<div>• ${esc(h.name || "Система")} ${esc(h.msg)} (${fmtDate(h.created)})</div>`).join("") || "Пусто"}</div>
  `);
}

async function sendTaskComment(e, tid) {
  e.preventDefault();
  const body = new FormData(e.target).get("body");
  try {
    await api(`/api/tasks/${tid}/comments`, { method: "POST", json: { body } });
    openTaskModal(tid);
  } catch (err) { toast(err.message); }
}

// ---------- КАНБАН-ДОСКА С DRAG & DROP ----------
async function renderWsBoard() {
  const cols = await api(`/api/teams/${WS.teamId}/board`);
  const box = document.getElementById("ws-board");
  box.innerHTML = `
    <div class="muted" style="margin-bottom:10px;">Перетаскивайте карточки между колонками или меняйте статус выпадающим списком.</div>
    <div class="kanban">
      ${STATE.statuses.map(st => `
        <div class="k-col" ondragover="event.preventDefault(); this.classList.add('drag-over')"
             ondragleave="this.classList.remove('drag-over')"
             ondrop="onDropCard(event, '${st}', this)">
          <div class="row" style="margin-bottom:10px;">
            <b>${st}</b>
            <span class="pill">${(cols[st] || []).length}</span>
          </div>
          ${(cols[st] || []).map(k => `
            <div class="k-card" draggable="true" ondragstart="event.dataTransfer.setData('text/plain', '${k.id}')">
              <div class="row">
                <span class="pill accent">${esc(k.stage)}</span>
                ${k.overdue ? '<span class="pill danger">!</span>' : ''}
              </div>
              <div style="font-weight:700; margin:6px 0 2px;">${esc(k.project_title)} • гл. ${esc(k.chapter_number)}</div>
              <div class="muted">👤 ${esc(k.assignee_name || "Свободна")}</div>
              ${k.due ? `<div class="muted">📅 ${esc(k.due)}</div>` : ""}
              <div class="row" style="margin-top:8px;">
                <button class="btn-sm" onclick="openTaskModal(${k.id})">💬</button>
                <select class="btn-sm" onchange="patchTask(${k.id}, {status: this.value})">
                  ${STATE.statuses.map(s => `<option value="${s}" ${s===k.status?'selected':''}>${s}</option>`).join("")}
                </select>
              </div>
            </div>
          `).join("")}
        </div>
      `).join("")}
    </div>
  `;
}

async function onDropCard(e, newStatus, colEl) {
  e.preventDefault();
  colEl.classList.remove("drag-over");
  const tid = e.dataTransfer.getData("text/plain");
  if (tid) await patchTask(Number(tid), { status: newStatus });
}

// ---------- КАЛЕНДАРЬ И ДЕДЛАЙНЫ ----------
async function renderWsCalendar() {
  const box = document.getElementById("ws-calendar");
  box.innerHTML = `<div class="card"><div class="row"><div><h3 style="margin:0 0 4px">Календарь команды</h3><div class="muted">Дедлайны задач и контрольные даты глав в одном месте.</div></div><span class="pill accent">LIVE DATA</span></div><div class="calendar-filters"><input id="cal-search" placeholder="Найти задачу, проект или исполнителя…" oninput="filterCalendar()"><select id="cal-status" onchange="filterCalendar()"><option value="">Все статусы</option>${STATE.statuses.map(x=>`<option>${esc(x)}</option>`).join("")}</select><select id="cal-range" onchange="filterCalendar()"><option value="all">Все даты</option><option value="7">Ближайшие 7 дней</option><option value="30">Ближайшие 30 дней</option><option value="overdue">Просроченные</option><option value="none">Без дедлайна</option></select></div></div><div id="calendar-results"><div class="card muted">Загружаем календарь…</div></div>`;
  try {
    const [tasks, chaptersByProject] = await Promise.all([
      api(`/api/teams/${WS.teamId}/tasks`),
      Promise.all(WS.projects.map(p => api(`/api/projects/${p.id}/chapters`).then(ch => ch.map(c => ({...c, project_title:p.title, project_id:p.id})))) )
    ]);
    WS.calendarItems = [
      ...tasks.map(t => ({kind:"task", id:t.id, title:`${t.project_title} • Глава ${t.chapter_number}`, subtitle:`${t.stage} · ${t.assignee_name || "Без исполнителя"}`, date:t.due || "", status:t.status, overdue:!!t.overdue, raw:t})),
      ...chaptersByProject.flat().filter(c=>c.due).map(c => ({kind:"chapter", id:c.id, title:`${c.project_title} • Глава ${c.number}`, subtitle:"Контрольная дата главы", date:c.due, status:c.status, overdue:c.due < new Date().toISOString().slice(0,10) && !["Готово","Опубликовано"].includes(c.status), raw:c}))
    ];
    filterCalendar();
  } catch(e) { box.innerHTML = `<div class="card muted">Не удалось загрузить календарь: ${esc(e.message)}</div>`; }
}

function filterCalendar() {
  const box = document.getElementById("calendar-results");
  if (!box || !WS.calendarItems) return;
  const query = (document.getElementById("cal-search")?.value || "").trim().toLowerCase();
  const status = document.getElementById("cal-status")?.value || "";
  const range = document.getElementById("cal-range")?.value || "all";
  const today = new Date(); today.setHours(0,0,0,0);
  const items = WS.calendarItems.filter(x => {
    const hay = `${x.title} ${x.subtitle}`.toLowerCase();
    if (query && !hay.includes(query)) return false;
    if (status && x.status !== status) return false;
    if (range === "none" && x.date) return false;
    if (range !== "all" && range !== "none") {
      if (!x.date) return false;
      const d = new Date(`${x.date}T00:00:00`);
      const diff = Math.round((d-today)/86400000);
      if (range === "overdue" ? !(diff < 0 && x.status !== "Готово") : !(diff >= 0 && diff <= Number(range))) return false;
    }
    return true;
  }).sort((a,b)=>(a.date||"9999").localeCompare(b.date||"9999"));
  if (!items.length) { box.innerHTML = `<div class="card empty-state"><div class="empty-icon">🗓</div><b>Ничего не найдено</b><div class="muted">Попробуйте изменить фильтры или добавить дедлайны задачам и главам.</div></div>`; return; }
  const groups = {};
  items.forEach(x => { const key=x.date || "Без дедлайна"; (groups[key] ||= []).push(x); });
  box.innerHTML = `<div class="calendar-summary"><div class="stat-box"><div class="muted">Всего событий</div><div class="stat-val">${items.length}</div></div><div class="stat-box"><div class="muted">Просрочено</div><div class="stat-val" style="color:var(--danger)">${items.filter(x=>x.overdue).length}</div></div><div class="stat-box"><div class="muted">Ближайшие 7 дней</div><div class="stat-val">${items.filter(x=>{if(!x.date)return false;let d=new Date(x.date+"T00:00:00");let n=new Date();n.setHours(0,0,0,0);let k=(d-n)/86400000;return k>=0&&k<=7}).length}</div></div></div>` + Object.entries(groups).map(([date,arr])=>`<section class="calendar-day"><div class="calendar-date"><span>${date === "Без дедлайна" ? "∞" : esc(date)}</span><span class="pill">${arr.length}</span></div><div class="calendar-events">${arr.map(x=>`<article class="calendar-event ${x.overdue?'is-overdue':''}"><span class="event-mark ${x.kind}"></span><div class="event-main"><b>${esc(x.title)}</b><div class="muted">${esc(x.subtitle)}</div></div><span class="pill ${x.overdue?'danger':x.status==='Готово'?'ok':'accent'}">${esc(x.status)}</span>${x.kind==='task'?`<button class="btn-sm" onclick="openTaskModal(${x.id})">Открыть</button>`:`<button class="btn-sm" onclick="WS.selectedProject=${x.raw.project_id}; WS.selectedChapter=${x.id}; switchWsTab('projects',document.querySelector('#ws-tabs .tab-btn'))">Открыть</button>`}</article>`).join("")}</div></section>`).join("");
}

// ---------- ЛЕНТА СОБЫТИЙ ----------
async function renderWsActivity() {
  const box = document.getElementById("ws-activity");
  box.innerHTML = `<div class="card"><div class="row"><div><h3 style="margin:0 0 4px">Журнал команды</h3><div class="muted">История изменений и действий участников.</div></div><button class="btn-sm" onclick="renderWsActivity()">↻ Обновить</button></div></div><div class="card muted">Загружаем события…</div>`;
  try {
    const feed = await api(`/api/teams/${WS.teamId}/activity`);
    box.innerHTML = `<div class="card"><div class="row"><div><h3 style="margin:0 0 4px">Журнал команды</h3><div class="muted">Последние действия в рабочем пространстве.</div></div><button class="btn-sm" onclick="renderWsActivity()">↻ Обновить</button></div></div>` + (feed.length ? `<div class="activity-stream">${feed.map((a,i)=>`<article class="activity-item"><div class="activity-dot">${i===0?'✦':'•'}</div><div class="activity-copy"><div><b>${esc(a.name || "Система")}</b> ${esc(a.msg)}</div><div class="muted">${fmtDate(a.created)}</div></div></article>`).join("")}</div>` : `<div class="card empty-state"><div class="empty-icon">⚡</div><b>Пока тихо</b><div class="muted">Когда участники начнут работать с проектами и задачами, здесь появится история.</div></div>`);
  } catch(e) { box.innerHTML = `<div class="card muted">Не удалось загрузить журнал: ${esc(e.message)}</div>`; }
}

// ---------- ЧАТ КОМАНДЫ ----------
async function renderWsChat() {
  const box = document.getElementById("ws-chat");
  box.innerHTML = `<div class="card chat-shell"><div class="row"><div><h3 style="margin:0 0 4px">💬 Чат команды</h3><div class="muted">Общие обсуждения, вопросы и координация работы.</div></div><button class="btn-sm" onclick="renderWsChat()">↻ Обновить</button></div><div class="muted" style="padding:22px;text-align:center">Загружаем сообщения…</div></div>`;
  try {
    const messages = await api(`/api/teams/${WS.teamId}/chat`);
    box.innerHTML = `<div class="card chat-shell"><div class="row"><div><h3 style="margin:0 0 4px">💬 Чат команды</h3><div class="muted">Сообщения видны только участникам этой команды.</div></div><button class="btn-sm" onclick="renderWsChat()">↻ Обновить</button></div><div class="chat-messages" id="chat-messages">${messages.length ? messages.map(renderChatMessage).join("") : `<div class="chat-empty"><div style="font-size:32px">✦</div><b>Здесь пока тихо</b><div class="muted">Начните обсуждение — первое сообщение за вами.</div></div>`}</div><form class="chat-compose" onsubmit="sendTeamMessage(event)"><textarea name="body" rows="2" maxlength="2000" placeholder="Напишите сообщение…" required></textarea><button class="btn-primary" type="submit">Отправить ↗</button></form><div class="muted chat-hint">Enter — новая строка · до 2000 символов</div></div>`;
    const stream = document.getElementById("chat-messages");
    if (stream) stream.scrollTop = stream.scrollHeight;
  } catch (e) { box.innerHTML = `<div class="card">Не удалось открыть чат: ${esc(e.message)}</div>`; }
}

function renderChatMessage(m) {
  const mine = m.user_id === STATE.user.id;
  const color = /^#[0-9a-f]{6}$/i.test(m.profile_color || "") ? m.profile_color : "#8b5cf6";
  return `<article class="chat-message ${mine ? 'mine' : ''}"><div class="chat-avatar" style="--chat-accent:${color}">${esc((m.name || '?').slice(0,1).toUpperCase())}</div><div class="chat-bubble"><div class="chat-meta"><b>${esc(m.name)}</b>${m.profile_title ? `<span>${esc(m.profile_title)}</span>` : ''}<time>${fmtDate(m.created)}</time></div><div class="chat-body">${esc(m.body).replace(/\n/g, '<br>')}</div></div></article>`;
}

async function sendTeamMessage(e) {
  e.preventDefault();
  const form = e.target;
  const field = form.elements.body;
  const value = field.value.trim();
  if (!value) return;
  const button = form.querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    await api(`/api/teams/${WS.teamId}/chat`, { method: "POST", json: { body: value } });
    await renderWsChat();
    const next = document.querySelector('#ws-chat textarea[name="body"]');
    if (next) next.focus();
  } catch (err) { toast(err.message); button.disabled = false; }
}

// ---------- ЛИЧНЫЕ СООБЩЕНИЯ ----------
async function renderDmInbox() {
  const root = document.getElementById("dm-root");
  root.innerHTML = `<div class="card muted">Загружаем переписки…</div>`;
  try {
    DM.inbox = await api("/api/messages");
    if (DM.userId && !DM.inbox.some(x => x.id === DM.userId)) { DM.userId = null; DM.userName = ""; }
    root.innerHTML = `<div class="dm-layout"><div class="card"><h3 style="margin-top:0">Контакты</h3><div class="dm-contacts">${DM.inbox.length ? DM.inbox.map(u => `<button class="dm-contact ${DM.userId===u.id?'active':''}" onclick="openDmConversation(${u.id},decodeURIComponent('${encodeURIComponent(u.name)}'))"><span class="dm-avatar" style="--dm-accent:${esc(u.profile_color||'#8b5cf6')}">${esc((u.name||'?').slice(0,1).toUpperCase())}</span><span class="dm-contact-copy"><b>${esc(u.name)}</b><small>${esc(u.last_body || u.profile_title || u.username || 'Начать переписку')}</small></span>${u.unread?`<span class="dm-unread">${u.unread}</span>`:''}</button>`).join('') : `<div class="empty-state"><div class="empty-icon">✉️</div><b>Пока нет контактов</b><div class="muted">Личные сообщения доступны участникам одной команды.</div></div>`}</div></div><div class="card dm-thread" id="dm-thread">${DM.userId?`<div class="muted">Открываем переписку…</div>`:`<div class="empty-state" style="margin:auto"><div class="empty-icon">💬</div><b>Выберите собеседника</b><div class="muted">Ваши общие командные контакты появятся слева.</div></div>`}</div></div>`;
    if (DM.userId) await loadDmConversation();
  } catch(e) { root.innerHTML = `<div class="card">Не удалось загрузить сообщения: ${esc(e.message)}</div>`; }
}

async function openDmConversation(uid, name) {
  DM.userId = uid; DM.userName = name;
  await renderDmInbox();
}

async function loadDmConversation() {
  const thread = document.getElementById("dm-thread");
  if (!thread || !DM.userId) return;
  try {
    const rows = await api(`/api/messages/${DM.userId}`);
    thread.innerHTML = `<div class="row"><div><h3 style="margin:0">${esc(DM.userName)}</h3><div class="muted">Личная переписка</div></div><button class="btn-sm" onclick="renderDmInbox()">↻</button></div><div class="dm-stream" id="dm-stream">${rows.length ? rows.map(m => `<article class="dm-bubble ${m.sender_id===STATE.user.id?'mine':''}"><div>${esc(m.body).replace(/\n/g,'<br>')}</div><time>${fmtDate(m.created)}${m.sender_id===STATE.user.id?' · Вы':''}</time></article>`).join('') : `<div class="muted" style="margin:auto;text-align:center">Начните разговор — напишите первое сообщение.</div>`}</div><form class="dm-compose" onsubmit="sendDmMessage(event)"><textarea name="body" rows="2" maxlength="2000" placeholder="Сообщение…" required></textarea><button class="btn-primary" type="submit">Отправить ↗</button></form>`;
    const stream = document.getElementById("dm-stream"); if (stream) stream.scrollTop = stream.scrollHeight;
    DM.inbox = await api("/api/messages");
  } catch(e) { thread.innerHTML = `<div class="muted">Не удалось открыть переписку: ${esc(e.message)}</div>`; }
}

async function sendDmMessage(e) {
  e.preventDefault(); const form=e.target; const field=form.elements.body; const value=field.value.trim();
  if (!value || !DM.userId) return;
  const button=form.querySelector('button[type="submit"]'); button.disabled=true;
  try { await api(`/api/messages/${DM.userId}`,{method:"POST",json:{body:value}}); await loadDmConversation(); const next=document.querySelector('#dm-thread textarea[name="body"]'); if(next) next.focus(); }
  catch(err){toast(err.message);button.disabled=false;}
}

// ---------- РЕЙТИНГ И ДОСТИЖЕНИЯ ----------
async function renderWsLeaderboard() {
  const box=document.getElementById("ws-leaderboard");
  box.innerHTML=`<div class="card"><h3>🏆 Рейтинг участников</h3><div class="muted">Очки рассчитываются по завершённым задачам внутри этой команды.</div></div><div class="card muted">Загружаем рейтинг…</div>`;
  try {
    const rows=await api(`/api/teams/${WS.teamId}/leaderboard`);
    box.innerHTML=`<div class="card leaderboard-hero"><div><span class="pill accent">TEAM LEADERBOARD</span><h2>Вклад каждого участника</h2><p class="muted">10 очков за выполненную задачу. Активные задачи учитываются отдельно.</p></div><div class="leaderboard-trophy">🏆</div></div>`+(rows.length?`<div class="leaderboard-list">${rows.map(r=>`<article class="leader-row"><div class="leader-rank ${r.rank<=3?'top':''}">${r.rank<=3?['🥇','🥈','🥉'][r.rank-1]:r.rank}</div><div class="leader-avatar" style="--member-accent:${esc(r.profile_color||'#8b5cf6')}">${esc((r.name||'?').slice(0,1).toUpperCase())}</div><div class="leader-info"><b>${esc(r.name)}</b><div class="muted">${esc(r.profile_title||r.position||'Участник')} · ${esc(r.profile_status||'')}</div><div class="achievement-tags">${(r.achievements||[]).map(a=>`<span class="pill accent">${esc(a)}</span>`).join('')}</div></div><div class="leader-stats"><b>${r.score||0} XP</b><span class="muted">${r.completed||0} готово</span></div></article>`).join('')}</div>`:`<div class="card empty-state">Пока нет участников или задач для рейтинга.</div>`);
  } catch(e) { box.innerHTML=`<div class="card">Не удалось загрузить рейтинг: ${esc(e.message)}</div>`; }
}

// ---------- ФАЙЛЫ КОМАНДЫ ----------
async function renderWsFiles() {
  const files = await api(`/api/teams/${WS.teamId}/files`);
  const box = document.getElementById("ws-files");
  box.innerHTML = files.length ? files.map(f => `
    <div class="card row">
      <div>
        <b>${esc(f.name)}</b> <span class="pill">v${f.version}</span>
        <div class="muted">${esc(f.project_title || "")} ${f.chapter_number ? "• Глава " + esc(f.chapter_number) : ""} • ${fmtSize(f.size)} • ${esc(f.uploader_name)}</div>
      </div>
      <div class="row">
        <a class="btn-sm" style="background:var(--bg-elev); border:1px solid var(--border); border-radius:8px;" href="/api/files/${f.id}/download">⬇ Скачать</a>
        <button class="btn-danger btn-sm" onclick="deleteFile(${f.id})">🗑</button>
      </div>
    </div>
  `).join("") : `<div class="card muted">Загруженных материалов пока нет. Загрузить файлы можно внутри любой главы.</div>`;
}

async function uploadChapterFile(e, cid) {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    await api(`/api/chapters/${cid}/files`, { method: "POST", body: fd });
    toast("Файл загружен");
    renderWsProjects();
  } catch (err) { toast(err.message); }
}

async function deleteFile(fid) {
  try {
    await api(`/api/files/${fid}`, { method: "DELETE" });
    toast("Файл удалён");
    renderWsFiles();
  } catch (err) { toast(err.message); }
}

// ---------- УЧАСТНИКИ ----------
async function renderWsMembers() {
  WS.members = await api(`/api/teams/${WS.teamId}/members`);
  const box = document.getElementById("ws-members");
  box.innerHTML = WS.members.map(m => `
    <div class="card row">
      <div>
        <b>${esc(m.name)}</b> ${m.username ? `<span class="muted">(@${esc(m.username)})</span>` : ""}
        <div style="margin-top:4px;">
          <span class="pill accent">${esc(m.role)}</span>
          <span class="pill">${esc(m.position)}</span>
          <span class="pill ok">Готово: ${m.done_tasks}</span>
          <span class="pill">В работе: ${m.active_tasks}</span>
        </div>
        ${m.bio ? `<div class="muted" style="margin-top:4px;">${esc(m.bio)}</div>` : ""}
      </div>
      ${isWsManager() && m.role !== "owner" ? `
        <div class="row">
          <select onchange="changeMember(${m.id}, {position: this.value})">
            ${STATE.positions.map(p => `<option value="${p}" ${p===m.position?'selected':''}>${p}</option>`).join("")}
          </select>
          ${WS.team.my_role === "owner" || WS.team.my_role === "admin" ? `
            <select onchange="changeMember(${m.id}, {role: this.value})">
              <option value="member" ${m.role==='member'?'selected':''}>member</option>
              <option value="manager" ${m.role==='manager'?'selected':''}>manager</option>
              ${WS.team.my_role === "owner" ? `<option value="admin" ${m.role==='admin'?'selected':''}>admin</option>` : ""}
            </select>` : ""}
          <button class="btn-danger btn-sm" onclick="kickMember(${m.id})">Исключить</button>
        </div>` : ""}
    </div>
  `).join("");
}

async function changeMember(uid, payload) {
  try {
    await api(`/api/teams/${WS.teamId}/members/${uid}`, { method: "PATCH", json: payload });
    toast("Данные участника обновлены");
    renderWsMembers();
  } catch (err) { toast(err.message); }
}

async function kickMember(uid) {
  try {
    await api(`/api/teams/${WS.teamId}/members/${uid}`, { method: "DELETE" });
    toast("Участник исключён");
    renderWsMembers();
  } catch (err) { toast(err.message); }
}

// ---------- АНАЛИТИКА ----------
async function renderWsAnalytics() {
  const [data, feed] = await Promise.all([
    api(`/api/teams/${WS.teamId}/analytics`),
    api(`/api/teams/${WS.teamId}/activity`)
  ]);
  const s = data.summary;
  document.getElementById("ws-analytics").innerHTML = `
    <div class="grid-4" style="margin-bottom:14px;">
      <div class="stat-box"><div class="muted">Завершено глав</div><div class="stat-val">${s.done_chapters}/${s.total_chapters}</div></div>
      <div class="stat-box"><div class="muted">Выполнено задач</div><div class="stat-val">${s.done_tasks}/${s.total_tasks}</div></div>
      <div class="stat-box"><div class="muted">Просрочено задач</div><div class="stat-val" style="color:var(--danger)">${s.overdue_tasks}</div></div>
      <div class="stat-box"><div class="muted">Участников</div><div class="stat-val">${data.members.length}</div></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <h3>🏆 Личная статистика участников</h3>
        ${data.members.map(m => `
          <div class="row" style="padding:8px 0; border-bottom:1px solid var(--border);">
            <div><b>${esc(m.name)}</b> <span class="muted">(${esc(m.position)})</span></div>
            <div><span class="pill ok">✓ ${m.done}</span> <span class="pill">⏳ ${m.in_progress}</span></div>
          </div>`).join("")}
      </div>
      <div class="card">
        <h3>📜 Активность команды</h3>
        ${feed.slice(0, 20).map(a => `<div style="padding:6px 0; border-bottom:1px solid var(--border); font-size:13px;"><b>${esc(a.name || "Система")}</b> ${esc(a.msg)} <span class="muted">• ${fmtDate(a.created)}</span></div>`).join("") || '<div class="muted">Пока пусто</div>'}
      </div>
    </div>
  `;
}

// ---------- ПАНЕЛЬ АДМИНИСТРАТОРА КОМАНДЫ ----------
async function renderWsAdmin() {
  const [reqs, invites, perms] = await Promise.all([
    api(`/api/teams/${WS.teamId}/requests`),
    api(`/api/teams/${WS.teamId}/invites`),
    api(`/api/teams/${WS.teamId}/permissions`)
  ]);
  document.getElementById("ws-admin").innerHTML = `
    <div class="grid-2">
      <div class="card">
        <h3>📩 Заявки на вступление (${reqs.length})</h3>
        ${reqs.length ? reqs.map(r => `
          <div class="stat-box" style="margin-bottom:8px;">
            <div class="row"><b>${esc(r.name)}</b><span class="muted">${fmtDate(r.created)}</span></div>
            <p class="muted">${esc(r.message || "Без сообщения")}</p>
            <div class="row">
              <button class="btn-primary btn-sm" onclick="resolveReq(${r.id}, 'approve')">Принять</button>
              <button class="btn-danger btn-sm" onclick="resolveReq(${r.id}, 'decline')">Отклонить</button>
            </div>
          </div>`).join("") : '<div class="muted">Новых заявок нет.</div>'}
      </div>

      <div class="card">
        <div class="row">
          <h3 style="margin:0;">🔗 Приглашения</h3>
          <button class="btn-primary btn-sm" onclick="createTeamInvite()">+ Создать код</button>
        </div>
        <div style="margin-top:10px;">
          ${invites.map(i => `<div class="stat-box row" style="margin-bottom:6px;"><code>${esc(i.token)}</code><span class="muted">Исп: ${i.uses}${i.max_uses ? "/"+i.max_uses : ""}</span></div>`).join("") || '<div class="muted">Активных приглашений нет.</div>'}
        </div>
      </div>
    </div>

    <div class="card">
      <h3>🔐 Права должностей по этапам</h3>
      <form onsubmit="saveTeamPerms(event)">
        ${STATE.positions.map(pos => `
          <div style="padding:8px 0; border-bottom:1px solid var(--border);">
            <b>${pos}:</b>
            <div class="row" style="justify-content:flex-start; margin-top:6px;">
              ${STATE.stages.map(st => `
                <label class="pill" style="cursor:pointer;">
                  <input type="checkbox" name="${pos}" value="${st}" ${(perms[pos]||[]).includes(st) ? "checked" : ""}> ${st}
                </label>`).join("")}
            </div>
          </div>`).join("")}
        <button type="submit" class="btn-primary" style="margin-top:12px;">Сохранить права</button>
      </form>
    </div>
  `;
}

async function resolveReq(rid, verdict) {
  await api(`/api/requests/${rid}/${verdict}`, { method: "POST" });
  toast(verdict === "approve" ? "Участник принят" : "Заявка отклонена");
  renderWsAdmin();
}

async function createTeamInvite() {
  const res = await api(`/api/teams/${WS.teamId}/invites`, { method: "POST", json: { days: 7 } });
  toast("Код приглашения: " + res.token);
  renderWsAdmin();
}

async function saveTeamPerms(e) {
  e.preventDefault();
  const f = new FormData(e.target);
  const payload = {};
  STATE.positions.forEach(p => payload[p] = f.getAll(p));
  try {
    await api(`/api/teams/${WS.teamId}/permissions`, { method: "PUT", json: payload });
    toast("Права должностей сохранены");
  } catch (err) { toast(err.message); }
}

// ---------- СИСТЕМНАЯ ПАНЕЛЬ ПЛАТФОРМЫ ----------
async function loadPlatform() {
  const data = await api("/api/platform/stats");
  const s = data.stats;
  document.getElementById("plat-stats").innerHTML = `
    <div class="stat-box"><div class="muted">Пользователи</div><div class="stat-val">${s.users}</div></div>
    <div class="stat-box"><div class="muted">Команды</div><div class="stat-val">${s.teams}</div></div>
    <div class="stat-box"><div class="muted">Проекты</div><div class="stat-val">${s.projects}</div></div>
    <div class="stat-box"><div class="muted">Задачи</div><div class="stat-val">${s.tasks}</div></div>
  `;
  document.getElementById("plat-teams").innerHTML = data.teams.map(t => `
    <div class="stat-box row" style="margin-bottom:8px;">
      <div><b>${esc(t.name)}</b> <span class="muted">• 👥 ${t.members} • 📚 ${t.projects}</span></div>
    </div>`).join("");
  document.getElementById("plat-users").innerHTML = data.users.map(u => `
    <div class="stat-box row" style="margin-bottom:8px;">
      <div><b>${esc(u.name)}</b> ${u.is_superadmin ? '<span class="pill accent">Admin</span>' : ''} ${u.is_banned ? '<span class="pill danger">Бан</span>' : ''}</div>
      ${!u.is_superadmin ? `<button class="btn-sm" onclick="toggleBan(${u.id})">${u.is_banned ? "Разбанить" : "Бан"}</button>` : ""}
    </div>`).join("");
}

async function toggleBan(uid) {
  await api(`/api/platform/users/${uid}/toggle-ban`, { method: "POST" });
  loadPlatform();
}

boot();
</script>
</body>
</html>
"""

app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)), debug=False)
