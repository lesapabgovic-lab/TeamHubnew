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

from flask import Flask, abort, g, jsonify, render_template, request, send_file, session
from werkzeug.exceptions import HTTPException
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
create table if not exists notes(
    id integer primary key,
    user_id integer not null,
    kind text not null default 'info',
    msg text not null,
    created real,
    read integer not null default 0
);
"""


def verify_telegram(init_data, bot_token, max_age=86400):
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
        if time.time() - int(data.get("auth_date", "0")) > max_age:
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
    os.makedirs(app.instance_path, exist_ok=True)
    db_path = db_path or os.path.join(app.instance_path, "teamhub.db")
    bot_token = bot_token if bot_token is not None else os.environ.get("BOT_TOKEN", "")
    key_file = os.path.join(app.instance_path, "secret.key")
    secret = os.environ.get("SECRET_KEY")
    if not secret:
        if not os.path.exists(key_file):
            with open(key_file, "w") as f:
                f.write(secrets.token_hex(32))
        with open(key_file) as f:
            secret = f.read().strip()
    cross = os.environ.get("COOKIE_CROSS_SITE") == "1"
    app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="None" if cross else "Lax",
        SESSION_COOKIE_SECURE=cross,
        MAX_CONTENT_LENGTH=500 * 1024 * 1024,
    )
    fails = {}
    upload_dir = os.path.join(os.path.dirname(db_path), "uploads")
    quota = quota_bytes or int(os.environ.get("TEAM_QUOTA_MB", "2048")) * 1024 * 1024

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(db_path)
            g.db.row_factory = sqlite3.Row
        return g.db

    def q(sql, *a):
        return db().execute(sql, a)

    with sqlite3.connect(db_path) as c:
        c.executescript(SCHEMA)
        migrations = [
            "alter table users add column bio text not null default ''",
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
            except sqlite3.OperationalError:
                pass

    @app.after_request
    def harden(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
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
        return render_template("index.html", bot_configured=bool(bot_token)), e.code

    @app.before_request
    def csrf():
        if request.method in ("GET", "HEAD", "OPTIONS") or not session.get("uid"):
            return
        if not hmac.compare_digest(request.headers.get("X-CSRF-Token", ""), session.get("csrf", "")):
            abort(403, "Неверный CSRF-токен.")

    def body():
        return request.get_json(silent=True) or {}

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
            "tg_id": u["tg_id"],
            "bio": u["bio"],
            "theme": u["theme"],
            "tg_notify": bool(u["tg_notify"]),
            "is_superadmin": bool(u["is_superadmin"]),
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
        return render_template("index.html", bot_configured=bool(bot_token))

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", service="TEAM HUB", tg_configured=bool(bot_token))

    # ---------- Аккаунт и личный кабинет ----------
    @app.post("/api/auth/register")
    def register():
        b = body()
        name = text(b.get("name"), 1, 40, "Имя")
        username = (b.get("username") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
            abort(400, "Логин: 3-32 символа, латиница, цифры и _.")
        if len(b.get("password") or "") < 8:
            abort(400, "Пароль: минимум 8 символов.")
        is_first = q("select count(*) as c from users").fetchone()["c"] == 0
        try:
            cur = q(
                "insert into users(username,name,pw,is_superadmin,created) values(?,?,?,?,?)",
                username,
                name,
                generate_password_hash(b["password"]),
                1 if is_first else 0,
                time.time(),
            )
        except sqlite3.IntegrityError:
            abort(409, "Логин уже занят.")
        db().commit()
        login(cur.lastrowid)
        return jsonify(ok=True, csrf=session["csrf"]), 201

    @app.post("/api/auth/login")
    def do_login():
        b = body()
        username = (b.get("username") or "").strip().lower()
        k = (username, request.remote_addr)
        n, t0 = fails.get(k, (0, time.time()))
        if n >= 10 and time.time() - t0 < 900:
            abort(429, "Слишком много попыток. Подождите 15 минут.")
        u = q("select * from users where username=?", username).fetchone()
        if not u or not u["pw"] or not check_password_hash(u["pw"], b.get("password") or ""):
            fails[k] = (n + 1, t0 if n else time.time())
            abort(401, "Неверный логин или пароль.")
        if u["is_banned"]:
            abort(403, "Аккаунт заблокирован.")
        fails.pop(k, None)
        login(u["id"])
        return jsonify(ok=True, csrf=session["csrf"])

    @app.post("/api/auth/telegram")
    def telegram():
        tg = verify_telegram(body().get("initData") or "", bot_token)
        if not tg or "id" not in tg:
            abort(401, "Не удалось подтвердить вход через Telegram.")
        u = q("select * from users where tg_id=?", tg["id"]).fetchone()
        if not u:
            is_first = q("select count(*) as c from users").fetchone()["c"] == 0
            name = (tg.get("first_name") or tg.get("username") or "Участник")[:40]
            uname = (tg.get("username") or "").lower()
            if uname and q("select 1 from users where username=?", uname).fetchone():
                uname = None
            cur = q(
                "insert into users(username,name,tg_id,is_superadmin,created) values(?,?,?,?,?)",
                uname or None,
                name,
                tg["id"],
                1 if is_first else 0,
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
               where k.assignee=? order by k.status='Готово', k.due='', k.due, k.id desc limit 100""",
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
               where k.assignee=? and k.status='Готово' order by k.updated desc limit 50""",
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
        if "theme" in b and b["theme"] in ("cyber", "emerald", "crimson", "amber"):
            q("update users set theme=? where id=?", b["theme"], u["id"])
        if "tg_notify" in b:
            q("update users set tg_notify=? where id=?", 1 if b["tg_notify"] else 0, u["id"])
        if b.get("password"):
            if len(b["password"]) < 8:
                abort(400, "Новый пароль: от 8 символов.")
            q("update users set pw=? where id=?", generate_password_hash(b["password"]), u["id"])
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
        days = min(max(int(b.get("days") or 7), 1), 30)
        uses = b.get("max_uses")
        token = secrets.token_urlsafe(12)
        q("insert into invites values(?,?,?,?,?,0)", token, tid, session["uid"], time.time() + days * 86400, int(uses) if uses else None)
        db().commit()
        return jsonify(token=token), 201

    @app.get("/api/teams/<int:tid>/invites")
    def list_invites(tid):
        need(tid, "manager")
        rows = q("select token,expires,max_uses,uses from invites where team_id=? and expires>? order by expires desc", tid, time.time()).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.post("/api/invites/<token>/accept")
    def accept_invite(token):
        u = me()
        inv = q("select * from invites where token=?", token).fetchone()
        if not inv or inv["expires"] < time.time() or (inv["max_uses"] and inv["uses"] >= inv["max_uses"]):
            abort(404, "Приглашение недействительно или истекло.")
        if q("select 1 from members where team_id=? and user_id=?", inv["team_id"], u["id"]).fetchone():
            abort(409, "Вы уже в этой команде.")
        add_member(inv["team_id"], u["id"])
        q("update invites set uses=uses+1 where token=?", token)
        q("update requests set status='approved' where team_id=? and user_id=? and status='pending'", inv["team_id"], u["id"])
        act(inv["team_id"], "вступил(а) по приглашению")
        db().commit()
        return jsonify(team_id=inv["team_id"])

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

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
