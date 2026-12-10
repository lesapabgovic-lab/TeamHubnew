"""Быстрые проверки целостности сборки без запуска Flask-сервера."""
import ast
import pathlib
import sqlite3
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app.py"


class BuildIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = APP.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.constants = {}
        for node in cls.tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and isinstance(node.value, ast.Constant):
                        cls.constants[target.id] = node.value.value

    def test_python_parses(self):
        compile(self.source, str(APP), "exec")

    def test_sqlite_schema_creates_tables(self):
        db = sqlite3.connect(":memory:")
        db.executescript(self.constants["SCHEMA"])
        tables = {r[0] for r in db.execute("select name from sqlite_master where type='table'")}
        self.assertTrue({"users", "teams", "members", "projects", "chapters", "tasks", "files", "team_messages"}.issubset(tables))

    def test_dual_entry_points_exist(self):
        self.assertIn('@app.get("/")', self.source)
        self.assertIn('@app.get("/miniapp")', self.source)
        self.assertIn('data-app-mode="{{ \'mini\' if mini_mode else \'full\' }}"', self.source)

    def test_public_profile_does_not_expose_platform_privilege_flag(self):
        start = self.source.index("    def public_user(u):")
        end = self.source.index("    def today():", start)
        public_profile = self.source[start:end]
        self.assertNotIn('"is_superadmin"', public_profile)


    def test_invite_creates_request_instead_of_membership(self):
        start = self.source.index('    @app.post("/api/invites/<token>/accept")')
        end = self.source.index('    # ---------- Участники, профили и права ----------', start)
        invite_handler = self.source[start:end]
        self.assertIn('insert into requests', invite_handler)
        self.assertIn('pending=True', invite_handler)
        self.assertIn('), 202', invite_handler)
        self.assertNotIn('add_member(', invite_handler)

    def test_invite_ui_explains_approval_is_required(self):
        self.assertIn('Заявка отправлена. Доступ появится после одобрения команды.', self.source)

    def test_platform_privilege_is_returned_separately_for_own_session(self):
        self.assertIn('platform_admin=bool(u["is_superadmin"])', self.source)
        self.assertIn('def need_superadmin():', self.source)

    def test_personal_task_history_requires_current_team_membership(self):
        self.assertGreaterEqual(
            self.source.count("exists(select 1 from members m where m.team_id=k.team_id and m.user_id=?)"),
            2,
        )
        self.assertIn("where k.assignee=? and k.status='Готово'", self.source)

    def test_auth_attempts_are_persisted_in_sqlite(self):
        db = sqlite3.connect(":memory:")
        db.executescript(self.constants["SCHEMA"])
        tables = {r[0] for r in db.execute("select name from sqlite_master where type='table'")}
        self.assertIn("auth_attempts", tables)
        self.assertIn("on conflict(attempt_key) do update", self.source.lower())

    def test_telegram_initdata_default_lifetime_is_one_hour(self):
        self.assertIn("def verify_telegram(init_data, bot_token, max_age=3600):", self.source)
        self.assertIn('version="0.11.0-beta"', self.source)

    def test_render_uses_gunicorn_and_wsgi_entrypoint(self):
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        render = (ROOT / "render.yaml").read_text(encoding="utf-8")
        self.assertIn("gunicorn>=", requirements)
        self.assertIn("app:app", render)
        self.assertIn("/api/health", render)

    def test_persistent_storage_paths_are_configurable(self):
        self.assertIn('os.environ.get("TEAMHUB_DATA_DIR")', self.source)
        self.assertIn('os.environ.get("DATABASE_PATH")', self.source)
        self.assertIn('os.environ.get("UPLOAD_DIR")', self.source)

    def test_production_requires_stable_secret_key(self):
        self.assertIn('if app_env == "production":', self.source)
        self.assertIn("необходимо задать сильный SECRET_KEY", self.source)
        self.assertIn('"Strict-Transport-Security"', self.source)

    def test_json_body_must_be_an_object(self):
        self.assertIn('if not isinstance(payload, dict):', self.source)
        self.assertIn('Тело JSON-запроса должно быть объектом.', self.source)

    def test_password_change_uses_same_upper_bound_as_registration(self):
        self.assertIn('not 8 <= len(new_password) <= 128', self.source)

    def test_login_rate_limit_includes_ip_bucket(self):
        self.assertIn('ip_key = auth_attempt_key("", "login-ip")', self.source)
        self.assertIn('check_auth_limit(ip_key)', self.source)

    def test_calendar_and_activity_views_are_wired(self):
        self.assertIn('id="ws-calendar"', self.source)
        self.assertIn('id="ws-activity"', self.source)
        self.assertIn("async function renderWsCalendar()", self.source)
        self.assertIn("async function renderWsActivity()", self.source)
        self.assertIn("/api/teams/${WS.teamId}/tasks", self.source)
        self.assertIn("/api/teams/${WS.teamId}/activity", self.source)

    def test_calendar_filters_include_status_and_due_ranges(self):
        self.assertIn('id="cal-status"', self.source)
        self.assertIn('id="cal-range"', self.source)
        self.assertIn('Ближайшие 30 дней', self.source)
        self.assertIn('Просроченные', self.source)

    def test_profile_customization_fields_are_migrated(self):
        db = sqlite3.connect(":memory:")
        db.executescript(self.constants["SCHEMA"])
        cols = {r[1] for r in db.execute("pragma table_info(users)")}
        self.assertTrue({"profile_title", "profile_color", "profile_status"}.issubset(cols))
        self.assertIn('alter table users add column profile_title', self.source)

    def test_leaderboard_endpoints_and_ui_are_wired(self):
        self.assertIn('@app.get("/api/teams/leaderboard")', self.source)
        self.assertIn('@app.get("/api/teams/<int:tid>/leaderboard")', self.source)
        self.assertIn('id="ws-leaderboard"', self.source)
        self.assertIn("async function renderWsLeaderboard()", self.source)
        self.assertIn("Очки рассчитываются по завершённым задачам", self.source)

    def test_profile_customization_is_validated_and_saved(self):
        self.assertIn('Недопустимый статус профиля.', self.source)
        self.assertIn('re.fullmatch(r"#[0-9a-f]{6}", color)', self.source)
        self.assertIn('name="profile_color" type="color"', self.source)

    def test_local_server_defaults_to_loopback(self):
        self.assertIn('os.environ.get("HOST", "127.0.0.1")', self.source)

    def test_registration_and_login_password_length_is_bounded(self):
        self.assertIn("8 <= len(password) <= 128", self.source)
        self.assertIn("len(password) > 128", self.source)


    def test_team_chat_endpoints_are_membership_protected(self):
        start = self.source.index('    @app.get("/api/teams/<int:tid>/chat")')
        end = self.source.index('    @app.get("/api/teams/<int:tid>/activity")', start)
        chat_routes = self.source[start:end]
        self.assertEqual(chat_routes.count("need(tid)"), 2)
        self.assertIn('text(b.get("body"), 1, 2000, "Сообщение")', chat_routes)
        self.assertIn("order by x.id desc limit 100", chat_routes)
        self.assertIn("insert into team_messages", chat_routes)

    def test_team_chat_ui_is_connected_to_workspace_tabs(self):
        self.assertIn("switchWsTab('chat', this)", self.source)
        self.assertIn('id="ws-chat"', self.source)
        self.assertIn("async function renderWsChat()", self.source)
        self.assertIn("async function sendTeamMessage(e)", self.source)
        self.assertIn("Сообщения видны только участникам этой команды.", self.source)

    def test_direct_message_schema_exists(self):
        db = sqlite3.connect(":memory:")
        db.executescript(self.constants["SCHEMA"])
        cols = {r[1] for r in db.execute("pragma table_info(direct_messages)")}
        self.assertTrue({"sender_id", "recipient_id", "body", "created", "is_read"}.issubset(cols))
        indexes = {r[1] for r in db.execute("pragma index_list(direct_messages)")}
        self.assertIn("idx_dm_pair_id", indexes)
        self.assertIn("idx_dm_recipient_unread", indexes)

    def test_direct_message_api_and_ui_are_wired(self):
        self.assertIn('@app.get("/api/messages")', self.source)
        self.assertIn('@app.get("/api/messages/<int:uid>")', self.source)
        self.assertIn('@app.post("/api/messages/<int:uid>")', self.source)
        self.assertIn("def can_direct_message(user_a, user_b):", self.source)
        self.assertIn("a.user_id=? and b.user_id=?", self.source)
        self.assertIn('id="view-messages"', self.source)
        self.assertIn('id="nav-messages"', self.source)
        self.assertIn("async function renderDmInbox()", self.source)
        self.assertIn("async function sendDmMessage(e)", self.source)

if __name__ == "__main__":
    unittest.main()
