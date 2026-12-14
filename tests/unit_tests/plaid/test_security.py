# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import flask
import pytest
from flask_appbuilder.security.manager import AUTH_DB, AUTH_OAUTH
from flask_appbuilder.security.sqla.models import User
from requests.exceptions import HTTPError
from sqlalchemy.orm.exc import MultipleResultsFound
from werkzeug.security import generate_password_hash

from plaid.security import call_plaid_rpc, PlaidSecurityManager, PROJECT_ACCESS
from superset.exceptions import SupersetSecurityException
from superset.security import SupersetSecurityManager


class FakeQuery:
    """Stand-in for a SQLAlchemy Query, recording the criteria it is filtered on."""

    def __init__(self, rows, criteria):
        self.rows = rows
        self.criteria = criteria

    def filter(self, criterion):
        self.criteria.append(criterion)
        return self

    def order_by(self, *args):
        return FakeQuery(sorted(self.rows, key=lambda row: row.id), self.criteria)

    def all(self):
        return list(self.rows)

    def one_or_none(self):
        if len(self.rows) > 1:
            raise MultipleResultsFound(
                f"Multiple rows were found for one_or_none(): {len(self.rows)}"
            )
        return self.rows[0] if self.rows else None


class StubSecurityManager(PlaidSecurityManager):
    # Plain class attributes shadow the properties the real manager reads off
    # the Flask app, so no app or appbuilder is needed.
    user_model = User
    auth_username_ci = True
    session = None


def make_manager(rows, auth_username_ci=True):
    manager = StubSecurityManager.__new__(StubSecurityManager)
    manager.criteria = []
    manager.session = SimpleNamespace(
        query=lambda model: FakeQuery(rows, manager.criteria)
    )
    manager.auth_username_ci = auth_username_ci
    return manager


def user(user_id, name, active=True):
    return SimpleNamespace(id=user_id, username=name, email=name, active=active)


def compiled(criterion):
    return str(criterion.compile(compile_kwargs={"literal_binds": True}))


@pytest.mark.parametrize(
    ("field", "auth_username_ci", "expected"),
    [
        ("email", True, "lower(ab_user.email) = lower('Bob@Example.com')"),
        ("email", False, "lower(ab_user.email) = lower('Bob@Example.com')"),
        ("username", True, "lower(ab_user.username) = lower('Bob@Example.com')"),
        ("username", False, "ab_user.username = 'Bob@Example.com'"),
    ],
)
def test_find_user_filters_on_expected_column(field, auth_username_ci, expected):
    manager = make_manager([], auth_username_ci=auth_username_ci)

    manager.find_user(**{field: "Bob@Example.com"})

    assert [compiled(criterion) for criterion in manager.criteria] == [expected]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_prefers_exact_case_match(field):
    rows = [user(7, "Bob@Example.com"), user(3, "bob@example.com")]
    manager = make_manager(rows)

    found = manager.find_user(**{field: "Bob@Example.com"})

    assert found is rows[0]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_falls_back_to_lowest_id(field):
    rows = [user(7, "BOB@example.com"), user(3, "bob@example.com")]
    manager = make_manager(rows)

    found = manager.find_user(**{field: "Bob@Example.com"})

    assert found is rows[1]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_lowest_id_wins_among_several_duplicates(field):
    rows = [
        user(9, "BOB@example.com"),
        user(5, "bob@EXAMPLE.com"),
        user(4, "bob@example.com"),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[2]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_exact_match_beats_lower_ids(field):
    rows = [
        user(2, "BOB@example.com"),
        user(4, "bob@example.com"),
        user(9, "Bob@Example.com"),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[2]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_skips_inactive_lowest_id(field):
    rows = [
        user(3, "bob@example.com", active=False),
        user(7, "BOB@example.com"),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[1]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_active_beats_inactive_exact_case_match(field):
    rows = [
        user(3, "Bob@Example.com", active=False),
        user(7, "bob@example.com"),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[1]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_exact_case_wins_among_active_rows(field):
    rows = [
        user(2, "bob@example.com", active=False),
        user(4, "BOB@example.com"),
        user(9, "Bob@Example.com"),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[2]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_returns_inactive_exact_case_match_when_all_inactive(field):
    rows = [
        user(3, "bob@example.com", active=False),
        user(7, "Bob@Example.com", active=False),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[1]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_returns_inactive_lowest_id_when_all_inactive(field):
    rows = [
        user(7, "BOB@example.com", active=False),
        user(3, "bob@example.com", active=False),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[1]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_single_inactive_match(field):
    rows = [user(3, "bob@example.com", active=False)]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "BOB@EXAMPLE.COM"}) is rows[0]


# FakeQuery.order_by sorts by id like the real ORDER BY does, which would let a
# resolver that only relied on a stable sort look correct. Feeding the resolver
# rows in another order pins its own id tie-break.
@pytest.mark.parametrize("field", ["email", "username"])
def test_resolve_single_user_lowest_id_wins_on_unordered_rows(field):
    rows = [user(9, "BOB@example.com"), user(3, "bob@EXAMPLE.com")]
    unordered = SimpleNamespace(
        order_by=lambda *args: SimpleNamespace(all=lambda: list(rows))
    )
    manager = make_manager(rows)

    found = manager._resolve_single_user(unordered, field, "Bob@Example.com")

    assert found is rows[1]


# active is Optional[bool] with a Python-side default, so a row written by raw
# SQL can hold NULL. auth_user_oauth rejects those too, so de-preferring them
# keeps this resolution in lockstep with the login gate.
@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_prefers_active_over_null_active(field):
    rows = [
        user(3, "bob@example.com", active=None),
        user(7, "BOB@example.com"),
    ]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "Bob@Example.com"}) is rows[1]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_single_null_active_match(field):
    rows = [user(3, "bob@example.com", active=None)]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "BOB@EXAMPLE.COM"}) is rows[0]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_single_match(field):
    rows = [user(3, "bob@example.com")]
    manager = make_manager(rows)

    assert manager.find_user(**{field: "BOB@EXAMPLE.COM"}) is rows[0]


@pytest.mark.parametrize("field", ["email", "username"])
def test_find_user_no_match(field):
    manager = make_manager([])

    assert manager.find_user(**{field: "nobody@example.com"}) is None


def test_find_user_case_sensitive_username_lookup():
    rows = [user(3, "bob")]
    manager = make_manager(rows, auth_username_ci=False)

    assert manager.find_user(username="bob") is rows[0]


# The case-sensitive branch still resolves duplicates: on a database with a
# case-insensitive collation an equality filter matches case variants anyway.
def test_find_user_case_sensitive_username_prefers_exact_case_match():
    rows = [user(7, "Bob"), user(3, "bob")]
    manager = make_manager(rows, auth_username_ci=False)

    assert manager.find_user(username="Bob") is rows[0]


def test_find_user_case_sensitive_username_falls_back_to_lowest_id():
    rows = [user(7, "BOB"), user(3, "bob")]
    manager = make_manager(rows, auth_username_ci=False)

    assert manager.find_user(username="Bob") is rows[1]


def test_find_user_logs_duplicate_ids(caplog):
    rows = [user(7, "BOB@example.com"), user(3, "bob@example.com")]
    manager = make_manager(rows)

    manager.find_user(email="bob@example.com")

    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert "[3, 7]" in warnings[0].getMessage()


def pvm(permission_name, view_menu_name):
    return SimpleNamespace(
        permission=SimpleNamespace(name=permission_name),
        view_menu=SimpleNamespace(name=view_menu_name),
    )


REGISTRATION_PERMISSIONS = ["can_list", "can_show", "can_add", "can_edit", "can_delete"]


@pytest.mark.parametrize("permission_name", REGISTRATION_PERMISSIONS)
def test_user_registrations_api_is_admin_only(permission_name):
    manager = PlaidSecurityManager.__new__(PlaidSecurityManager)
    permission_view = pvm(permission_name, "UserRegistrationsRestAPI")

    assert manager._is_admin_only(permission_view)
    assert not manager._is_alpha_pvm(permission_view)
    assert not manager._is_gamma_pvm(permission_view)


@pytest.mark.parametrize("permission_name", REGISTRATION_PERMISSIONS)
def test_upstream_grants_user_registrations_api_to_alpha_and_gamma(permission_name):
    """Pins the upstream gap the override exists to close."""
    manager = SupersetSecurityManager.__new__(SupersetSecurityManager)
    permission_view = pvm(permission_name, "UserRegistrationsRestAPI")

    assert manager._is_alpha_pvm(permission_view)
    assert manager._is_gamma_pvm(permission_view)


class TestProjectAccessResolution:
    """Project access must resolve without a Flask session.

    PlaidCloud is authoritative for which databases a user may see, and the
    answer used to live only in the Flask session, populated at login. Any
    caller without a session -- an MCP tool call, a background task -- either
    crashed on the session proxy or silently saw no projects at all.
    """

    @staticmethod
    def _manager() -> PlaidSecurityManager:
        return PlaidSecurityManager.__new__(PlaidSecurityManager)

    def test_session_answer_wins_when_a_request_is_active(self, app) -> None:
        """A browser request keeps using the value cached at login."""
        sm = self._manager()
        with app.test_request_context():
            flask.session[PROJECT_ACCESS] = ["11111111-1111-1111-1111-111111111111"]
            with patch.object(sm, "_fetch_project_access_ids") as fetch:
                assert sm._project_access_ids() == [
                    "11111111-1111-1111-1111-111111111111"
                ]
            fetch.assert_not_called()

    def test_falls_back_to_rpc_without_a_session(self, app) -> None:
        """An app context alone resolves via PlaidCloud instead of raising."""
        sm = self._manager()
        with app.app_context():
            with patch.object(
                sm, "_fetch_project_access_ids", return_value=["abc"]
            ) as fetch:
                assert sm._project_access_ids() == ["abc"]
                fetch.assert_called_once()

    def test_rpc_answer_is_memoised_for_the_call(self, app) -> None:
        """Access checks run per object, so the RPC must not run per check."""
        sm = self._manager()
        with app.app_context():
            with patch.object(
                sm, "_fetch_project_access_ids", return_value=["abc"]
            ) as fetch:
                sm._project_access_ids()
                sm._project_access_ids()
                sm._project_access_ids()
                assert fetch.call_count == 1

    def test_unresolvable_access_fails_closed(self, app) -> None:
        """No answer must not read as "allowed" for a non-admin."""
        sm = self._manager()
        with app.app_context():
            with (
                patch.object(sm, "_fetch_project_access_ids", return_value=None),
                patch.object(sm, "is_admin", return_value=False),
            ):
                assert sm._can_access_project(str(uuid.uuid4())) is False

    def test_unresolvable_access_still_allows_admin(self, app) -> None:
        """Preserves the previous behaviour when the answer is unknown."""
        sm = self._manager()
        with app.app_context():
            with (
                patch.object(sm, "_fetch_project_access_ids", return_value=None),
                patch.object(sm, "is_admin", return_value=True),
            ):
                assert sm._can_access_project(str(uuid.uuid4())) is True

    def test_mcp_token_used_when_there_is_no_session(self, app) -> None:
        """The MCP request's upstream Keycloak token is a valid credential."""
        sm = self._manager()
        with app.app_context():
            with patch.object(
                PlaidSecurityManager, "_mcp_access_token", return_value="mcp-token"
            ):
                assert sm._rpc_token() == "mcp-token"


PROJECT = "22222222-2222-2222-2222-222222222222"


class TestDashboardRoleGrantIsProjectBound:
    """A dashboard role must not hand out data outside the viewer's projects.

    With DASHBOARD_RBAC on, a dashboard owner who sets roles on a dashboard
    grants every holder of those roles the data behind its charts. Project
    membership is what gates data in PlaidCloud, and a dashboard owner cannot
    grant it, so the role grant is bounded by the viewer's project access.
    """

    @staticmethod
    def _request(mocker, features, projects, guest=False):
        from superset.models.dashboard import Dashboard
        from superset.models.slice import Slice

        role = SimpleNamespace(id=7)
        datasource = SimpleNamespace(
            id=1,
            perm="[db].[t](id:1)",
            schema="s",
            data={"id": 1, "name": "t"},
            database=SimpleNamespace(uuid=uuid.UUID(PROJECT), get_extra=dict),
        )
        slc = SimpleNamespace(id=97, datasource=datasource)
        dashboard = SimpleNamespace(
            id=11,
            roles=[role],
            published=True,
            slices=[slc],
            datasources=[datasource],
            json_metadata=None,
        )
        rows = {Dashboard: [dashboard], Slice: [slc]}

        sm = StubSecurityManager.__new__(StubSecurityManager)
        sm.session = SimpleNamespace(query=lambda model: FakeQuery(rows[model], []))
        mocker.patch("superset.is_feature_enabled", side_effect=features.__contains__)
        for name, value in {
            "is_guest_user": guest,
            "has_guest_access": guest,
            "is_admin": False,
            "get_user_roles": [role],
            "can_access_schema": False,
            "can_access": False,
            "is_owner": False,
            "can_access_dashboard": True,
            "get_datasource_access_link": None,
        }.items():
            mocker.patch.object(sm, name, return_value=value)
        mocker.patch.object(sm, "_project_access_ids", return_value=projects)
        viz = SimpleNamespace(
            datasource=datasource,
            form_data={"dashboardId": 11, "slice_id": 97},
        )
        return sm, viz, dashboard

    def test_role_without_project_access_is_denied(self, mocker, app) -> None:
        sm, viz, _ = self._request(mocker, {"DASHBOARD_RBAC"}, projects=[])
        with app.app_context():
            with pytest.raises(SupersetSecurityException):
                sm.raise_for_access(viz=viz)

    def test_role_with_project_access_is_allowed(self, mocker, app) -> None:
        sm, viz, _ = self._request(mocker, {"DASHBOARD_RBAC"}, projects=[PROJECT])
        with app.app_context():
            sm.raise_for_access(viz=viz)

    def test_embedded_guest_is_not_project_bound(self, mocker, app) -> None:
        sm, viz, _ = self._request(
            mocker, {"DASHBOARD_RBAC", "EMBEDDED_SUPERSET"}, projects=[], guest=True
        )
        with app.app_context():
            sm.raise_for_access(viz=viz)
        sm._project_access_ids.assert_not_called()

    def test_role_grants_nothing_without_dashboard_rbac(self, mocker, app) -> None:
        sm, viz, _ = self._request(mocker, set(), projects=[PROJECT])
        with app.app_context():
            with pytest.raises(SupersetSecurityException):
                sm.raise_for_access(viz=viz)

    def test_drill_without_project_access_is_denied(self, mocker, app) -> None:
        sm, viz, dashboard = self._request(mocker, {"DASHBOARD_RBAC"}, projects=[])
        with app.app_context():
            assert not sm.can_drill_dataset_via_dashboard_access(
                viz.datasource, dashboard
            )

    def test_dashboard_role_without_project_access_cannot_open(
        self, mocker, app
    ) -> None:
        sm, _, dashboard = self._request(mocker, {"DASHBOARD_RBAC"}, projects=[])
        with app.app_context():
            with pytest.raises(SupersetSecurityException):
                sm.raise_for_access(dashboard=dashboard)

    def test_dashboard_role_with_project_access_can_open(self, mocker, app) -> None:
        sm, _, dashboard = self._request(mocker, {"DASHBOARD_RBAC"}, projects=[PROJECT])
        with app.app_context():
            sm.raise_for_access(dashboard=dashboard)

    def test_dashboard_rbac_database_filter_matches_project_databases(
        self, mocker, session
    ) -> None:
        from superset.models.core import Database

        Database.metadata.create_all(session.get_bind())
        mine = Database(
            database_name="mine", sqlalchemy_uri="sqlite://", uuid=uuid.UUID(PROJECT)
        )
        other = Database(database_name="other", sqlalchemy_uri="sqlite://")
        session.add_all([mine, other])
        session.flush()
        sm = PlaidSecurityManager.__new__(PlaidSecurityManager)
        mocker.patch.object(sm, "_project_access_ids", return_value=[PROJECT])
        names = {
            d.database_name
            for d in session.query(Database).filter(
                sm.get_dashboard_rbac_database_filter()
            )
        }
        assert names == {"mine"}

    def test_dashboard_rbac_database_filter_fails_closed_without_answer(
        self, mocker, session
    ) -> None:
        from superset.models.core import Database

        Database.metadata.create_all(session.get_bind())
        session.add(Database(database_name="x", sqlalchemy_uri="sqlite://"))
        session.flush()
        sm = PlaidSecurityManager.__new__(PlaidSecurityManager)
        mocker.patch.object(sm, "_project_access_ids", return_value=None)
        assert (
            session.query(Database)
            .filter(sm.get_dashboard_rbac_database_filter())
            .count()
            == 0
        )

    def test_datasource_without_database_is_denied(self) -> None:
        sm = PlaidSecurityManager.__new__(PlaidSecurityManager)
        assert not sm.can_access_datasource_via_dashboard(SimpleNamespace())


APP = flask.Flask(__name__)
APP.secret_key = "test"  # noqa: S105
APP.config["PLAID_RPC"] = "plaid-rpc:8080"


class RosterPushManager(StubSecurityManager):
    """auth_user_oauth with registration faked, recording add_user and the push."""

    auth_user_registration = True

    def __init__(self, existing=None):
        self.events = []
        self.existing = existing

    def _rpc_token(self):
        return "tok"

    def find_user(self, **kwargs):
        return self.existing

    def add_user(self, **kwargs):
        self.events.append("add_user")
        return SimpleNamespace(is_active=True)

    def _oauth_calculate_user_roles(self, userinfo):
        return []

    def store_user_project_access(self):
        pass

    def update_user_auth_stat(self, user):
        pass


USERINFO = {"email": "new@example.com", "username": "new"}


def fake_post(manager, body=None, error=None):
    def post(url, **kwargs):
        manager.events.append(("post", url, kwargs))
        if error:
            raise error
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: body if body is not None else {"ok": True, "result": None},
        )

    return post


def login(manager, **post_kwargs):
    with (
        APP.test_request_context(),
        patch("plaid.security.requests.post", fake_post(manager, **post_kwargs)),
    ):
        flask.session["oauth"] = ("tok", "")
        return manager.auth_user_oauth(USERINFO)


def test_first_login_pushes_rosters_once_after_registration_with_no_arguments():
    manager = RosterPushManager()

    assert login(manager) is not None

    assert manager.events[0] == "add_user"
    assert len(manager.events) == 2
    _, url, kwargs = manager.events[1]
    assert url == "http://plaid-rpc:8080/json-rpc/identity/me/push_my_superset_rosters"
    assert kwargs["json"]["method"] == "identity/me/push_my_superset_rosters"
    assert kwargs["json"]["params"] == {}
    assert kwargs["headers"] == {"Authorization": "Bearer tok"}
    assert kwargs["timeout"] == 5


def test_login_succeeds_when_roster_push_fails():
    assert login(RosterPushManager(), error=RuntimeError("down")) is not None


def test_ok_false_reply_is_logged_and_login_succeeds(caplog):
    body = {"ok": False, "error": {"message": "no scope"}}

    with caplog.at_level("WARNING", logger="plaid.security"):
        assert login(RosterPushManager(), body=body) is not None

    assert "First-login roster push failed" in caplog.text
    assert "no scope" in caplog.text


def test_push_401_does_not_log_out_or_clear_the_session():
    manager = RosterPushManager()
    error = HTTPError(response=SimpleNamespace(status_code=401))

    with patch("plaid.security.logout_user") as logout:
        assert login(manager, error=error) is not None

    logout.assert_not_called()


def test_call_plaid_rpc_returns_result():
    manager = RosterPushManager()

    with (
        APP.app_context(),
        patch(
            "plaid.security.requests.post",
            fake_post(manager, body={"ok": True, "result": {"a": 1}}),
        ),
    ):
        assert call_plaid_rpc("identity/me/scopes", {"x": 2}, "t", timeout=3) == {
            "a": 1
        }

    assert manager.events[0][2]["timeout"] == 3


def test_no_token_skips_the_push():
    manager = RosterPushManager()
    manager._rpc_token = lambda: None

    assert login(manager) is not None
    assert manager.events == ["add_user"]


def test_returning_user_does_not_push():
    manager = RosterPushManager(
        existing=SimpleNamespace(username="returning", is_active=True, roles=["Gamma"])
    )

    login(manager)

    assert manager.events == []


def test_failed_registration_does_not_push():
    manager = RosterPushManager()
    manager.add_user = lambda **kwargs: None

    assert login(manager) is None
    assert manager.events == []


PASSWORD_USERS = {
    "admin": "admin@x.io",
    "alice": "alice@corp.com",
}
PASSWORD = "correct-horse"  # noqa: S105
# One iteration: these tests check who may log in, not hash strength.
PASSWORD_HASH = generate_password_hash(PASSWORD, method="pbkdf2:sha256:1")


@pytest.fixture
def password_login(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """`auth_user_db` on a tenant-shaped (AUTH_OAUTH) manager, over FAB's own
    `auth_user_db`, for member rows with a known password. `find_user`
    is faked as plaid's resolves a name: by username, exact case before a
    case-insensitive match, checking every username before any email."""
    monkeypatch.setitem(APP.config, "PLAID_RLS_AUTOMATION_USERNAME", "admin")
    rows: dict[str, SimpleNamespace] = {}

    def add_user(username: str, email: str) -> None:
        rows[username] = SimpleNamespace(
            id=len(rows) + 1,
            username=username,
            email=email,
            password=PASSWORD_HASH,
            is_active=True,
            login_count=0,
            fail_login_count=0,
        )

    def find_user(
        username: str | None = None, email: str = ""
    ) -> SimpleNamespace | None:
        if username:
            return rows.get(username) or next(
                (r for r in rows.values() if r.username.lower() == username.lower()),
                None,
            )
        return next(
            (r for r in rows.values() if r.email.lower() == email.lower()), None
        )

    for username, email in PASSWORD_USERS.items():
        add_user(username, email)

    class PasswordLoginManager(StubSecurityManager):
        auth_type = AUTH_OAUTH

    manager = PasswordLoginManager.__new__(PasswordLoginManager)
    monkeypatch.setattr(manager, "find_user", find_user)
    manager.get_first_user = lambda: None
    manager.update_user = lambda user: None

    def login(username: str, password: str = PASSWORD) -> Any:
        with APP.app_context():
            return manager.auth_user_db(username, password)

    def login_stats() -> dict[str, tuple[int, int]]:
        return {r.username: (r.login_count, r.fail_login_count) for r in rows.values()}

    return SimpleNamespace(
        login=login,
        login_stats=login_stats,
        manager=manager,
        rows=rows,
        add_user=add_user,
    )


@pytest.mark.parametrize("username", ["alice", "alice@corp.com", "nobody"])
def test_password_login_refused_for_sso_and_unknown_users(
    password_login: SimpleNamespace, username: str
) -> None:
    assert password_login.login(username) is None
    assert password_login.login_stats() == {"admin": (0, 0), "alice": (0, 0)}


@pytest.mark.parametrize("username", ["admin", "ADMIN", "Admin", "admin@x.io"])
def test_automation_user_still_password_logs_in(
    password_login: SimpleNamespace, username: str
) -> None:
    assert password_login.login(username).username == "admin"
    assert password_login.login(username, "wrong") is None
    assert password_login.login_stats()["admin"] == (1, 1)


def test_password_login_resolving_to_sso_user_is_refused(
    password_login: SimpleNamespace,
) -> None:
    # FAB matches the typed name against emails too: "admin" is bob's email.
    password_login.rows.clear()
    password_login.add_user("bob", "admin")

    assert password_login.login("admin") is None
    assert password_login.login_stats() == {"bob": (0, 0)}


def test_password_login_matches_every_username_before_any_email(
    password_login: SimpleNamespace,
) -> None:
    password_login.rows.clear()
    password_login.add_user("bob", "admin")
    password_login.add_user("admin", "admin@x.io")

    assert password_login.login("ADMIN").username == "admin"


def test_password_login_unchanged_without_sso(password_login: SimpleNamespace) -> None:
    password_login.manager.auth_type = AUTH_DB

    assert password_login.login("alice").username == "alice"
    assert password_login.login_stats()["alice"] == (1, 0)


def test_password_login_to_sso_user_differing_only_in_case_is_refused(
    password_login: SimpleNamespace,
) -> None:
    # Both rows can exist: the automation `admin` and an SSO `Admin`.
    password_login.add_user("Admin", "sso-admin@corp.com")

    assert password_login.login("Admin") is None
    assert password_login.login_stats()["Admin"] == (0, 0)
    assert password_login.login("admin").username == "admin"


@pytest.mark.parametrize(
    ("auth_type", "user_id", "username", "accepted"),
    [
        (AUTH_OAUTH, 7, "admin", True),
        (AUTH_OAUTH, 7, "alice", False),
        (AUTH_OAUTH, 7, "Admin", False),
        (AUTH_OAUTH, 8, "admin", False),  # the token's user was deleted
        (AUTH_DB, 7, "alice", True),
    ],
)
def test_jwt_honored_on_sso_tenant_only_for_automation_user(
    password_login: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
    auth_type: int,
    user_id: int,
    username: str,
    accepted: bool,
) -> None:
    token_user = SimpleNamespace(id=user_id, username=username, is_active=True)
    manager = password_login.manager
    manager.auth_type = auth_type
    monkeypatch.setattr(
        manager,
        "get_user_by_id",
        lambda pk: token_user if pk == 7 else None,
        raising=False,
    )

    with APP.app_context():
        loaded = manager.load_user_jwt({}, {"sub": str(user_id)})

        assert (loaded is token_user) is accepted
        assert (flask.g.get("user") is token_user) is accepted


class OAuthLoginManager(RosterPushManager):
    def _oauth_calculate_user_roles(self, userinfo: dict[str, Any]) -> list[Any]:
        self.events.append("role_sync")
        return []

    def update_user_auth_stat(self, user: Any) -> None:
        self.events.append("auth_stat")


def oauth_login(
    manager: OAuthLoginManager,
    userinfo: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> Any:
    monkeypatch.setitem(APP.config, "PLAID_RLS_AUTOMATION_USERNAME", "admin")
    with APP.test_request_context():
        return manager.auth_user_oauth(userinfo)


def test_oauth_email_matching_the_automation_row_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    automation = SimpleNamespace(username="admin", is_active=True, roles=[])
    manager = OAuthLoginManager(existing=automation)

    userinfo = {"email": "ADMIN@superset.com", "username": "member"}
    assert oauth_login(manager, userinfo, monkeypatch) is None
    assert manager.events == []


def test_oauth_username_claim_naming_the_automation_account_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = OAuthLoginManager()

    userinfo = {"email": "someone@corp.com", "username": "admin"}
    assert oauth_login(manager, userinfo, monkeypatch) is None
    assert manager.events == []


def test_oauth_user_differing_only_in_case_still_logs_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    member = SimpleNamespace(username="Admin", is_active=True, roles=["Gamma"])
    manager = OAuthLoginManager(existing=member)

    userinfo = {"email": "sso-admin@corp.com", "username": "Admin"}
    assert oauth_login(manager, userinfo, monkeypatch) is member
    assert manager.events == ["auth_stat"]


def test_password_login_refused_when_the_row_changes_mid_login(
    password_login: SimpleNamespace,
) -> None:
    # super() resolves "admin" again; by then it names another row.
    checked = password_login.manager.find_user
    calls: list[str | None] = []

    def find_user(
        username: str | None = None, email: str | None = None
    ) -> SimpleNamespace | None:
        calls.append(username or email)
        if len(calls) > 1:
            return password_login.rows["alice"]
        return checked(username=username, email=email)

    password_login.manager.find_user = find_user

    assert password_login.login("admin") is None
    # FAB already counted the successful login against the row it resolved.
    assert password_login.login_stats() == {"admin": (0, 0), "alice": (1, 0)}
