# coding=utf-8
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
"""
Plaid Security Class for Superset
"""

import hashlib
import logging
import threading
import time
import uuid
from collections.abc import Iterable
from typing import Any, Optional, TYPE_CHECKING
from urllib.parse import urljoin

import jwt
import requests
from authlib.integrations.flask_client import token_update
from flask import current_app, g, has_app_context, has_request_context, session
from flask_appbuilder import BaseView, Model
from flask_appbuilder.security.manager import AUTH_OAUTH
from flask_login import logout_user
from plaidcloud.rpc.connection.jsonrpc import SimpleRPC
from requests.exceptions import HTTPError
from sqlalchemy import false, func, inspect, text
from sqlalchemy.sql.elements import ColumnElement

from plaid import change_outbox, rls_guard
from plaid.auth_oidc import PlaidAuthOAuthView

# from plaid.auth_oidc import AuthOIDCView
from superset.security import SupersetSecurityManager
from superset.security.manager import SupersetRoleApi

if TYPE_CHECKING:
    from flask_appbuilder import AppBuilder
    from flask_appbuilder.security.sqla.models import User
    from sqlalchemy.orm import Query

    from superset.connectors.sqla.models import BaseDatasource
    from superset.explorables.base import Explorable
    from superset.models.core import Database

__author__ = "Garrett Bates"
__copyright__ = "© Copyright 2018=2026, PlaidCloud, Inc"
__credits__ = ["Garrett Bates"]
__license__ = "Proprietary"
__maintainer__ = ["Garrett Bates", "Patrick Buxton"]
__email__ = "garrett.bates@plaidcloud.com"


log = logging.getLogger(__name__)
USE_REFRESH_TOKENS = False
PROJECT_ACCESS = "project_access"


def call_plaid_rpc(
    method: str, params: dict[str, Any], token: str, timeout: float = 5
) -> Any:
    """Call a plaid JSON-RPC method with a bounded wait and return its result.

    `method` is the slash-joined path SimpleRPC uses, e.g. "identity/me/scopes".
    Unlike get_rpc(), a 401 does not log the user out, and a hung plaid cannot stall
    the caller past `timeout`. Raises on HTTP errors and on `{"ok": false}` replies
    (plaid answers RPC errors with HTTP 200).
    """
    base_url = f"http://{current_app.config.get('PLAID_RPC')}"
    response = requests.post(
        urljoin(urljoin(base_url, "json-rpc/"), method),
        json={"jsonrpc": "2.0", "method": method, "params": params, "id": 0},
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
    )
    response.raise_for_status()
    body = response.json()
    if not body.get("ok"):
        raise RuntimeError(f"plaid RPC {method} failed: {body.get('error')}")
    return body.get("result")


# Attribute memoising the RPC answer on ``g`` for contexts with no session.
_PROJECT_ACCESS_G_ATTR = "plaid_project_access_ids"
_UNSET = object()


# A viewer's warehouse access token, per (their session token, database), until a minute
# before it lapses -- never longer. See `PlaidSecurityManager.warehouse_viewer_token`.
_VIEWER_TOKENS: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}
_VIEWER_TOKENS_LOCK = threading.Lock()
_VIEWER_TOKENS_MAX = 1024


class PlaidCredentialUnavailableError(Exception):
    """Raised when no PlaidCloud credential exists for the current principal.

    Background work has neither a Flask session nor an MCP request, so it
    carries no user credential and cannot call PlaidCloud on their behalf.
    """


class _PlaidGuardedRoleApi(rls_guard.PlaidRoleApi, SupersetRoleApi):
    """`PlaidRoleApi`'s guard methods call `super()` on the allowed path,
    which MRO resolves to `SupersetRoleApi` / FAB's `RoleApi` -- so a
    legitimate write (the automation principal, or a role outside the
    `plaid_rls_` prefix) behaves exactly as upstream, including
    `SupersetRoleApi.pre_delete`'s permission-clearing override.
    """


def _has_explicit_audience(session: Any, dashboard_uuid: Any) -> bool:
    """Whether an owner has explicitly chosen this dashboard's audience.

    The record lives in plaid's ``dashboard_audience_explicit`` table; a database
    without the table has no explicit choices. Rows plaid's own sweep wrote
    (``set_by`` of ``plaid:default``) record an applied default, not an owner's
    choice, so a republish re-applies the current default.
    """
    connection = session.connection()
    if not inspect(connection).has_table("dashboard_audience_explicit"):
        return False
    return (
        connection.execute(
            text(
                "SELECT 1 FROM dashboard_audience_explicit "
                "WHERE dashboard_uuid = :dashboard_uuid AND set_by <> 'plaid:default'"
            ),
            {"dashboard_uuid": str(dashboard_uuid)},
        ).first()
        is not None
    )


class _NoSelfRegistrationView(BaseView):
    """Route-less stand-in for FAB's self-registration views.

    FAB instantiates whichever class sits on `registeruseroauthview` /
    `registeruserdbview`, so the attribute cannot be None. It must not subclass
    FAB's views either: BaseView registers every inherited `@expose`, which
    would bring back `/register/form` and `/register/activation/<hash>`.
    """

    route_base = "/register"


class PlaidSecurityManager(SupersetSecurityManager):
    """Custom security manager class for PlaidCloud integration."""

    # sc-24025 -- no unauthenticated self-registration. Superset's view and
    # FAB's register view both serve /register/* with no auth, and FAB mounts
    # its view whenever AUTH_USER_REGISTRATION is on, which tenants need for
    # OAuth first-login provisioning (`auth_user_oauth` never uses the views).
    register_superset_registeruser_view = False
    registeruseroauthview = _NoSelfRegistrationView
    registeruserdbview = _NoSelfRegistrationView

    # The admin SPA routes (UsersListView, RolesListView, GroupsListView,
    # ActionLogView, UserRegistrationsView) all gate on the ("read", "security")
    # permission. Upstream only marks the "Security" menu category and the
    # individual menu items as admin-only, not the shared "security" view-menu,
    # so ("read", "security") gets granted to Alpha/Gamma and those roles can
    # reach /users/, /roles/, /list_groups/ etc. directly even though the menu
    # is hidden. Adding "security" here makes the routes Admin-only too.
    # UserRegistrationsRestAPI is a full ModelRestApi over RegisterUser, so FAB
    # registers can_add/can_edit/can_delete alongside can_list/can_show. Upstream
    # guards the "User Registrations" ModelView menu but not the REST API's
    # view-menu, so Alpha/Gamma can POST a registration with any email and a
    # chosen registration_hash, then activate it into a real ab_user row via the
    # unauthenticated /register/activation/<hash> route. Spelled as a literal
    # rather than UserRegistrationsRestAPI.__name__ because importing that class
    # here pulls superset.models.core in at config-load time, before init_app,
    # which raises "App not initialized yet" out of encrypted_field_factory.
    ADMIN_ONLY_VIEW_MENUS = SupersetSecurityManager.ADMIN_ONLY_VIEW_MENUS | {
        "security",
        "UserRegistrationsRestAPI",
    }

    # Theme write/export is Admin-only (Styles are workspace-wide branding);
    # every role keeps read so dashboards render their Style.
    READ_ONLY_MODEL_VIEWS = SupersetSecurityManager.READ_ONLY_MODEL_VIEWS | {"Theme"}

    # sc-23432 Part 4 -- protects `plaid_rls_*` roles from write access by
    # anyone but the automation principal. See `plaid/rls_guard.py`.
    role_api = _PlaidGuardedRoleApi

    def __init__(self, appbuilder: "AppBuilder") -> None:
        # These allowed me to turn this on without adjusting the superset_config.py
        # app = appbuilder.get_app
        # app.config['AUTH_TYPE'] = AUTH_OAUTH
        # app.config['AUTH_USER_REGISTRATION'] = True
        # app.config['AUTH_ROLES_SYNC_AT_LOGIN'] = True
        super().__init__(appbuilder)

        # sc-23432 Part 4 -- install_orm_listeners() only imports FAB's own
        # `flask_appbuilder.security.sqla.models` (Group, Role) -- it never
        # touches Superset's command/DAO/db_engine_specs layer, so it is safe
        # to run right here, unconditionally, in every process that
        # constructs a security manager (web, celery worker, celerybeat,
        # CLI). This is the actual control for role/group escalation -- see
        # rls_guard's module docstring "What this protects" section for why
        # route patching alone (RoleApi above, and `install()` below) is not
        # enough on its own.
        rls_guard.install_orm_listeners()
        change_outbox.install_orm_listeners()

        # rls_guard.install() patches `RLSRestApi` in place, which pulls in
        # `superset.row_level_security.api` -> ... -> `superset.models.core`
        # -> `superset.db_engine_specs.base`. That last module's Marshmallow
        # schemas call Flask-Babel's `gettext` (`__(...)`) at class-body
        # (i.e. import) time. FAB's own `AppBuilder.init_app` constructs the
        # security manager -- this `__init__` -- at `base.py:201`, and only
        # registers Babel on the app two lines later, at `base.py:202`
        # (`self.bm = BabelManager(self)`, which calls `Babel(current_app,
        # ...)`). Calling `rls_guard.install()` here, eagerly, imports
        # `db_engine_specs.base` before Babel exists in `app.extensions`,
        # raising `KeyError: 'babel'` and taking down every worker at boot
        # (sc-23432) -- including celerybeat and celery workers, which build
        # the same app but never serve HTTP requests.
        #
        # Defer to a `before_request` hook instead of importing here. FAB
        # registers its own `app.before_request(self.sm.before_request)` at
        # `base.py:207` -- strictly after `BabelManager` is constructed --
        # and no HTTP request is ever dispatched until well after
        # `create_app()` has returned. So by the time ANY request reaches
        # this app, Babel is guaranteed present, and `before_request` hooks
        # always run before the matched view function on EVERY request, not
        # just the first. `rls_guard.install()` is idempotent (an
        # `_plaid_rls_guard_installed` flag short-circuits every call after
        # the first), so registering it here costs one cheap attribute check
        # per request and closes the window completely: even the very first
        # request that tries to write a protected RLS rule via
        # `RLSRestApi.post/put/delete/bulk_delete` cannot reach that method
        # before this hook has already patched it, because `before_request`
        # callbacks always complete before Flask dispatches to the view.
        # Processes that never serve a request (celerybeat, a one-off CLI
        # command) simply never install the route patch -- correctly, since
        # there is no route to guard there; `install_orm_listeners()` above
        # is what protects those processes' own ORM writes.
        current_app.before_request(rls_guard.install)

        if self.auth_type == AUTH_OAUTH:
            self.authoauthview = PlaidAuthOAuthView

        @token_update.connect_via(appbuilder)
        def on_token_update(
            sender: Any,
            name: str,
            token: dict[str, Any],
            refresh_token: Optional[str] = None,
            access_token: Optional[str] = None,
        ) -> None:
            # if refresh_token:
            #     item = OAuth2Token.find(name=name, refresh_token=refresh_token)
            # elif access_token:
            #     item = OAuth2Token.find(name=name, access_token=access_token)
            # else:
            #     return
            #
            # # update old token
            # item.access_token = token['access_token']
            # item.refresh_token = token.get('refresh_token')
            # item.expires_at = token['expires_at']
            # item.save()
            log.info("Updated token for %s - %r", name, token)
            self.appbuilder.sm.set_oauth_session(name, token)

    def auth_user_db(self, username: str, password: str) -> Optional["User"]:
        """On an SSO tenant only the automation user may sign in with
        a password. FAB serves `provider: db` login
        (`POST /api/v1/security/login`) whatever AUTH_TYPE says, so every
        non-automation password login is refused, whatever the user's password.
        Under AUTH_OAUTH that endpoint is the only path to here: AuthDBView is
        registered only under AUTH_DB.

        The user is resolved as FAB resolves it (username, then email) and
        checked exactly before super() runs, so a login refused by that check
        never reaches FAB's login-stat update. Exactly, because an SSO user
        whose name differs from the automation user's only in case resolves to
        its own row. The later refusal, when super() authenticates a different
        row, comes after FAB has already updated that row's login stats.
        """
        if self.auth_type != AUTH_OAUTH:
            return super().auth_user_db(username, password)
        user = self.find_user(username=username) or self.find_user(email=username)
        if user is None or not rls_guard.matches_automation_username_exactly(
            user.username
        ):
            log.warning(
                "Refused password login for %r: not the automation user.", username
            )
            return None
        authenticated = super().auth_user_db(username, password)
        # super() resolves the name again; a row renamed in between must not pass.
        if authenticated is not None and authenticated.id != user.id:
            log.warning(
                "Refused password login for %r: resolved to user id %s, not the "
                "checked automation user id %s.",
                username,
                authenticated.id,
                user.id,
            )
            return None
        return authenticated

    def load_user_jwt(
        self, _jwt_header: dict[str, Any], jwt_data: dict[str, Any]
    ) -> Optional["User"]:
        """Under AUTH_OAUTH a FAB JWT is honored only for the automation user,
        so access and refresh tokens an SSO user got by password login before
        `auth_user_db` refused it stop working; `/api/v1/security/refresh`
        never calls `auth_user_db`.
        """
        # Checked before super(): it assigns g.user to whoever the token names.
        if self.auth_type == AUTH_OAUTH:
            user = self.load_user(jwt_data["sub"])
            if user is None or not rls_guard.matches_automation_username_exactly(
                user.username
            ):
                log.warning(
                    "Refused JWT for user id %s (%r): not the automation user.",
                    jwt_data["sub"],
                    user.username if user else None,
                )
                return None
        return super().load_user_jwt(_jwt_header, jwt_data)

    def oauth_user_info(
        self, provider: str, response: Optional[dict[str, Any]] = None
    ) -> Optional[dict[str, Any]]:
        # logging.debug("Oauth2 provider: {0}.".format(provider))
        if provider == "plaidkeycloak":
            if response is None:
                log.error("OAUTH response missing for provider %s", provider)
                return None
            me = self.appbuilder.sm.oauth_remotes[provider].get("userinfo")
            me.raise_for_status()
            data = me.json()
            log.debug("User info from Keycloak: %s", data)
            # This is for using keycloak groups
            # role_keys = []
            # if 'Dashboard Read Only' in data.get('groups'):
            #     role_keys.append('superset-gamma')
            # if 'Dashboard Read and Write' in data.get('groups'):
            #     role_keys.append('superset-alpha')
            # if data.get('is_admin', False):
            #     role_keys.append('superset-admin')

            # This is for using Keycloak roles - have to inspect the token
            access_token = response["access_token"]
            decoded_token = jwt.decode(
                access_token, options={"verify_signature": False}
            )
            roles = set(decoded_token.get("realm_access", {}).get("roles", []))
            log.debug("Decoded token: %s", decoded_token)
            log.debug("Roles from token: %s", roles)
            role_keys = []
            if "dashboard.dashboard.read" in roles:
                role_keys.append("superset-gamma")
            if "dashboard.dashboard.write" in roles:
                role_keys.append("superset-alpha")
            if decoded_token.get("is_admin", False):
                role_keys.append("superset-admin")
            return {
                "username": data.get(
                    "name", data["preferred_username"]
                ),  # this matches OIDC implementation
                "first_name": data.get("given_name", ""),
                "last_name": data.get("family_name", ""),
                "email": data.get("email", ""),
                # These role_keys get mapped to real roles via the
                # AUTH_ROLES_MAPPING config value
                "role_keys": role_keys,
            }

        return None

    def find_user(
        self, username: Optional[str] = None, email: Optional[str] = None
    ) -> Optional["User"]:
        """
        Finds user by username or email

        CRL 2026 this is a temporary override until Flask AppBuilder adds a way to make
        the email check case-insensitive
        """
        if username:
            if self.auth_username_ci:
                query = self.session.query(self.user_model).filter(
                    func.lower(self.user_model.username) == func.lower(username)
                )
            else:
                query = self.session.query(self.user_model).filter(
                    self.user_model.username == username
                )
            return self._resolve_single_user(query, "username", username)
        elif email:
            query = self.session.query(self.user_model).filter(
                func.lower(self.user_model.email) == func.lower(email)
            )
            return self._resolve_single_user(query, "email", email)

        return None

    def _resolve_single_user(
        self, query: "Query[User]", field: str, value: str
    ) -> Optional["User"]:
        """
        Picks one user when a lookup matches more than one row.

        ab_user.email and ab_user.username are case-sensitively unique, so rows
        differing only in case legally coexist. Prefer an active row, then an
        exact match, then the lowest id, so a login never fails on the ambiguity
        and never lands on a deactivated duplicate. Deactivated rows are still
        returned when they are all there is, leaving the active check to the
        caller.
        """
        users = query.order_by(self.user_model.id).all()
        if len(users) > 1:
            log.warning(
                "Multiple users match %s %s; preferring an active row, then the "
                "exact-case match, then the lowest id. Matching ids: %s",
                field,
                value,
                [user.id for user in users],
            )
        users.sort(
            key=lambda user: (not user.active, getattr(user, field) != value, user.id)
        )
        return users[0] if users else None

    def auth_user_oauth(  # noqa: C901
        self, userinfo: dict[str, Any]
    ) -> Optional["User"]:
        """
        Method for authenticating user with OAuth.
        N.B. This is the overridden to use email as the key instead of username
         This is as per OIDC registration

        :userinfo: dict with user information
                   (keys are the same as User model columns)
        """
        # extract the email from `userinfo`
        if "email" in userinfo and userinfo["email"]:
            email = userinfo["email"]
        else:
            log.error("OAUTH userinfo does not have email %s", userinfo)
            return None

        if "username" not in userinfo or not userinfo["username"]:
            log.error("OAUTH userinfo does not have username %s", userinfo)
            return None

        # Search the DB for this user by email
        user = self.find_user(email=email)

        # The automation account signs in only by password or FAB JWT.
        if rls_guard.matches_automation_username_exactly(userinfo["username"]) or (
            user and rls_guard.matches_automation_username_exactly(user.username)
        ):
            log.warning("Refused OAuth login for %s: automation account.", email)
            return None

        # If user is not active, go away
        if user and (not user.is_active):
            log.debug("User is not active: %s", email)
            return None

        # If user is not registered, and not self-registration, go away
        if (not user) and (not self.auth_user_registration):
            return None

        # Sync the user's roles
        if user and len(user.roles) == 0:  # self.auth_roles_sync_at_login:
            user.roles = self._oauth_calculate_user_roles(userinfo)
            log.debug("Calculated new roles for user='%s' as: %s", email, user.roles)

        # If the user is new, register them
        if (not user) and self.auth_user_registration:
            user = self.add_user(
                username=userinfo["username"],
                first_name=userinfo.get("first_name", ""),
                last_name=userinfo.get("last_name", ""),
                email=email,
                role=self._oauth_calculate_user_roles(userinfo),
            )
            log.debug("New user registered: %s", user)
            if user:
                self._push_my_rosters_best_effort(email)

            # If user registration failed, go away
            if not user:
                log.error("Error creating a new OAuth user %s", email)
                return None

        # LOGIN SUCCESS (only if user is now registered)
        if user:
            self.store_user_project_access()
            self.update_user_auth_stat(user)
            return user
        else:
            session[PROJECT_ACCESS] = []
            return None

    def _push_my_rosters_best_effort(self, email: str) -> None:
        """Ask plaid to refresh the roles of this new user's groups.

        plaid reads the member from the token, enqueues the pushes and returns at once.
        Never raises: login must not depend on it, and plaid's sweep repairs a miss.
        Uses call_plaid_rpc rather than get_rpc(): that wrapper logs the user out on a
        401, and SimpleRPC has no timeout, so a hung plaid would stall the login.
        """
        token = self._rpc_token()
        if not token:
            log.warning("No PlaidCloud token for %s; skipping first-login push.", email)
            return
        try:
            call_plaid_rpc("identity/me/push_my_superset_rosters", {}, token)
        except Exception:
            log.warning(
                "First-login roster push failed for %s; the sweep will repair it.",
                email,
                exc_info=True,
            )

    # def sync_role_definitions(self):
    #     """PlaidSecurityManager constructor.
    #
    #     Establishes a Plaid role (and Public, if configured to do so) after
    #     invoking the super constructor.
    #
    #     Adds all permissions from Gamma to Plaid (and Public, if configured)
    #
    #     Args:
    #         appbuilder (:obj:`AppBuilder`): F.A.B AppBuilder main object.
    #     """
    #     super().sync_role_definitions()
    #
    #     pvms = self._get_all_pvms()
    #
    #     self.set_role('Plaid', self.is_plaid_user_pvm, pvms)
    #     plaid_role = self.find_role('Plaid')
    #
    #     if self.appbuilder.app.config.get('PUBLIC_ROLE_LIKE_PLAID', False):
    #         self.set_role('Public', self.is_plaid_user_pvm, pvms)
    #         public_role = self.find_role('Public')
    #     else:
    #         # Clear out public role.
    #         self.set_role('Public', lambda pvm: False, pvms)
    #
    #
    # def is_plaid_user_pvm(self, pvm) -> bool:
    #     """Determines which permission/view menu relations are in Plaid role.
    #
    #     This is written to be used by self.set_role() when creating the Plaid
    #     role.
    #
    #     Args:
    #         pvm (:obj:`PermissionView`): SQLA data model representing PVM.
    #
    #     Returns:
    #         bool: True if a proper Plaid PVM. False otherwise.
    #     """
    #     perm = self.get_perms().get(pvm.permission.name)
    #     return bool(perm) and pvm.view_menu.name in perm

    def get_rpc(self) -> SimpleRPC:
        base_url = f"http://{self.appbuilder.app.config.get('PLAID_RPC')}"
        rpc_url = urljoin(base_url, "json-rpc/")

        rpc_token = self._rpc_token()
        if not rpc_token:
            raise PlaidCredentialUnavailableError(
                "No PlaidCloud credential available in this context"
            )

        rpc = SimpleRPC(rpc_token, uri=rpc_url, verify_ssl=False)
        rpc._old_call_rpc = rpc.call_rpc

        def superset_call_rpc(*args: Any, **kwargs: Any) -> Any:
            try:
                return rpc._old_call_rpc(*args, **kwargs)
            except HTTPError as e:
                if e.response.status_code == 401:
                    if has_request_context():
                        logout_user()
                        session.clear()
                    raise Exception(
                        "There were problems authenticating your access with "
                        "PlaidCloud. If you see this message, please refresh "
                        "your browser"
                    ) from e
                raise

        rpc.call_rpc = superset_call_rpc
        return rpc

    def _rpc_token(self) -> Optional[str]:
        """The current principal's PlaidCloud credential, from wherever this
        context keeps one.

        A browser request carries it in the Flask session. An MCP tool call has
        no session, so fall back to the token behind the MCP request.

        Returns:
            The bearer token to call PlaidCloud with, or None if this context
            has no credential for the current principal.
        """
        if has_request_context():
            try:
                if self.auth_type == AUTH_OAUTH:
                    return session["oauth"][0]
                return session["token"]["access_token"]
            except (KeyError, IndexError, TypeError):
                pass

        return self._mcp_access_token()

    @staticmethod
    def _mcp_access_token() -> Optional[str]:
        """The upstream Keycloak access token behind the current MCP request.

        FastMCP hands MCP clients a reference token of its own and keeps the
        real Keycloak token server-side, re-validating it on every request, so
        ``get_access_token()`` returns the upstream token — the same credential
        a browser session would hold.

        Returns:
            The upstream access token, or None outside an MCP request.
        """
        try:
            from fastmcp.server.dependencies import get_access_token
        except ImportError:
            return None

        try:
            access_token = get_access_token()
        except Exception:  # pragma: no cover - no MCP request in scope
            return None

        return getattr(access_token, "token", None) if access_token else None

    def _fetch_project_access_ids(self) -> Optional[list[str]]:
        """Ask PlaidCloud which projects the current principal may see.

        Returns:
            The project UUIDs, or None when the call could not be made or
            failed — the caller then has no answer and must fail closed.
        """
        try:
            projects = self.get_rpc().analyze.project.projects(keys=["id"])
            return [str(uuid.UUID(p["id"])) for p in projects]
        except Exception as e:
            log.error("Could not fetch PlaidCloud project access: %s", e)
            return None

    def _project_access_ids(self) -> Optional[list[str]]:
        """Project UUIDs the current principal may see.

        PlaidCloud is authoritative for project access, so this is ultimately
        an RPC answer. A browser login caches it in the Flask session at login;
        contexts with no session — MCP tool calls, background work — have to
        ask, so the answer is memoised on ``g`` for the life of the request or
        tool call rather than fetched once per access check.

        Returns:
            The project UUIDs, or None when no answer could be obtained, so
            callers fail closed instead of assuming access.
        """
        if has_request_context() and PROJECT_ACCESS in session:
            ids = list(session[PROJECT_ACCESS])
            log.debug("Project access resolved from session (%d projects)", len(ids))
            return ids

        if has_app_context():
            cached = g.get(_PROJECT_ACCESS_G_ATTR, _UNSET)
            if cached is not _UNSET:
                log.debug("Project access resolved from the per-call cache")
                return cached

        project_ids = self._fetch_project_access_ids()
        log.debug(
            "Project access resolved from PlaidCloud: %s",
            "unavailable" if project_ids is None else f"{len(project_ids)} projects",
        )
        if has_app_context():
            setattr(g, _PROJECT_ACCESS_G_ATTR, project_ids)
        return project_ids

    def store_user_project_access(self) -> None:
        project_ids = self._fetch_project_access_ids()
        session[PROJECT_ACCESS] = project_ids if project_ids is not None else []

    def _can_access_project(self, project_id: str) -> bool:
        project_ids = self._project_access_ids()
        if project_ids is None:
            return self.is_admin()
        return str(uuid.UUID(project_id)) in project_ids

    def can_access_database(self, database: "Database") -> bool:
        return self._can_access_project(
            str(database.uuid)
        ) or super().can_access_database(database)

    def can_access_datasource(self, datasource: "BaseDatasource") -> bool:
        if datasource.schema is None:
            # Call the base method if there is no schema since there isn't a
            # plaid schema.
            return super().can_access_datasource(datasource)

        project_id = str(datasource.database.uuid)
        return self._can_access_project(project_id) or super().can_access_datasource(
            datasource
        )

    def can_access_datasource_via_dashboard(
        self, datasource: "BaseDatasource | Explorable"
    ) -> bool:
        # DASHBOARD_RBAC serves a dashboard's data to every holder of the roles
        # its owner assigns. Data access is PlaidCloud project membership, which a
        # dashboard owner cannot grant, so the role grant only reaches datasources
        # in projects the viewer belongs to. A datasource with no database has no
        # project to check and fails closed.
        database = getattr(datasource, "database", None)
        return database is not None and self._can_access_project(str(database.uuid))

    def get_dashboard_rbac_database_filter(self) -> ColumnElement[bool]:
        from superset.models.core import Database

        project_ids = self._project_access_ids()
        if project_ids is None:
            return false()
        return Database.uuid.in_(set(project_ids))

    def can_manage_external_lakehouse(self) -> bool:
        # PlaidCloud registers external-lakehouse entries and publishes their
        # datasets as the automation principal; no human role may. Celery work
        # (alerts, async imports) has no request to identify and is refused.
        return has_request_context() and rls_guard.is_automation_principal()

    def get_rls_cache_key(self, datasource: "Explorable | BaseDatasource") -> list[str]:
        # On a warehouse attached by sign-in every viewer queries as themselves, so a
        # cached result is theirs alone -- the legacy viz cache key carries no user
        # otherwise.
        from superset.databases.utils import is_signed_in_lakehouse

        key = super().get_rls_cache_key(datasource)
        database = getattr(datasource, "database", None)
        if database is not None and is_signed_in_lakehouse(database):
            user = g.user if has_app_context() and hasattr(g, "user") else None
            key = [*key, f"viewer:{getattr(user, 'username', '')}"]
        return key

    def warehouse_viewer_token(self, database: "Database") -> dict[str, Any]:
        # A warehouse attached by sign-in (sc-32678): the viewer's OWN token, asked of
        # plaid with the viewer's own PlaidCloud credential, so plaid decides who
        # they are.
        # Nobody else's identity is ever used for them -- the automation principal and
        # background work (no session) have no sign-in and are refused.
        from superset.exceptions import WarehouseSignInRequiredError

        automation = has_request_context() and rls_guard.is_automation_principal()
        token = None if automation else self._rpc_token()
        if not token:
            raise WarehouseSignInRequiredError(
                "This dashboard runs as each viewer. Open it in PlaidCloud to see it."
            )
        key = (hashlib.sha256(token.encode()).hexdigest(), str(database.uuid))
        now = time.monotonic()
        with _VIEWER_TOKENS_LOCK:
            cached = _VIEWER_TOKENS.get(key)
            if cached and cached[0] > now:
                return cached[1]
        response = requests.post(
            f"http://{current_app.config.get('PLAID_RPC')}"
            "/rest/v1/analyze/warehouse-sign-in/viewer-token",
            json={"database_uuid": str(database.uuid)},
            headers={"Authorization": f"Bearer {token}"},
            timeout=15,
        )
        if response.status_code in (403, 404):
            # plaid's envelope puts the sentence in `detail`; a bare FastAPI refusal
            # nests it.
            detail = response.json().get("detail")
            raise WarehouseSignInRequiredError(
                (detail.get("message") if isinstance(detail, dict) else detail) or ""
            )
        response.raise_for_status()
        body = response.json()
        with _VIEWER_TOKENS_LOCK:
            for stale in [
                k for k, (until, _) in _VIEWER_TOKENS.items() if until <= now
            ]:
                del _VIEWER_TOKENS[stale]
            if len(_VIEWER_TOKENS) < _VIEWER_TOKENS_MAX:
                _VIEWER_TOKENS[key] = (now + int(body["expires_in"]) - 60, body)
        return body

    def is_published_lakehouse_dataset(
        self, datasource: "BaseDatasource | Explorable"
    ) -> bool:
        # A physical dataset PlaidCloud's automation created, whose row and every
        # expression it still last wrote. Anything a human authored or edited --
        # a virtual dataset, a calculated column, a repointed table -- would run
        # their SQL through the shared warehouse principal.
        from superset.connectors.sqla.models import SqlaTable

        username = current_app.config.get("PLAID_RLS_AUTOMATION_USERNAME")
        automation = self.find_user(username=username) if username else None
        if (
            automation is None
            or not isinstance(datasource, SqlaTable)
            or datasource.sql
            or datasource.fetch_values_predicate
        ):
            return False
        # `changed_by_fk` is None only for writes outside a request (Celery
        # permission sync), never a human's.
        writers = {automation.id, None}
        return (
            datasource.created_by_fk == automation.id
            and datasource.changed_by_fk in writers
            and all(
                item.changed_by_fk in writers
                for item in [*datasource.columns, *datasource.metrics]
                if item.expression
            )
        )

    def can_set_dashboard_roles(
        self, current_role_ids: Iterable[int], requested_role_ids: Iterable[int]
    ) -> bool:
        # With DASHBOARD_RBAC the dashboard roles are the audience, which
        # PlaidCloud owns and writes as the automation principal. An owner who
        # could set them directly would grant an audience PlaidCloud doesn't
        # know about. Header saves resend the current roles, so an unchanged
        # list passes.
        from superset import is_feature_enabled

        return (
            not is_feature_enabled("DASHBOARD_RBAC")
            or set(current_role_ids) == set(requested_role_ids)
            or self.is_admin()
            or rls_guard.is_automation_principal()
        )

    def apply_default_dashboard_audience(
        self, properties: dict[str, Any], dashboard: Any
    ) -> dict[str, Any] | None:
        # Fail closed: once this decides a default applies, any failure to fetch
        # it refuses the publish instead of leaving the dashboard wider than its
        # project allows.
        from superset import db, is_feature_enabled
        from superset.commands.dashboard.exceptions import (
            DashboardDefaultAudienceError,
        )
        from superset.commands.utils import populate_roles

        if (
            not is_feature_enabled("DASHBOARD_RBAC")
            or rls_guard.is_automation_principal()
        ):
            return None
        if properties.get("roles") or _has_explicit_audience(
            db.session, dashboard.uuid
        ):
            return None
        database_uuids = sorted(
            {
                str(datasource.database.uuid)
                for datasource in dashboard.datasources
                if getattr(datasource, "database", None) is not None
            }
        )
        if not database_uuids:
            return None

        token = self._rpc_token()
        if not token:
            raise DashboardDefaultAudienceError()
        try:
            audience = call_plaid_rpc(
                "dashboard/dashboard/default_audience",
                {"database_uuids": database_uuids},
                token,
            )
            roles = populate_roles([role["id"] for role in audience["roles"]])
            published = bool(audience["published"])
            group_names = list(audience["group_names"])
            state = audience["state"]
        except Exception as ex:
            log.warning("Default dashboard audience unavailable.", exc_info=True)
            raise DashboardDefaultAudienceError() from ex

        properties["roles"] = roles
        properties["published"] = published
        return {
            "state": state,
            "published": published,
            "group_names": group_names,
            "roles": [{"id": role.id, "name": role.name} for role in roles],
        }

    def restrict_imported_dashboard(
        self, config: dict[str, Any], existing: Any = None
    ) -> None:
        # An import runs from the CLI or a worker with no credential to ask plaid
        # for the project default, so it never publishes a dashboard that was not
        # already published.
        from superset import is_feature_enabled

        if (
            is_feature_enabled("DASHBOARD_RBAC")
            and not rls_guard.is_automation_principal()
        ):
            config["published"] = bool(existing is not None and existing.published)

    def is_owner(self, resource: Model) -> bool:
        from superset.models.slice import Slice  # a Slice is a chart

        if isinstance(resource, Slice):
            return super().is_owner(resource) or any(
                self.is_owner(dashboard) for dashboard in resource.dashboards
            )

        return super().is_owner(resource)

    # def get_project_ids(self):
    #     log.info(f"About to fetch user project ids")
    #     from superset.models.core import Database
    #     rpc = self.get_rpc()
    #     start = time.time()
    #     projects = rpc.analyze.project.projects()
    #     end = time.time()
    #     log.info(f"Fetched user's projects in {end - start} seconds.")
    #     project_uuids = {str(uuid.UUID(project['id'])) for project in projects}
    #     log.info(f"Project IDs: {project_uuids}")
    #     return self.get_session.query(Database.id).filter(
    #         Database.uuid.in_(project_uuids)
    #     )

    # Not actually called anywhere any more! Success!
    # def get_project_ids(self):
    #     return [db.id for db in self.get_project_dbs()]

    def _get_project_dbs(self) -> Iterable["Database"]:
        from superset.models.core import Database

        project_ids = self._project_access_ids()
        if project_ids is None:
            if self.is_admin():
                return self.session.query(Database)
            return []
        return self.session.query(Database).filter(Database.uuid.in_(set(project_ids)))

    def user_view_menu_names(self, permission_name: str) -> set[str]:
        if permission_name == "database_access":
            project_perms = {db.perm for db in self._get_project_dbs()}
            return project_perms | super().user_view_menu_names(permission_name)

        return super().user_view_menu_names(permission_name)

    # - Database.perm!
    # So I think maybe the other thing to do is to override
    # user_view_menu_names, and add accessible projects in if it's queried on
    # "database_access "?
    # Superset's get_accessible_databases is based on
    # self.user_view_menu_names("database_access"), and it uses
    # DATABASE_PERM_REGEX to extract the id, I think?
    # According to unpack_database_and_schema, it looks like a
    # schema_permission looks like [database_name].[schema|table] , I think
    # with the square brackets included.
    # unpack_database_and_schema is run on the things erturned by user_view_menu_names
    # so is the regex in get_accessible_databases()
    # Looks like maybe it's [database_name].[schema|table].id:<id> (where the
    # first id is literal, the second is an id)
    # Actual examples:
    # ('all_database_access',),
    # ('all_query_access',),
    # ('[International Motors (21dc)].(id:1)',),
    # ('[International Motors (21dc)].[anlz21dccece-1043-4c10-9bb5-c512ca4d5393]',),
    # ('[International Motors (21dc)].[anlze395fd34-fedc-4f04-b3fd-c50d8d77c531]',),
    # ('[International Motors (21dc)].[gp_toolkit]',),
    # ('[International Motors (21dc)].[information_schema]',),
    # ('[International Motors (21dc)].[public]',),
    # ('Profile',),
    # ('[International Motors (21dc)].[ParentChildRecord](id:50)',),
    # ('[International Motors (21dc)].[ActivityDriverValueRecord](id:51)',),
    # ('[International Motors (21dc)].[ResourceDriverSplitRecord](id:52)',),
    # ('[International Motors (21dc)].[ResourceDriverValueRecord](id:53)',)

    # Not actually necessary to override this, since it depends on
    # user_view_menu_names(), and we're overriding that.
    # def get_accessible_databases():
    #     # Return any databases that would be accessible under superset's
    #     # security system, and also any
    #     # projects accessible under plaid's security system.
    #     return self.get_project_ids() + super().get_accessible_databases()

    def get_schemas_accessible_by_user(
        self,
        database: "Database",
        catalog: Optional[str],
        schemas: set[str],
        hierarchical: bool = True,
    ) -> set[str]:
        reporting_schema_prefix = "report"

        schema = str(database.uuid)
        if not schema.startswith(reporting_schema_prefix):
            schema = f"{reporting_schema_prefix}{schema}"

        if schema in schemas:
            return {schema}

        return set()

    # I can't see that this has been used anywhere
    # def get_table_ids(self):
    #     rpc = self.get_rpc()
    #     start = time.time()
    #     tables = rpc.analyze.table.published_tables_by_project()
    #     end = time.time()
    #     table_ids = {
    #         str(uuid.UUID(table['id'].replace('analyzetable_', '')))
    #         for table in tables
    #     }
    #     log.debug(f"Fetched table IDs in {end - start}: {table_ids}")
    #     return table_ids

    # def get_perms(self):
    #     """Accesses plaid permission dictionary from config.
    #
    #     Returns:
    #         dict: collection of view menus indexed by permission name.
    #     """
    #     return self.appbuilder.app.config.get('PLAID_BASE_PERMISSIONS')

    # This looks unused
    # def add_user_to_project(self, user, project_id):
    #     role = self.find_role(get_project_role_name(project_id))
    #
    #     if not role:
    #         return
    #
    #     if role not in user.roles:
    #         user.roles.append(role)
    #         log.debug(
    #             "Appended %s to %s roles list.", role.name, user.username
    #         )

    def set_oauth_session(self, provider: str, oauth_response: dict[str, Any]) -> None:
        """
        Set the current session with OAuth token dict
        """
        # Save users token_dict on encrypted session cookie
        if USE_REFRESH_TOKENS:
            session["oauth_token_dict"] = oauth_response
        super().set_oauth_session(provider, oauth_response)

    def has_oauth_token(self) -> bool:
        if self.auth_type == AUTH_OAUTH:
            return "oauth" in session
        # if self.auth_type == AUTH_OID:
        #     return 'token' in session
        return False

    # N.B. This method is called using FLASK_APP_MUTATOR in the superset-config secret
    #  It makes this call to validate the token in a before_request handler
    def validate_oauth_token(self) -> bool:
        def _internal_validate() -> bool:
            try:
                if self.auth_type == AUTH_OAUTH:
                    if "oauth" in session:
                        # Basic validation of token expiry
                        token, secret = session["oauth"]
                        if token_is_valid(token):
                            return True

                        if USE_REFRESH_TOKENS:
                            # to do the below, it needs custom
                            # `set_oauth_session` to save the `oauth_token_dict`
                            provider = session["oauth_provider"]
                            token_dict = session["oauth_token_dict"]
                            logging.info("Provider %s, Token %s", provider, token_dict)
                            # this will refresh the token if it is expired
                            # (via `token_update` listener)
                            self.appbuilder.sm.oauth_remotes[
                                provider
                            ].token = token_dict
                            user_resp = self.appbuilder.sm.oauth_remotes[provider].get(
                                "userinfo"
                            )
                            user_resp.raise_for_status()
                            logging.info("Got user response")
                            # ToDo - probably should check token now
                            # refreshed, or use the introspection

                            # ToDo - I could not get introspection to work, I
                            # was calling from FlaskOAuth2App, but needs to be
                            # and OAuth2Session which is the
                            # _get_oauth_client() of the Flask thing
                            # maybe we don't need to introspect anyway, can
                            # just check expiry.

                            # # new token now stored in session
                            # token_dict = session['oauth_token_dict']
                            # logging.info(
                            #     'Provider %s, Revised Token %s', provider, token_dict
                            # )
                            # token_endpoint = (
                            #     self.appbuilder.sm.oauth.plaidkeycloak
                            #     .access_token_url
                            # )
                            # intro_resp = self.appbuilder.sm.oauth_remotes[
                            #     provider
                            # ].introspect_token(token_endpoint, token=token_dict)
                            # intro_resp.raise_for_status()
                            # logging.info('Did introspection')
                            # token_info = intro_resp.json()
                            # if token_info['active']:
                            #     return True

                return False

            except Exception as e:
                logging.exception("Failed to validate oauth token: %s", e)
                return False

        result = _internal_validate()
        if not result:
            logout_user()
            session.clear()
        return result


def token_is_valid(access_token: str) -> bool:
    try:
        decoded_token = jwt.decode(access_token, options={"verify_signature": False})
        expiration_timestamp = decoded_token["exp"]
        current_timestamp = time.time()
        return expiration_timestamp > current_timestamp
    except (jwt.exceptions.DecodeError, KeyError):
        return False
