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
from __future__ import annotations

import re
import threading
import time
from datetime import datetime
from functools import lru_cache
from typing import Any, Callable, TYPE_CHECKING, TypedDict, Union

import requests
from apispec import APISpec
from apispec.ext.marshmallow import MarshmallowPlugin
from flask import current_app as app
from flask_babel import gettext as __
from marshmallow import fields, Schema
from marshmallow.validate import Range
from sqlalchemy import event, types
from sqlalchemy.engine import Engine
from sqlalchemy.engine.default import DefaultDialect
from sqlalchemy.engine.interfaces import Dialect
from sqlalchemy.engine.reflection import Inspector
from sqlalchemy.engine.url import URL

from superset.constants import DATABRICKS_PARTNER_ATTRIBUTION, TimeGrain
from superset.databases.utils import is_signed_in_lakehouse, make_url_safe
from superset.db_engine_specs.base import (
    BaseEngineSpec,
    BasicParametersMixin,
    DatabaseCategory,
)
from superset.db_engine_specs.hive import HiveEngineSpec
from superset.errors import ErrorLevel, SupersetError, SupersetErrorType
from superset.sql.parse import SQLScript, Table
from superset.superset_typing import ResultSetColumnType
from superset.utils import json
from superset.utils.core import QuerySource
from superset.utils.network import is_hostname_valid, is_port_open

if TYPE_CHECKING:
    from superset.models.core import Database


try:
    from databricks.sql.utils import ParamEscaper
except ImportError:

    class ParamEscaper:  # type: ignore
        """Dummy class."""


class DatabricksStringType(types.TypeDecorator):
    impl = types.String
    cache_ok = True
    pe = ParamEscaper()

    def process_literal_param(self, value: Any, dialect: Any) -> str:
        return self.pe.escape_string(value)

    def literal_processor(self, dialect: Any) -> Callable[[Any], str]:
        def process(value: Any) -> str:
            _step1 = self.process_literal_param(value, dialect="databricks")
            if dialect.identifier_preparer._double_percents:
                _step2 = _step1.replace("%", "%%")
            else:
                _step2 = _step1

            return "%s" % _step2

        return process


def monkeypatch_dialect() -> None:
    """
    Monkeypatch dialect to correctly escape single quotes for Databricks.

    The Databricks SQLAlchemy dialect (<3.0) incorrectly escapes single quotes by
    doubling them ('O''Hara') instead of using backslash escaping ('O\'Hara'). The
    fixed version requires SQLAlchemy>=2.0, which is not yet compatible with Superset.

    Since the DatabricksDialect.colspecs points to the base class (HiveDialect.colspecs)
    we can't patch it without affecting other Hive-based dialects. The solution is to
    introduce a dialect-aware string type so that the change applies only to Databricks.
    """
    try:
        from pyhive.sqlalchemy_hive import HiveDialect

        class ContextAwareStringType(types.TypeDecorator):
            impl = types.String
            cache_ok = True

            def literal_processor(
                self, dialect: DefaultDialect
            ) -> Callable[[Any], str]:
                if dialect.__class__.__name__ == "DatabricksDialect":
                    return DatabricksStringType().literal_processor(dialect)
                return super().literal_processor(dialect)

        HiveDialect.colspecs[types.String] = ContextAwareStringType

    except ImportError:
        pass


def quote(*parts: str | None) -> str:
    """Backtick-quote and dot-join identifier parts, escaping embedded backticks."""
    return ".".join("`" + str(part).replace("`", "``") + "`" for part in parts)


def escape_identifier(_preparer: Any, value: str) -> str:
    """
    databricks-sqlalchemy 1.x quotes with backticks but leaves escape_quote at
    '"', so a backtick inside a label (a metric-view measure "a`b") is emitted
    unescaped.
    """
    return value.replace("`", "``")


def monkeypatch_dialect_identifier_quoting() -> None:
    """
    databricks-sqlalchemy 1.x builds DESCRIBE/SHOW statements with unquoted
    identifiers, which fails for names like PlaidCloud's hyphenated schemas.
    """
    try:
        # Only the 1.x layout has this module; 2.x moved it to .base and quotes itself.
        from databricks.sqlalchemy.dialect import DatabricksDialect
        from sqlalchemy.exc import DatabaseError

        def has_table(
            self: Any,
            connection: Any,
            table_name: str,
            schema: str | None = None,
            catalog: str | None = None,
            **kwargs: Any,
        ) -> bool:
            target = quote(catalog or self.catalog, schema or self.schema, table_name)
            try:
                connection.execute(f"DESCRIBE TABLE {target}")
                return True
            except DatabaseError as ex:
                if "TABLE_OR_VIEW_NOT_FOUND" in str(ex) or (
                    "Table or view not found" in str(ex)
                ):
                    return False
                raise

        def get_table_names(
            self: Any, connection: Any, schema: str | None = None, **kwargs: Any
        ) -> list[str]:
            with self.get_connection_cursor(connection) as cur:
                target = quote(self.catalog, schema or self.schema)
                return [
                    row[1]
                    for row in cur.execute(f"SHOW TABLES FROM {target}").fetchall()
                ]

        def get_view_names(
            self: Any, connection: Any, schema: str | None = None, **kwargs: Any
        ) -> list[str]:
            with self.get_connection_cursor(connection) as cur:
                target = quote(self.catalog, schema or self.schema)
                return [
                    row[1]
                    for row in cur.execute(f"SHOW VIEWS FROM {target}").fetchall()
                ]

        DatabricksDialect.has_table = has_table
        DatabricksDialect.get_table_names = get_table_names
        DatabricksDialect.get_view_names = get_view_names

    except ImportError:
        pass

    try:
        from databricks.sqlalchemy.dialect.base import DatabricksIdentifierPreparer

        DatabricksIdentifierPreparer._escape_identifier = escape_identifier
    except ImportError:
        pass


def same_identifier(requested: str | None, found: str | None) -> bool:
    """Databricks identifiers ignore case."""
    return (requested or "").casefold() == (found or "").casefold()


def rows_of_table(
    rows: list[Any], catalog: str | None, schema: str | None, table_name: str
) -> list[Any]:
    """
    The rows of cursor.columns() that belong to the table. The call takes LIKE
    patterns, where the "_" in "my_schema" matches "my-schema" too.

    A catalog that no row matches filters nothing: a server can report none, and
    "hive_metastore" also goes by "spark_catalog". Returning no rows would make a
    dataset sync delete the columns it has.
    """
    rows = [
        row
        for row in rows
        if (not schema or same_identifier(schema, row.TABLE_SCHEM))
        and same_identifier(table_name, row.TABLE_NAME)
    ]
    return [row for row in rows if same_identifier(catalog, row.TABLE_CAT)] or rows


def monkeypatch_dialect_measure_columns() -> None:
    """
    databricks-sqlalchemy 1.x get_columns keeps only the first word of TYPE_NAME,
    so it drops the " measure" suffix the connector puts on a metric view's
    measures. Same single cursor.columns() call and output as 1.x, plus
    ``is_measure`` and the measure's comment, without the other tables' rows that
    ``rows_of_table`` drops.
    """
    try:
        from databricks.sqlalchemy.dialect import (
            DatabricksDate,
            DatabricksDecimal,
            DatabricksDialect,
            DatabricksTimestamp,
        )
    except ImportError:
        return

    type_map = {
        "boolean": types.Boolean,
        "smallint": types.SmallInteger,
        "int": types.Integer,
        "bigint": types.BigInteger,
        "float": types.Float,
        "double": types.Float,
        "string": types.String,
        "varchar": types.String,
        "char": types.String,
        "binary": types.String,
        "array": types.String,
        "map": types.String,
        "struct": types.String,
        "uniontype": types.String,
        "decimal": DatabricksDecimal,
        "timestamp": DatabricksTimestamp,
        "date": DatabricksDate,
    }

    def get_columns(
        self: Any,
        connection: Any,
        table_name: str,
        schema: str | None = None,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        schema = schema or self.schema
        with self.get_connection_cursor(connection) as cur:
            rows = cur.columns(
                catalog_name=self.catalog,
                schema_name=schema,
                table_name=table_name,
            ).fetchall()
        columns = []
        for row in rows_of_table(rows, self.catalog, schema, table_name):
            column = {
                "name": row.COLUMN_NAME,
                "type": type_map[re.split(r"\W", row.TYPE_NAME, maxsplit=1)[0].lower()],
                "nullable": bool(row.NULLABLE),
                "default": row.COLUMN_DEF,
                "autoincrement": row.IS_AUTO_INCREMENT != "NO",
            }
            if row.TYPE_NAME.endswith(" measure"):
                column.update(is_measure=True, comment=row.REMARKS or None)
            columns.append(column)
        return columns

    DatabricksDialect.get_columns = get_columns


# (server_hostname, http_path) whose runtime refused enable_metric_view_metadata
METRIC_VIEW_METADATA_UNSUPPORTED: set[tuple[Any, Any]] = set()


def connect_with_metric_view_metadata(
    dialect: Any, conn_rec: Any, cargs: Any, cparams: dict[str, Any]
) -> Any:
    """
    enable_metric_view_metadata is a session conf, and a runtime that does not
    know it refuses the whole session (CONFIG_NOT_AVAILABLE). Connect without it
    there (its metric views then read as plain views, as before) and skip it for
    that warehouse from then on.
    """
    if not cparams.get("enable_metric_view_metadata"):
        return None
    server = (cparams.get("server_hostname"), cparams.get("http_path"))
    if server not in METRIC_VIEW_METADATA_UNSUPPORTED:
        try:
            return dialect.dbapi.connect(*cargs, **cparams)
        except dialect.dbapi.Error as ex:
            if "metricview" not in str(ex):
                raise
            METRIC_VIEW_METADATA_UNSUPPORTED.add(server)
    del cparams["enable_metric_view_metadata"]
    # the connector writes the conf into the caller's session_configuration
    # (connect_args from the database's extra), so drop it there too
    if session_configuration := cparams.get("session_configuration"):
        session_configuration.pop(
            "spark.sql.thriftserver.metadata.metricview.enabled", None
        )
    return None


class DatabricksBaseSchema(Schema):
    """
    Fields that are required for both Databricks drivers that uses a
    dynamic form.
    """

    access_token = fields.Str(required=True)
    host = fields.Str(required=True)
    port = fields.Integer(
        required=True,
        metadata={"description": __("Database port")},
        validate=Range(min=0, max=2**16, max_inclusive=False),
    )
    encryption = fields.Boolean(
        required=False,
        metadata={"description": __("Use an encrypted connection to the database")},
    )


class DatabricksBaseParametersType(TypedDict):
    """
    The parameters are all the keys that do not exist on the Database model.
    These are used to build the sqlalchemy uri.
    """

    access_token: str
    host: str
    port: int
    encryption: bool


class DatabricksNativeSchema(DatabricksBaseSchema):
    """
    Additional fields required only for the DatabricksNativeEngineSpec.
    """

    database = fields.Str(required=True)


class DatabricksNativePropertiesSchema(DatabricksNativeSchema):
    """
    Properties required only for the DatabricksNativeEngineSpec.
    """

    http_path = fields.Str(required=True)


class DatabricksNativeParametersType(DatabricksBaseParametersType):
    """
    Additional parameters required only for the DatabricksNativeEngineSpec.
    """

    database: str


class DatabricksNativePropertiesType(TypedDict):
    """
    All properties that need to be available to the DatabricksNativeEngineSpec
    in order tocreate a connection if the dynamic form is used.
    """

    parameters: DatabricksNativeParametersType
    extra: str


class DatabricksPythonConnectorSchema(DatabricksBaseSchema):
    """
    Additional fields required only for the DatabricksPythonConnectorEngineSpec.
    """

    http_path_field = fields.Str(required=True)
    default_catalog = fields.Str(required=True)
    default_schema = fields.Str(required=True)


class DatabricksPythonConnectorParametersType(DatabricksBaseParametersType):
    """
    Additional parameters required only for the DatabricksPythonConnectorEngineSpec.
    """

    http_path_field: str
    default_catalog: str
    default_schema: str


class DatabricksPythonConnectorPropertiesType(TypedDict):
    """
    All properties that need to be available to the DatabricksPythonConnectorEngineSpec
    in order to create a connection if the dynamic form is used.
    """

    parameters: DatabricksPythonConnectorParametersType
    extra: str


time_grain_expressions: dict[str | None, str] = {
    None: "{col}",
    TimeGrain.SECOND: "date_trunc('second', {col})",
    TimeGrain.MINUTE: "date_trunc('minute', {col})",
    TimeGrain.HOUR: "date_trunc('hour', {col})",
    TimeGrain.DAY: "date_trunc('day', {col})",
    TimeGrain.WEEK: "date_trunc('week', {col})",
    TimeGrain.MONTH: "date_trunc('month', {col})",
    TimeGrain.QUARTER: "date_trunc('quarter', {col})",
    TimeGrain.YEAR: "date_trunc('year', {col})",
    TimeGrain.WEEK_ENDING_SATURDAY: (
        "date_trunc('week', {col} + interval '1 day') + interval '5 days'"
    ),
    TimeGrain.WEEK_STARTING_SUNDAY: (
        "date_trunc('week', {col} + interval '1 day') - interval '1 day'"
    ),
}


class DatabricksHiveEngineSpec(HiveEngineSpec):
    """Databricks engine spec using Hive connector for Interactive Clusters."""

    engine_name = "Databricks Interactive Cluster"

    engine = "databricks"
    drivers = {"pyhive": "Hive driver for Interactive Cluster"}
    default_driver = "pyhive"

    # Note: Primary metadata is in DatabricksPythonConnectorEngineSpec which
    # consolidates all Databricks connection methods. This spec exists for
    # backwards compatibility with Interactive Cluster connections.

    _show_functions_column = "function"

    _time_grain_expressions = time_grain_expressions


class DatabricksBaseEngineSpec(BaseEngineSpec):
    _time_grain_expressions = time_grain_expressions

    @classmethod
    def convert_dttm(
        cls, target_type: str, dttm: datetime, db_extra: dict[str, Any] | None = None
    ) -> str | None:
        return HiveEngineSpec.convert_dttm(target_type, dttm, db_extra=db_extra)

    @classmethod
    def epoch_to_dttm(cls) -> str:
        return HiveEngineSpec.epoch_to_dttm()


class DatabricksODBCEngineSpec(DatabricksBaseEngineSpec):
    """Databricks engine spec using ODBC driver for SQL Endpoints."""

    engine_name = "Databricks SQL Endpoint"

    engine = "databricks"
    drivers = {"pyodbc": "ODBC driver for SQL endpoint"}
    default_driver = "pyodbc"

    # Note: Primary metadata is in DatabricksPythonConnectorEngineSpec which
    # consolidates all Databricks connection methods. This spec exists for
    # backwards compatibility with ODBC connections to SQL Endpoints.


class OAuthM2MCredentials:
    """
    A databricks-sql-connector ``credentials_provider`` for a service principal's
    OAuth client-credentials (M2M) secret. The access token is fetched from the
    workspace and refreshed a minute before it expires, so a dashboard keeps
    working across token rotation.
    """

    def __init__(
        self, host: str, client_id: str, client_secret: str, user_agent: str
    ) -> None:
        self._host = host
        self._client_id = client_id
        self._client_secret = client_secret
        self._user_agent = user_agent
        self._lock = threading.Lock()
        self._token = ""
        self._expires_at = 0.0

    def auth_type(self) -> str:
        return "oauth-m2m"

    def __call__(self, *args: Any, **kwargs: Any) -> Callable[[], dict[str, str]]:
        return self._headers

    def _headers(self) -> dict[str, str]:
        with self._lock:
            if time.monotonic() >= self._expires_at:
                response = requests.post(
                    f"https://{self._host}/oidc/v1/token",
                    data={"grant_type": "client_credentials", "scope": "sql"},
                    auth=(self._client_id, self._client_secret),
                    headers={"User-Agent": self._user_agent},
                    timeout=30,
                )
                response.raise_for_status()
                payload = response.json()
                self._token = payload["access_token"]
                self._expires_at = (
                    time.monotonic() + int(payload.get("expires_in", 3600)) - 60
                )
            return {"Authorization": f"Bearer {self._token}"}


# The client secret is only ever sent to a Databricks workspace's token endpoint.
DATABRICKS_WORKSPACE_HOST = re.compile(
    r"(?:[a-z0-9-]+\.)+(?:cloud\.databricks\.com|azuredatabricks\.net"
    r"|gcp\.databricks\.com)"
)


# Superset builds an engine per query; share one provider (and its token) per
# service principal instead of minting a token for every query.
@lru_cache(maxsize=128)
def oauth_m2m_credentials(
    host: str, client_id: str, client_secret: str, user_agent: str
) -> OAuthM2MCredentials:
    return OAuthM2MCredentials(host, client_id, client_secret, user_agent)


def partner_user_agent() -> str:
    """
    The partner User-Agent Databricks attributes PlaidCloud's calls by.
    """
    version = app.config.get("VERSION_STRING") or "dev"
    return f"{DATABRICKS_PARTNER_ATTRIBUTION}/{version}"


class DatabricksDynamicBaseEngineSpec(BasicParametersMixin, DatabricksBaseEngineSpec):
    default_driver = ""
    encryption_parameters = {"ssl": "1"}
    # "$.*" keeps masking anything else stored here; the M2M secret is named so
    # imports ask for it by label.
    encrypted_extra_sensitive_fields = {
        "$.*": "Encrypted Extra",
        "$.auth_params.client_secret": "Client Secret",
    }
    required_parameters = {"access_token", "host", "port"}
    context_key_mapping = {
        "access_token": "password",
        "host": "hostname",
        "port": "port",
    }

    @staticmethod
    def update_params_from_encrypted_extra(
        database: Database, params: dict[str, Any]
    ) -> None:
        """
        ``{"auth_method": "oauth-m2m", "auth_params": {"client_id", "client_secret"}}``
        authenticates as a service principal with a refreshing OAuth token; any
        other encrypted extra keeps the stock behaviour (merged into the engine
        parameters).
        """
        if not database.encrypted_extra:
            return
        encrypted_extra = json.loads(database.encrypted_extra)
        if encrypted_extra.get("auth_method") != "oauth-m2m":
            BaseEngineSpec.update_params_from_encrypted_extra(database, params)
            return
        auth_params = encrypted_extra["auth_params"]
        host = (database.url_object.host or "").lower()
        if not DATABRICKS_WORKSPACE_HOST.fullmatch(host):
            raise ValueError(
                f"OAuth M2M credentials are only sent to a Databricks workspace "
                f"host, not {host!r}"
            )
        params.setdefault("connect_args", {})["credentials_provider"] = (
            oauth_m2m_credentials(
                host,
                auth_params["client_id"],
                auth_params["client_secret"],
                partner_user_agent(),
            )
        )

    @classmethod
    def impersonate_user(
        cls,
        database: Database,
        username: str | None,
        user_token: str | None,
        url: URL,
        engine_kwargs: dict[str, Any],
    ) -> tuple[URL, dict[str, Any]]:
        """
        On a warehouse attached by sign-in, connect as the viewer with their own
        OAuth access token.
        """
        if not is_signed_in_lakehouse(database):
            return super().impersonate_user(
                database, username, user_token, url, engine_kwargs
            )
        # pylint: disable=import-outside-toplevel
        from superset import security_manager

        token = security_manager.warehouse_viewer_token(database)
        connect_args = engine_kwargs.setdefault("connect_args", {})
        connect_args.pop("credentials_provider", None)
        connect_args["access_token"] = token["access_token"]
        return url.set(username="token", password=None), engine_kwargs

    @staticmethod
    def get_extra_params(
        database: Database, source: QuerySource | None = None
    ) -> dict[str, Any]:
        """
        Identify PlaidCloud as the partner in the user agent of every connection.
        Trim whitespace from connect_args to avoid databricks driver errors
        """
        extra: dict[str, Any] = BaseEngineSpec.get_extra_params(database, source)
        engine_params: dict[str, Any] = extra.setdefault("engine_params", {})
        connect_args: dict[str, Any] = engine_params.setdefault("connect_args", {})

        user_agent = partner_user_agent()
        connect_args["http_headers"] = [
            *(
                (name, value)
                for name, value in connect_args.get("http_headers", [])
                if name.lower() != "user-agent"
            ),
            ("User-Agent", user_agent),
        ]
        # databricks-sql-connector 4.x reads `user_agent_entry`; `_user_agent_entry`
        # is deprecated.
        connect_args.pop("_user_agent_entry", None)
        connect_args["user_agent_entry"] = user_agent
        # cursor.columns() then types a metric view's measure "<type> measure"
        # (monkeypatch_dialect_measure_columns), at no extra round trip.
        connect_args["enable_metric_view_metadata"] = True

        # trim whitespace from http_path to avoid databricks errors on connecting
        if http_path := connect_args.get("http_path"):
            connect_args["http_path"] = http_path.strip()

        return extra

    @classmethod
    def get_table_names(
        cls,
        database: Database,
        inspector: Inspector,
        schema: str | None,
    ) -> set[str]:
        return super().get_table_names(
            database, inspector, schema
        ) - cls.get_view_names(database, inspector, schema)

    @classmethod
    def get_columns(
        cls,
        inspector: Inspector,
        table: Table,
        options: dict[str, Any] | None = None,
    ) -> list[ResultSetColumnType]:
        """
        A metric view's measure only evaluates inside MEASURE(): it carries the
        metric datasets add in place of a column (fetch_metadata), and SQL Lab
        previews it with MEASURE() (select_star).
        """
        columns = super().get_columns(inspector, table, options)
        for column in columns:
            if column.pop("is_measure", False):  # type: ignore[typeddict-item]
                name = column["column_name"]
                column["metric"] = {
                    "metric_name": name,
                    "expression": f"MEASURE({quote(name)})",
                    "description": column.get("comment"),
                }
        return columns

    @classmethod
    def select_star(  # pylint: disable=too-many-arguments
        cls,
        database: Database,
        table: Table,
        dialect: Dialect,
        limit: int = 100,
        show_cols: bool = False,
        indent: bool = True,
        latest_partition: bool = True,
        cols: list[ResultSetColumnType] | None = None,
    ) -> str:
        """
        A metric view rejects SELECT *: preview its dimensions and MEASURE()s,
        read from the columns the caller (or, like base, this call) fetched.
        """
        if not cls.supports_cross_catalog_queries:
            table = Table(table.table, table.schema, None)
        if (show_cols or latest_partition) and not cols:
            cols = database.get_columns(table)
        if not any("metric" in col for col in cols or []):
            return super().select_star(
                database,
                table,
                dialect,
                limit,
                show_cols,
                indent,
                latest_partition,
                cols,
            )
        fields = ", ".join(
            f"{col['metric']['expression']} AS {quote(col['column_name'])}"
            if "metric" in col
            else quote(col["column_name"])
            for col in cols  # type: ignore[union-attr]
        )
        sql = (
            f"SELECT {fields} FROM {cls.quote_table(table, dialect)} "  # noqa: S608
            f"GROUP BY ALL LIMIT {limit}"
        )
        return SQLScript(sql, engine=cls.engine).format() if indent else sql

    @classmethod
    def extract_errors(
        cls,
        ex: Exception,
        context: dict[str, Any] | None = None,
        database_name: str | None = None,
    ) -> list[SupersetError]:
        raw_message = cls._extract_error_message(ex)

        context = context or {}

        # access_token isn't currently parseable from the
        # databricks error response, but adding it in here
        # for reference if their error message changes

        for key, value in cls.context_key_mapping.items():
            context[key] = context.get(value)

        db_engine_custom_errors = cls.get_database_custom_errors(database_name)
        if not isinstance(db_engine_custom_errors, dict):
            db_engine_custom_errors = {}

        for regex, (message, error_type, extra) in [
            *db_engine_custom_errors.items(),
            *cls.custom_errors.items(),
        ]:
            match = regex.search(raw_message)
            if match:
                params = {**context, **match.groupdict()}
                extra["engine_name"] = cls.engine_name
                return [
                    SupersetError(
                        error_type=error_type,
                        message=message % params,
                        level=ErrorLevel.ERROR,
                        extra=extra,
                    )
                ]

        return [
            SupersetError(
                error_type=SupersetErrorType.GENERIC_DB_ENGINE_ERROR,
                message=cls._extract_error_message(ex),
                level=ErrorLevel.ERROR,
                extra={"engine_name": cls.engine_name},
            )
        ]

    @classmethod
    def validate_parameters(  # type: ignore
        cls,
        properties: Union[
            DatabricksNativePropertiesType,
            DatabricksPythonConnectorPropertiesType,
        ],
    ) -> list[SupersetError]:
        errors: list[SupersetError] = []
        if extra := json.loads(properties.get("extra")):  # type: ignore
            engine_params = extra.get("engine_params", {})
            connect_args = engine_params.get("connect_args", {})
        parameters = {
            **properties,
            **properties.get("parameters", {}),
        }
        if connect_args.get("http_path"):
            parameters["http_path"] = connect_args.get("http_path")

        present = {key for key in parameters if parameters.get(key, ())}

        if missing := sorted(cls.required_parameters - present):
            errors.append(
                SupersetError(
                    message=f"One or more parameters are missing: {', '.join(missing)}",
                    error_type=SupersetErrorType.CONNECTION_MISSING_PARAMETERS_ERROR,
                    level=ErrorLevel.WARNING,
                    extra={"missing": missing},
                ),
            )

        host = parameters.get("host", None)
        if not host:
            return errors

        if not is_hostname_valid(host):  # type: ignore
            errors.append(
                SupersetError(
                    message="The hostname provided can't be resolved.",
                    error_type=SupersetErrorType.CONNECTION_INVALID_HOSTNAME_ERROR,
                    level=ErrorLevel.ERROR,
                    extra={"invalid": ["host"]},
                ),
            )
            return errors

        port = parameters.get("port", None)
        if not port:
            return errors
        try:
            port = int(port)  # type: ignore
        except (ValueError, TypeError):
            errors.append(
                SupersetError(
                    message="Port must be a valid integer.",
                    error_type=SupersetErrorType.CONNECTION_INVALID_PORT_ERROR,
                    level=ErrorLevel.ERROR,
                    extra={"invalid": ["port"]},
                ),
            )
        if not (isinstance(port, int) and 0 <= port < 2**16):
            errors.append(
                SupersetError(
                    message=(
                        "The port must be an integer between 0 and 65535 (inclusive)."
                    ),
                    error_type=SupersetErrorType.CONNECTION_INVALID_PORT_ERROR,
                    level=ErrorLevel.ERROR,
                    extra={"invalid": ["port"]},
                ),
            )
        elif not is_port_open(host, port):  # type: ignore
            errors.append(
                SupersetError(
                    message="The port is closed.",
                    error_type=SupersetErrorType.CONNECTION_PORT_CLOSED_ERROR,
                    level=ErrorLevel.ERROR,
                    extra={"invalid": ["port"]},
                ),
            )
        return errors


class DatabricksNativeEngineSpec(DatabricksDynamicBaseEngineSpec):
    """Legacy Databricks connector using databricks-dbapi."""

    engine = "databricks"
    engine_name = "Databricks (legacy)"
    drivers = {"connector": "Native all-purpose driver"}
    default_driver = "connector"

    parameters_schema = DatabricksNativeSchema()
    properties_schema = DatabricksNativePropertiesSchema()

    sqlalchemy_uri_placeholder = (
        "databricks+connector://token:{access_token}@{host}:{port}/{database_name}"
    )

    # Note: Primary metadata is in DatabricksPythonConnectorEngineSpec which
    # consolidates all Databricks connection methods. This spec exists for
    # backwards compatibility with legacy databricks-dbapi connections.
    context_key_mapping = {
        **DatabricksDynamicBaseEngineSpec.context_key_mapping,
        "database": "database",
        "username": "username",
    }
    required_parameters = DatabricksDynamicBaseEngineSpec.required_parameters | {
        "database",
        "extra",
    }

    supports_dynamic_schema = True
    supports_catalog = True
    supports_dynamic_catalog = True
    supports_cross_catalog_queries = True

    @classmethod
    def build_sqlalchemy_uri(  # type: ignore
        cls, parameters: DatabricksNativeParametersType, *_
    ) -> str:
        query = {}
        if parameters.get("encryption"):
            if not cls.encryption_parameters:
                raise Exception(  # pylint: disable=broad-exception-raised
                    "Unable to build a URL with encryption enabled"
                )
            query.update(cls.encryption_parameters)

        return str(
            URL.create(
                f"{cls.engine}+{cls.default_driver}".rstrip("+"),
                username="token",
                password=parameters.get("access_token"),
                host=parameters["host"],
                port=parameters["port"],
                database=parameters["database"],
                query=query,
            )
        )

    @classmethod
    def get_parameters_from_uri(  # type: ignore
        cls, uri: str, *_, **__
    ) -> DatabricksNativeParametersType:
        url = make_url_safe(uri)
        encryption = all(
            item in url.query.items() for item in cls.encryption_parameters.items()
        )
        return {
            "access_token": url.password,
            "host": url.host,
            "port": url.port,
            "database": url.database,
            "encryption": encryption,
        }

    @classmethod
    def parameters_json_schema(cls) -> Any:
        """
        Return configuration parameters as OpenAPI.
        """
        if not cls.properties_schema:
            return None

        spec = APISpec(
            title="Database Parameters",
            version="1.0.0",
            openapi_version="3.0.2",
            plugins=[MarshmallowPlugin()],
        )
        spec.components.schema(cls.__name__, schema=cls.properties_schema)
        return spec.to_dict()["components"]["schemas"][cls.__name__]

    @classmethod
    def get_default_catalog(cls, database: Database) -> str:
        """
        Return the default catalog.

        It's optionally specified in `connect_args.catalog`. If not:

        The default behavior for Databricks is confusing. When Unity Catalog is not
        enabled we have (the DB engine spec hasn't been tested with it enabled):

            > SHOW CATALOGS;
            spark_catalog
            > SELECT current_catalog();
            hive_metastore

        To handle permissions correctly we use the result of `SHOW CATALOGS` when a
        single catalog is returned.
        """
        connect_args = cls.get_extra_params(database)["engine_params"]["connect_args"]
        if default_catalog := connect_args.get("catalog"):
            return default_catalog

        with database.get_sqla_engine() as engine:
            catalogs = {catalog for (catalog,) in engine.execute("SHOW CATALOGS")}
            if len(catalogs) == 1:
                return catalogs.pop()

            return engine.execute("SELECT current_catalog()").scalar()

    @classmethod
    def get_prequeries(
        cls,
        database: Database,
        catalog: str | None = None,
        schema: str | None = None,
    ) -> list[str]:
        prequeries = []
        if catalog:
            catalog = f"`{catalog}`" if not catalog.startswith("`") else catalog
            prequeries.append(f"USE CATALOG {catalog}")
        if schema:
            schema = f"`{schema}`" if not schema.startswith("`") else schema
            prequeries.append(f"USE SCHEMA {schema}")
        return prequeries

    @classmethod
    def get_catalog_names(
        cls,
        database: Database,
        inspector: Inspector,
    ) -> set[str]:
        return {catalog for (catalog,) in inspector.bind.execute("SHOW CATALOGS")}


class DatabricksPythonConnectorEngineSpec(DatabricksDynamicBaseEngineSpec):
    engine = "databricks"
    engine_name = "Databricks"
    default_driver = "databricks-sql-python"
    drivers = {"databricks-sql-python": "Databricks SQL Python"}

    parameters_schema = DatabricksPythonConnectorSchema()

    sqlalchemy_uri_placeholder = (
        "databricks://token:{access_token}@{host}:{port}?http_path={http_path}"
        "&catalog={default_catalog}&schema={default_schema}"
    )

    metadata = {
        "description": (
            "Databricks is a unified analytics platform built on Apache "
            "Spark, providing data engineering, data science, and machine "
            "learning capabilities in the cloud. Use the Python Connector "
            "for SQL warehouses and clusters."
        ),
        "logo": "databricks.png",
        "homepage_url": "https://www.databricks.com/",
        "categories": [
            DatabaseCategory.CLOUD_DATA_WAREHOUSES,
            DatabaseCategory.ANALYTICAL_DATABASES,
            DatabaseCategory.HOSTED_OPEN_SOURCE,
        ],
        "pypi_packages": ["apache-superset[databricks]"],
        "install_instructions": "pip install apache-superset[databricks]",
        "connection_string": (
            "databricks://token:{access_token}@{host}:{port}"
            "?http_path={http_path}&catalog={catalog}&schema={schema}"
        ),
        "parameters": {
            "access_token": "Personal access token from Settings > User Settings",
            "host": "Server hostname from cluster JDBC/ODBC settings",
            "port": "Port (default 443)",
            "http_path": "HTTP path from cluster JDBC/ODBC settings",
        },
        "drivers": [
            {
                "name": "Databricks Python Connector (Recommended)",
                "pypi_package": "databricks-sql-connector",
                "connection_string": (
                    "databricks://token:{access_token}@{host}:{port}"
                    "?http_path={http_path}&catalog={catalog}&schema={schema}"
                ),
                "is_recommended": True,
                "notes": (
                    "Official Databricks connector. Best for SQL warehouses "
                    "and clusters."
                ),
            },
            {
                "name": "Hive Connector (Interactive Clusters)",
                "pypi_package": "databricks-dbapi[sqlalchemy]",
                "connection_string": (
                    "databricks+pyhive://token:{access_token}@{host}:{port}/{database}"
                ),
                "is_recommended": False,
                "notes": (
                    "For Interactive Clusters. Requires http_path in engine parameters."
                ),
            },
            {
                "name": "ODBC (SQL Endpoints)",
                "pypi_package": "pyodbc",
                "connection_string": (
                    "databricks+pyodbc://token:{access_token}@{host}:{port}/{database}"
                ),
                "is_recommended": False,
                "notes": "Requires ODBC driver. For serverless SQL warehouses.",
            },
            {
                "name": "databricks-dbapi (Legacy)",
                "pypi_package": "databricks-dbapi[sqlalchemy]",
                "connection_string": (
                    "databricks+connector://token:{access_token}@{host}:{port}/{database}"
                ),
                "is_recommended": False,
                "notes": "Legacy connector. Use Python Connector for new deployments.",
            },
        ],
    }

    context_key_mapping = {
        **DatabricksDynamicBaseEngineSpec.context_key_mapping,
        "default_catalog": "catalog",
        "default_schema": "schema",
        "http_path_field": "http_path",
    }

    required_parameters = DatabricksDynamicBaseEngineSpec.required_parameters | {
        "default_catalog",
        "default_schema",
        "http_path_field",
    }

    supports_dynamic_schema = supports_catalog = supports_dynamic_catalog = True

    @classmethod
    def build_sqlalchemy_uri(  # type: ignore
        cls, parameters: DatabricksPythonConnectorParametersType, *_
    ) -> str:
        query = {}
        if http_path := parameters.get("http_path_field"):
            query["http_path"] = http_path
        if catalog := parameters.get("default_catalog"):
            query["catalog"] = catalog
        if schema := parameters.get("default_schema"):
            query["schema"] = schema
        if parameters.get("encryption"):
            query.update(cls.encryption_parameters)

        return str(
            URL.create(
                cls.engine,
                username="token",
                password=parameters.get("access_token"),
                host=parameters["host"],
                port=parameters["port"],
                query=query,
            )
        )

    @classmethod
    def get_parameters_from_uri(  # type: ignore
        cls, uri: str, *_: Any, **__: Any
    ) -> DatabricksPythonConnectorParametersType:
        url = make_url_safe(uri)
        query = {
            key: value
            for (key, value) in url.query.items()
            if (key, value) not in cls.encryption_parameters.items()
        }
        encryption = all(
            item in url.query.items() for item in cls.encryption_parameters.items()
        )
        return {
            "access_token": url.password,
            "host": url.host,
            "port": url.port,
            "http_path_field": query["http_path"],
            "default_catalog": query["catalog"],
            "default_schema": query["schema"],
            "encryption": encryption,
        }

    @classmethod
    def get_default_catalog(
        cls,
        database: Database,
    ) -> str | None:
        return database.url_object.query.get("catalog")

    @classmethod
    def get_catalog_names(
        cls,
        database: Database,
        inspector: Inspector,
    ) -> set[str]:
        return {catalog for (catalog,) in inspector.bind.execute("SHOW CATALOGS")}

    @classmethod
    def adjust_engine_params(
        cls,
        uri: URL,
        connect_args: dict[str, Any],
        catalog: str | None = None,
        schema: str | None = None,
    ) -> tuple[URL, dict[str, Any]]:
        if catalog:
            uri = uri.update_query_dict({"catalog": catalog})

        if schema:
            uri = uri.update_query_dict({"schema": schema})

        return uri, connect_args


# TODO: remove once we've upgraded to SQLAlchemy>=2.0 and databricks-sql-python>=3.x
monkeypatch_dialect()
monkeypatch_dialect_identifier_quoting()
monkeypatch_dialect_measure_columns()
# after the dialect's own do_connect listener (imported above), which edits cparams
event.listen(Engine, "do_connect", connect_with_metric_view_metadata)
