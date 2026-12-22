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

import logging
from typing import Any

import pytest
from pytest_mock import MockerFixture
from sqlalchemy.orm.session import Session

THEME_UUID = "11111111-2222-3333-4444-555555555555"


def _config() -> dict[str, Any]:
    return {
        "uuid": THEME_UUID,
        "theme_name": "Brand",
        "json_data": {"token": {"colorPrimary": "#d81b60"}},
        "version": "1.0.0",
    }


@pytest.fixture
def theme_session(session: Session) -> Session:
    from superset.models.core import Theme

    Theme.metadata.create_all(session.get_bind())  # pylint: disable=no-member
    return session


def _set_can_write(mocker: MockerFixture, can_write: bool) -> None:
    from superset import security_manager

    mocker.patch.object(security_manager, "can_access", return_value=can_write)


def test_nonadmin_reuses_existing_theme(
    mocker: MockerFixture, theme_session: Session
) -> None:
    from superset.commands.theme.import_themes import import_theme
    from superset.models.core import Theme

    existing = Theme(uuid=THEME_UUID, theme_name="Original", json_data="{}")
    theme_session.add(existing)
    theme_session.flush()
    _set_can_write(mocker, False)

    result = import_theme(_config(), overwrite=True)

    assert result is existing
    assert result.theme_name == "Original"


def test_nonadmin_missing_theme_is_skipped_with_warning(
    mocker: MockerFixture,
    theme_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from superset.commands.theme.import_themes import import_theme
    from superset.models.core import Theme

    _set_can_write(mocker, False)

    with caplog.at_level(logging.WARNING):
        result = import_theme(_config())

    assert result is None
    assert THEME_UUID in caplog.text
    assert theme_session.query(Theme).count() == 0


def test_admin_creates_missing_theme(
    mocker: MockerFixture, theme_session: Session
) -> None:
    from superset.commands.theme.import_themes import import_theme
    from superset.models.core import Theme

    _set_can_write(mocker, True)

    result = import_theme(_config())

    assert result is not None
    assert str(result.uuid) == THEME_UUID
    assert theme_session.query(Theme).count() == 1
