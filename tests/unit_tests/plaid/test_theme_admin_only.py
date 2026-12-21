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

from types import SimpleNamespace

import pytest

from plaid.security import PlaidSecurityManager
from superset.security import SupersetSecurityManager


def pvm(permission: str, view: str) -> SimpleNamespace:
    return SimpleNamespace(
        permission=SimpleNamespace(name=permission),
        view_menu=SimpleNamespace(name=view),
    )


def is_admin_only(
    manager: type[SupersetSecurityManager], permission: str, view: str
) -> bool:
    return object.__new__(manager)._is_admin_only(pvm(permission, view))


@pytest.mark.parametrize("permission", ["can_write", "can_export"])
def test_theme_write_and_export_are_admin_only(permission: str) -> None:
    assert is_admin_only(PlaidSecurityManager, permission, "Theme")


@pytest.mark.parametrize("permission", ["can_read", "can_list", "can_show"])
def test_theme_read_is_not_admin_only(permission: str) -> None:
    assert not is_admin_only(PlaidSecurityManager, permission, "Theme")


def test_database_write_stays_admin_only() -> None:
    assert is_admin_only(PlaidSecurityManager, "can_write", "Database")


def test_upstream_theme_write_is_not_admin_only() -> None:
    assert not is_admin_only(SupersetSecurityManager, "can_write", "Theme")
