"""Fixtures compartidas por todos los tests de CodeSeal."""

from __future__ import annotations

import pytest

from database.database import init_db


@pytest.fixture
def db_path(tmp_path):
    """Base de datos SQLite temporal e inicializada.

    Cada test recibe una base de datos nueva y vacía, de modo que los tests son
    reproducibles y nunca tocan database/database.db.
    """
    path = tmp_path / "tests-db" / "codeseal.db"
    init_db(path)
    return path