"""Pruebas adicionales de las operaciones SQLite de CodeSeal."""

from __future__ import annotations
from contextlib import closing

import sqlite3

import pytest

from database.database import (
    create_user,
    find_releases,
    get_connection,
    get_release_by_id,
    get_user_by_id,
    get_user_by_username,
    init_db,
    save_release,
)


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "database-tests" / "codeseal.db"
    init_db(path)
    return path


def make_user(db_path, username="author_one"):
    return create_user(
        username=username,
        password_hash="test-password-hash",
        public_key=b"P" * 32,
        encrypted_private_key=b"encrypted-private-key",
        private_key_salt=b"S" * 16,
        private_key_nonce=b"N" * 12,
        kdf_parameters={"algorithm": "Argon2id"},
        db_path=db_path,
    )


def make_release(db_path, author_id, program="Demo", version="1.0", sha="a" * 64):
    return save_release(
        author_id=author_id,
        program_name=program,
        version=version,
        filename="demo.exe",
        sha256=sha,
        manifest=b"test-manifest",
        signature=b"test-signature",
        db_path=db_path,
    )


def test_init_db_is_idempotent_and_creates_parent_directories(tmp_path):
    path = tmp_path / "nested" / "folder" / "db.sqlite"

    init_db(path)
    init_db(path)

    assert path.is_file()
    with closing(get_connection(path)) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert {"users", "releases"}.issubset(tables)


def test_get_connection_enables_foreign_keys_and_busy_timeout(db_path):
    with closing(get_connection(db_path)) as connection:
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_user_lookup_by_username_is_case_insensitive(db_path):
    user_id = make_user(db_path, "Developer_One")

    by_original = get_user_by_username("Developer_One", db_path)
    by_different_case = get_user_by_username("DEVELOPER_ONE", db_path)

    assert by_original["id"] == user_id
    assert by_different_case["id"] == user_id
    assert get_user_by_id(user_id, db_path)["username"] == "Developer_One"
    assert get_user_by_id(999, db_path) is None
    assert get_user_by_username("unknown", db_path) is None


def test_create_user_rejects_duplicate_username_case_insensitively(db_path):
    make_user(db_path, "Author")

    with pytest.raises(ValueError, match="registrado"):
        make_user(db_path, "AUTHOR")


@pytest.mark.parametrize(
    "field,value",
    [
        ("public_key", b"P" * 31),
        ("private_key_salt", b"S" * 15),
        ("private_key_nonce", b"N" * 11),
        ("encrypted_private_key", b""),
    ],
)
def test_create_user_rejects_invalid_key_material(db_path, field, value):
    values = {
        "username": "author_one",
        "password_hash": "test-password-hash",
        "public_key": b"P" * 32,
        "encrypted_private_key": b"encrypted-private-key",
        "private_key_salt": b"S" * 16,
        "private_key_nonce": b"N" * 12,
        "kdf_parameters": {"algorithm": "Argon2id"},
        "db_path": db_path,
    }
    values[field] = value

    with pytest.raises((TypeError, ValueError)):
        create_user(**values)


def test_create_user_rejects_non_dictionary_kdf_parameters(db_path):
    with pytest.raises(TypeError):
        create_user(
            "author_one", "hash", b"P" * 32, b"cipher", b"S" * 16,
            b"N" * 12, "not-a-dict", db_path,
        )


def test_release_lookup_and_search_filters(db_path):
    author_one = make_user(db_path, "author_one")
    author_two = make_user(db_path, "author_two")
    release_a = make_release(db_path, author_one, "CodeSeal", "1.0", "a" * 64)
    release_b = make_release(db_path, author_one, "CodeSeal", "2.0", "b" * 64)
    make_release(db_path, author_two, "OtherApp", "1.0", "c" * 64)

    assert get_release_by_id(release_a, db_path)["id"] == release_a
    assert get_release_by_id(999, db_path) is None
    assert len(find_releases(db_path=db_path)) == 3
    assert [r["id"] for r in find_releases(program_name="codeseal", db_path=db_path)] == [
        release_b, release_a
    ]
    version_one_ids = {
        r["id"] for r in find_releases(version="1.0", db_path=db_path)
    }
    other_app_ids = {
        r["id"] for r in find_releases(program_name="OtherApp", db_path=db_path)
    }
    assert version_one_ids == {release_a, *other_app_ids}
    assert [r["id"] for r in find_releases(author_id=author_one, db_path=db_path)] == [
        release_b, release_a
    ]
    assert find_releases(program_name="missing", db_path=db_path) == []


def test_ultima_version_is_computed_and_latest_id_wins_same_timestamp(db_path):
    author_id = make_user(db_path)
    old_id = make_release(db_path, author_id, "Demo", "1.0")
    new_id = make_release(db_path, author_id, "demo", "2.0", "b" * 64)

    old_release = get_release_by_id(old_id, db_path)
    new_release = get_release_by_id(new_id, db_path)

    assert old_release["ultima_version"] == 0
    assert new_release["ultima_version"] == 1
    assert "ultima_version" not in old_release["manifest"].decode("utf-8")


def test_save_release_rejects_duplicate_author_program_version(db_path):
    author_id = make_user(db_path)
    make_release(db_path, author_id, "Demo", "1.0")

    with pytest.raises(ValueError, match="esa versión"):
        make_release(db_path, author_id, "Demo", "1.0", "b" * 64)


def test_save_release_rejects_missing_author_through_foreign_key(db_path):
    with pytest.raises(ValueError, match="autor indicado no existe"):
        make_release(db_path, 999, "Demo", "1.0")


def test_save_release_validates_sha256_and_required_fields(db_path):
    author_id = make_user(db_path)

    with pytest.raises(ValueError):
        save_release(author_id, "Demo", "1.0", "demo.exe", "bad-hash", b"m", b"s", db_path)
    with pytest.raises(ValueError):
        save_release(author_id, "  ", "1.0", "demo.exe", "a" * 64, b"m", b"s", db_path)
    with pytest.raises(TypeError):
        save_release(author_id, "Demo", "1.0", "demo.exe", "a" * 64, "not-bytes", b"s", db_path)


def test_database_prevents_deleting_user_with_releases(db_path):
    author_id = make_user(db_path)
    make_release(db_path, author_id)

    with closing(get_connection(db_path)) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM users WHERE id = ?", (author_id,))
