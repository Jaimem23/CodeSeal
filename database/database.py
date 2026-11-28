"""Acceso a la base de datos SQLite de CodeSeal.

Este módulo se ocupa únicamente del almacenamiento: conexiones, consultas e
inserciones. La generación de hashes, manifiestos y firmas se mantiene en
core/code_seal.py y los mecanismos de autenticación en auth/auth.py. El dato
ultima_version se calcula al consultar, sin guardarse ni firmarse.

La base de datos se crea en database/database.db por defecto. Para las pruebas
se puede proporcionar una ruta alternativa a las funciones públicas.
"""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

# Importante para el ejecutable
import os
import sys


_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    public_key BLOB NOT NULL CHECK (length(public_key) = 32),
    encrypted_private_key BLOB NOT NULL,
    private_key_salt BLOB NOT NULL CHECK (length(private_key_salt) >= 16),
    private_key_nonce BLOB NOT NULL CHECK (length(private_key_nonce) = 12),
    kdf_parameters TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author_id INTEGER NOT NULL,
    program_name TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    manifest BLOB NOT NULL,
    signature BLOB NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE RESTRICT,
    UNIQUE (author_id, program_name, version)
);

CREATE INDEX IF NOT EXISTS idx_releases_program_version
ON releases (program_name, version);

CREATE INDEX IF NOT EXISTS idx_releases_author
ON releases (author_id);

CREATE INDEX IF NOT EXISTS idx_releases_latest
ON releases (author_id, program_name COLLATE NOCASE, created_at DESC, id DESC);
"""

def _get_default_db_path() -> Path:
    """Determina dónde guardar la base de datos de CodeSeal."""

    # Ejecución como aplicación empaquetada con PyInstaller.
    if getattr(sys, "frozen", False):

        if sys.platform == "win32":
            base_path = Path(
                os.environ.get(
                    "LOCALAPPDATA",
                    Path.home() / "AppData" / "Local"
                )
            )

        elif sys.platform == "darwin":
            base_path = Path.home() / "Library" / "Application Support"

        else:
            base_path = Path(
                os.environ.get(
                    "XDG_DATA_HOME",
                    Path.home() / ".local" / "share"
                )
            )

        return base_path / "CodeSeal" / "database.db"

    # Ejecución normal desde Python: conserva el comportamiento actual.
    return Path(__file__).resolve().with_name("database.db")


DEFAULT_DB_PATH = _get_default_db_path()

def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Abre una conexión SQLite. El llamador debe cerrarla."""
    path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    path = path.expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path, timeout=5.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


def init_db(db_path: str | Path | None = None) -> None:
    """Crea las tablas si no existen. Se puede llamar varias veces."""
    with closing(get_connection(db_path)) as connection:
        connection.executescript(SCHEMA)


def _required_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"'{field_name}' debe ser un texto no vacío.")
    return value.strip()


def _required_bytes(value: bytes, field_name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"'{field_name}' debe ser de tipo bytes.")
    result = bytes(value)
    if not result:
        raise ValueError(f"'{field_name}' no puede estar vacío.")
    return result



def create_user(
    username: str,
    password_hash: str,
    public_key: bytes,
    encrypted_private_key: bytes,
    private_key_salt: bytes,
    private_key_nonce: bytes,
    kdf_parameters: dict[str, Any],
    db_path: str | Path | None = None,
) -> int:
    """Guarda un usuario y devuelve su ID. No recibe la contraseña en claro."""
    username = _required_text(username, "username")
    password_hash = _required_text(password_hash, "password_hash")
    public_key = _required_bytes(public_key, "public_key")
    encrypted_private_key = _required_bytes(encrypted_private_key, "encrypted_private_key")
    private_key_salt = _required_bytes(private_key_salt, "private_key_salt")
    private_key_nonce = _required_bytes(private_key_nonce, "private_key_nonce")

    if len(public_key) != 32:
        raise ValueError("La clave pública Ed25519 debe ocupar 32 bytes.")
    if len(private_key_salt) < 16:
        raise ValueError("El salt de Argon2id debe tener al menos 16 bytes.")
    if len(private_key_nonce) != 12:
        raise ValueError("El nonce de AES-GCM debe ocupar 12 bytes.")
    if not isinstance(kdf_parameters, dict):
        raise TypeError("'kdf_parameters' debe ser un diccionario.")

    parameters_json = json.dumps(kdf_parameters, sort_keys=True)
    try:
        with closing(get_connection(db_path)) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO users (
                        username, password_hash, public_key,
                        encrypted_private_key, private_key_salt,
                        private_key_nonce, kdf_parameters
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        username, password_hash, public_key,
                        encrypted_private_key, private_key_salt,
                        private_key_nonce, parameters_json,
                    ),
                )
                return int(cursor.lastrowid)
    except sqlite3.IntegrityError as error:
        if "users.username" in str(error) or "UNIQUE constraint failed: users.username" in str(error):
            raise ValueError("Ese nombre de usuario ya está registrado.") from error
        raise


def get_user_by_username(
    username: str, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Busca un usuario por nombre, sin distinguir mayúsculas."""
    username = _required_text(username, "username")
    with closing(get_connection(db_path)) as connection:
        row = connection.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    return dict(row) if row is not None else None


def get_user_by_id(
    user_id: int, db_path: str | Path | None = None
) -> dict[str, Any] | None:
    """Busca un usuario por identificador."""
    with closing(get_connection(db_path)) as connection:
        row = connection.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def save_release(
    author_id: int,
    program_name: str,
    version: str,
    filename: str,
    sha256: str,
    manifest: bytes,
    signature: bytes,
    db_path: str | Path | None = None,
) -> int:
    """Guarda una publicación firmada y devuelve su ID."""
    program_name = _required_text(program_name, "program_name")
    version = _required_text(version, "version")
    filename = _required_text(filename, "filename")
    manifest = _required_bytes(manifest, "manifest")
    signature = _required_bytes(signature, "signature")

    if not isinstance(author_id, int) or isinstance(author_id, bool) or author_id <= 0:
        raise ValueError("'author_id' debe ser un identificador positivo.")
    if not isinstance(sha256, str) or not _SHA256_PATTERN.fullmatch(sha256):
        raise ValueError("'sha256' debe contener exactamente 64 caracteres hexadecimales.")

    try:
        with closing(get_connection(db_path)) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO releases (
                        author_id, program_name, version, filename,
                        sha256, manifest, signature
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        author_id, program_name, version, filename,
                        sha256.lower(), manifest, signature,
                    ),
                )
                return int(cursor.lastrowid)
    except sqlite3.IntegrityError as error:
        _raise_release_integrity_error(error)
        raise


def _raise_release_integrity_error(error: sqlite3.IntegrityError) -> None:
    """Traduce errores de restricciones SQLite a errores comprensibles."""
    message = str(error)
    if "UNIQUE constraint failed" in message:
        raise ValueError(
            "Ese autor ya ha publicado ese programa con esa versión."
        ) from error
    if "FOREIGN KEY constraint failed" in message:
        raise ValueError("El autor indicado no existe.") from error


def get_release_by_id(
    release_id: int, db_path: str | Path | None = None) -> dict[str, Any] | None:
    """Busca una publicación e incluye el autor y si es la última versión.

    `ultima_version` se calcula en la consulta: no se almacena ni modifica el
    manifiesto firmado. La más reciente es la publicación con fecha de alta
    mayor; si dos filas comparten segundo, se desempata por el ID más alto.
    """
    with closing(get_connection(db_path)) as connection:
        row = connection.execute(
            """
            SELECT
                releases.*,
                users.username AS author_username,
                users.public_key AS author_public_key,
                CASE WHEN releases.id = (
                    SELECT candidate.id
                    FROM releases AS candidate
                    WHERE candidate.author_id = releases.author_id
                      AND candidate.program_name COLLATE NOCASE
                          = releases.program_name COLLATE NOCASE
                    ORDER BY candidate.created_at DESC, candidate.id DESC
                    LIMIT 1
                ) THEN 1 ELSE 0 END AS ultima_version
            FROM releases
            JOIN users ON users.id = releases.author_id
            WHERE releases.id = ?
            """,
            (release_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def find_releases(
    program_name: str | None = None,
    version: str | None = None,
    author_id: int | None = None,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Busca publicaciones con filtros opcionales."""
    conditions: list[str] = []
    values: list[Any] = []

    if program_name is not None:
        conditions.append("releases.program_name = ? COLLATE NOCASE")
        values.append(_required_text(program_name, "program_name"))
    if version is not None:
        conditions.append("releases.version = ?")
        values.append(_required_text(version, "version"))
    if author_id is not None:
        if not isinstance(author_id, int) or isinstance(author_id, bool) or author_id <= 0:
            raise ValueError("'author_id' debe ser un identificador positivo.")
        conditions.append("releases.author_id = ?")
        values.append(author_id)

    query = """
        SELECT
            releases.*,
            users.username AS author_username,
            users.public_key AS author_public_key,
            CASE WHEN releases.id = (
                SELECT candidate.id
                FROM releases AS candidate
                WHERE candidate.author_id = releases.author_id
                  AND candidate.program_name COLLATE NOCASE
                      = releases.program_name COLLATE NOCASE
                ORDER BY candidate.created_at DESC, candidate.id DESC
                LIMIT 1
            ) THEN 1 ELSE 0 END AS ultima_version
        FROM releases
        JOIN users ON users.id = releases.author_id
    """
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY releases.created_at DESC, releases.id DESC"

    with closing(get_connection(db_path)) as connection:
        rows = connection.execute(query, values).fetchall()
    return [dict(row) for row in rows]
