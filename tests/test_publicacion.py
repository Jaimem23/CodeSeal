"""Prueba de integración: registro de usuario y publicación de un programa.

Ejecutar desde la raíz del proyecto:
    python -m pytest tests/test_publicacion.py -v

La prueba utiliza una base de datos temporal. No modifica database/database.db.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from core.code_seal import get_author_private_key, publish_program, register_user
from database.database import get_release_by_id, init_db


TEST_PASSWORD = "CodeSeal-Prueba-2026!"


def test_crear_usuario_y_publicar_programa(tmp_path: Path) -> None:
    """Registra un autor, desbloquea su clave y publica un archivo de prueba."""
    # Base de datos aislada para que la prueba no toque los datos reales.
    db_path = tmp_path / "database.db"
    init_db(db_path=db_path)

    # Cada ejecución utiliza un nombre diferente para evitar colisiones.
    username = f"testpub_{uuid.uuid4().hex[:12]}"
    author_id = register_user(
        username=username,
        password=TEST_PASSWORD,
        password_confirmation=TEST_PASSWORD,
        db_path=db_path,
    )

    assert isinstance(author_id, int)
    assert author_id > 0

    # La clave privada se recupera descifrándola con la contraseña de prueba.
    private_key = get_author_private_key(
        author_id=author_id,
        password=TEST_PASSWORD,
        db_path=db_path,
    )
    assert isinstance(private_key, bytes)
    assert len(private_key) == 32  # Ed25519 raw

    # Archivo ficticio: solo necesitamos bytes para probar SHA-256 y la firma.
    program_path = tmp_path / "ProgramaDemo.bin"
    program_path.write_bytes(
        b"CodeSeal test program\n"
        b"Contenido de prueba; no es un ejecutable real.\n"
    )

    publication = publish_program(
        file_path=program_path,
        author_id=author_id,
        program_name="ProgramaDemo",
        version="1.0.0-test",
        private_key_bytes=private_key,
        db_path=db_path,
    )

    # Comprobamos que publish_program devuelve los datos esperados.
    assert publication["release_id"] > 0
    assert publication["author_id"] == author_id
    assert publication["username"] == username
    assert publication["program_name"] == "ProgramaDemo"
    assert publication["version"] == "1.0.0-test"
    assert publication["filename"] == program_path.name
    assert len(publication["sha256"]) == 64
    assert publication["file_size_bytes"] == program_path.stat().st_size
    assert publication["ultima_version"] == 1

    # Comprobamos que la publicación realmente se guardó en SQLite.
    stored_release = get_release_by_id(publication["release_id"], db_path=db_path)
    assert stored_release is not None
    assert stored_release["author_id"] == author_id
    assert stored_release["sha256"] == publication["sha256"]
    assert bytes(stored_release["signature"]) == publication["signature"]

    # ultima_version es información calculada por SQLite, no parte del manifiesto.
    manifest_data = json.loads(bytes(stored_release["manifest"]).decode("utf-8"))
    assert "ultima_version" not in manifest_data
