"""Prueba de integración: verificación correcta y detección de modificaciones.

Ejecutar desde la raíz del proyecto:
    python -m pytest tests/test_verificacion.py -v

La prueba crea su propio usuario y publicación en una base temporal para ser
independiente de test_publicacion.py y no modificar database/database.db.
"""

from __future__ import annotations

import uuid
from pathlib import Path

from core.code_seal import (
    get_author_private_key,
    publish_program,
    register_user,
    verify_program,
)
from database.database import init_db


TEST_PASSWORD = "CodeSeal-Prueba-2026!"


def test_verificar_programa_original_y_rechazar_modificado(tmp_path: Path) -> None:
    """Acepta el archivo intacto y rechaza el mismo archivo después de alterarlo."""
    db_path = tmp_path / "database.db"
    init_db(db_path=db_path)

    username = f"testver_{uuid.uuid4().hex[:12]}"
    author_id = register_user(
        username=username,
        password=TEST_PASSWORD,
        password_confirmation=TEST_PASSWORD,
        db_path=db_path,
    )
    private_key = get_author_private_key(
        author_id=author_id,
        password=TEST_PASSWORD,
        db_path=db_path,
    )

    program_path = tmp_path / "ProgramaParaVerificar.bin"
    original_content = (
        b"CodeSeal verification test\n"
        b"Este contenido debe coincidir con la publicacion.\n"
    )
    program_path.write_bytes(original_content)

    publication = publish_program(
        file_path=program_path,
        author_id=author_id,
        program_name="ProgramaParaVerificar",
        version="1.0.0-test",
        private_key_bytes=private_key,
        db_path=db_path,
    )

    # Caso positivo: el contenido no ha cambiado.
    valid_result = verify_program(
        file_path=program_path,
        release_id=publication["release_id"],
        db_path=db_path,
    )
    assert valid_result["valid"] is True
    assert valid_result["status"] == "verified"
    assert valid_result["sha256"] == publication["sha256"]
    assert valid_result["ultima_version"] == 1

    # Caso negativo: añadimos bytes para alterar el archivo publicado.
    program_path.write_bytes(original_content + b"MODIFICADO")
    modified_result = verify_program(
        file_path=program_path,
        release_id=publication["release_id"],
        db_path=db_path,
    )
    assert modified_result["valid"] is False
    assert modified_result["status"] == "hash_mismatch"
