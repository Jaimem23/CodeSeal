import json

import pytest

import core.code_seal as seal


def valid_manifest():
    return {
        "manifest_version": 2,
        "hash_algorithm": "SHA-256",
        "author_id": 1,
        "username": "alice",
        "program_name": "demo",
        "version": "1.0",
        "filename": "demo.bin",
        "sha256": "a" * 64,
        "file_size_bytes": 10,
    }


def prepare_publish(monkeypatch, file_path):
    author = {
        "id": 1,
        "username": "alice",
        "public_key": b"P" * 32,
    }

    monkeypatch.setattr(seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(seal, "get_user_by_id", lambda *args, **kwargs: author)
    monkeypatch.setattr(
        seal, "sign_manifest", lambda *args: b"S" * 64
    )
    monkeypatch.setattr(
        seal, "verify_manifest_signature", lambda *args: True
    )
    monkeypatch.setattr(seal, "save_release", lambda **kwargs: 12)
    monkeypatch.setattr(
        seal,
        "get_release_by_id",
        lambda *args, **kwargs: {"ultima_version": 1},
    )


def prepare_verify(monkeypatch, file_path, manifest=None):
    content = file_path.read_bytes()
    digest = seal.calculate_sha256(file_path)

    if manifest is None:
        manifest = seal.create_manifest(
            author_id=1,
            username="alice",
            program_name="demo",
            version="1.0",
            filename=file_path.name,
            sha256=digest,
            file_size_bytes=len(content),
        )

    release = {
        "id": 12,
        "author_id": 1,
        "author_username": "alice",
        "program_name": "demo",
        "version": "1.0",
        "filename": file_path.name,
        "sha256": digest,
        "manifest": manifest,
        "signature": b"S" * 64,
        "ultima_version": 1,
    }

    monkeypatch.setattr(seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        seal, "get_release_by_id", lambda *args, **kwargs: release
    )
    monkeypatch.setattr(
        seal, "get_trusted_public_key",
        lambda *args, **kwargs: b"P" * 32,
    )
    monkeypatch.setattr(
        seal, "verify_manifest_signature", lambda *args: True
    )

    return release


# ---------------------------------------------------------------------
# Validaciones internas y manifiestos
# ---------------------------------------------------------------------

def test_required_text_rejects_non_string():
    with pytest.raises(TypeError):
        seal._required_text(123, "campo")


def test_canonical_json_rejects_non_serializable_data():
    with pytest.raises(ValueError, match="serializar"):
        seal._canonical_json_bytes({"dato": object()})


@pytest.mark.parametrize(
    "value",
    [
        123,
        None,
        [1, 2, 3],
    ],
)
def test_decode_manifest_rejects_invalid_input_type(value):
    with pytest.raises(TypeError):
        seal._decode_manifest(value)


def test_decode_manifest_rejects_invalid_utf8():
    with pytest.raises(ValueError, match="UTF-8"):
        seal._decode_manifest(b"\xff\xfe")


def test_decode_manifest_rejects_invalid_json():
    with pytest.raises(ValueError, match="JSON válido"):
        seal._decode_manifest(b"{esto no es json}")


def test_decode_manifest_rejects_json_array():
    with pytest.raises(ValueError, match="objeto JSON"):
        seal._decode_manifest(b"[1, 2, 3]")


def test_validate_manifest_rejects_unknown_version():
    data = valid_manifest()
    data["manifest_version"] = 99

    with pytest.raises(ValueError, match="Versión de manifiesto"):
        seal.validate_manifest(data)


def test_validate_manifest_rejects_boolean_version():
    data = valid_manifest()
    data["manifest_version"] = True

    with pytest.raises(ValueError, match="Versión de manifiesto"):
        seal.validate_manifest(data)


def test_validate_manifest_rejects_wrong_hash_algorithm():
    data = valid_manifest()
    data["hash_algorithm"] = "MD5"

    with pytest.raises(ValueError, match="SHA-256"):
        seal.validate_manifest(data)


@pytest.mark.parametrize("digest", ["xyz", "a" * 63, "a" * 65, None])
def test_validate_manifest_rejects_invalid_hash(digest):
    data = valid_manifest()
    data["sha256"] = digest

    with pytest.raises(ValueError, match="SHA-256"):
        seal.validate_manifest(data)


@pytest.mark.parametrize("size", [-1, True, "10", None])
def test_validate_manifest_rejects_invalid_file_size(size):
    data = valid_manifest()
    data["file_size_bytes"] = size

    with pytest.raises(ValueError, match="tamaño"):
        seal.validate_manifest(data)


def test_validate_manifest_rejects_mismatch_with_release():
    data = valid_manifest()
    expected_release = {
        "author_id": 1,
        "author_username": "alice",
        "program_name": "otro-programa",
        "version": "1.0",
        "filename": "demo.bin",
        "sha256": "a" * 64,
    }

    with pytest.raises(ValueError, match="no coincide"):
        seal.validate_manifest(data, expected_release)


def test_validate_manifest_removes_legacy_latest_field():
    data = valid_manifest()
    data["manifest_version"] = 1
    data["ultima_version"] = 0

    result = seal.validate_manifest(data)

    assert "ultima_version" not in result


# ---------------------------------------------------------------------
# Registro y obtención de claves
# ---------------------------------------------------------------------

def test_register_user_rejects_non_text_password(monkeypatch, tmp_path):
    with pytest.raises(TypeError, match="texto"):
        seal.register_user("alice", None, None, db_path=tmp_path / "db.sqlite")


def test_register_user_rejects_password_mismatch(monkeypatch, tmp_path):
    with pytest.raises(ValueError, match="no coinciden"):
        seal.register_user(
            "alice", "password-A", "password-B",
            db_path=tmp_path / "db.sqlite",
        )


def test_register_user_rejects_duplicate_username(monkeypatch, tmp_path):
    monkeypatch.setattr(seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        seal, "get_user_by_username", lambda *args, **kwargs: {"id": 1}
    )

    with pytest.raises(ValueError, match="registrado"):
        seal.register_user(
            "alice", "password-A", "password-A",
            db_path=tmp_path / "db.sqlite",
        )


@pytest.mark.parametrize("author_id", [0, -1, True, "1", None])
def test_get_author_private_key_rejects_invalid_author_id(author_id):
    with pytest.raises((TypeError, ValueError)):
        seal.get_author_private_key(author_id, "password")


def test_get_trusted_public_key_rejects_unknown_author(monkeypatch):
    monkeypatch.setattr(
        seal, "get_user_by_id", lambda *args, **kwargs: None
    )

    with pytest.raises(ValueError, match="autor"):
        seal.get_trusted_public_key(1)


def test_get_trusted_public_key_rejects_missing_public_key(monkeypatch):
    monkeypatch.setattr(
        seal, "get_user_by_id",
        lambda *args, **kwargs: {"public_key": None},
    )

    with pytest.raises(ValueError, match="clave pública"):
        seal.get_trusted_public_key(1)


# ---------------------------------------------------------------------
# Publicación
# ---------------------------------------------------------------------

def test_publish_program_rejects_invalid_private_key_type(tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")

    with pytest.raises(TypeError, match="bytes"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", "no-es-una-clave"
        )


def test_publish_program_rejects_wrong_private_key_length(tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")

    with pytest.raises(ValueError, match="32 bytes"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 31
        )


def test_publish_program_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        seal.publish_program(
            tmp_path / "no-existe.bin", 1, "demo", "1.0", b"K" * 32
        )


def test_publish_program_rejects_directory(tmp_path):
    with pytest.raises(ValueError, match="archivo"):
        seal.publish_program(
            tmp_path, 1, "demo", "1.0", b"K" * 32
        )


def test_publish_program_rejects_unknown_author(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")

    monkeypatch.setattr(seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        seal, "get_user_by_id", lambda *args, **kwargs: None
    )

    with pytest.raises(ValueError, match="autor"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32
        )


def test_publish_program_rejects_invalid_public_key(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")

    monkeypatch.setattr(seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        seal, "get_user_by_id",
        lambda *args, **kwargs: {
            "username": "alice",
            "public_key": b"P" * 31,
        },
    )

    with pytest.raises(ValueError, match="clave pública"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32
        )


def test_publish_program_detects_file_changed_during_hash(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"inicial")
    prepare_publish(monkeypatch, file_path)

    def change_file_during_hash(path):
        path.write_bytes(b"contenido modificado")
        return "a" * 64

    monkeypatch.setattr(seal, "calculate_sha256", change_file_during_hash)

    with pytest.raises(RuntimeError, match="ha cambiado"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32
        )


def test_publish_program_rejects_private_key_from_another_author(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_publish(monkeypatch, file_path)

    monkeypatch.setattr(
        seal, "verify_manifest_signature", lambda *args: False
    )

    with pytest.raises(ValueError, match="no corresponde"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32,
            db_path=tmp_path / "db.sqlite",
        )


def test_publish_program_wraps_signing_error(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_publish(monkeypatch, file_path)

    def signing_error(*args):
        raise RuntimeError("error simulado")

    monkeypatch.setattr(seal, "sign_manifest", signing_error)

    with pytest.raises(ValueError, match="clave privada"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32,
            db_path=tmp_path / "db.sqlite",
        )


def test_publish_program_rejects_signature_that_fails_self_check(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_publish(monkeypatch, file_path)

    answers = iter([True, False])
    monkeypatch.setattr(
        seal,
        "verify_manifest_signature",
        lambda *args: next(answers),
    )

    with pytest.raises(ValueError, match="propia verificación"):
        seal.publish_program(
            file_path, 1, "demo", "1.0", b"K" * 32,
            db_path=tmp_path / "db.sqlite",
        )


def test_publish_program_success(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_publish(monkeypatch, file_path)

    result = seal.publish_program(
        file_path, 1, "demo", "1.0", b"K" * 32,
        db_path=tmp_path / "db.sqlite",
    )

    assert result["release_id"] == 12
    assert result["ultima_version"] == 1
    assert result["sha256"] == seal.calculate_sha256(file_path)
    assert result["file_size_bytes"] == len(b"contenido")


# ---------------------------------------------------------------------
# Búsquedas y verificación
# ---------------------------------------------------------------------

def test_find_published_programs_handles_invalid_release(monkeypatch):
    monkeypatch.setattr(seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        seal,
        "find_releases",
        lambda **kwargs: [{
            "manifest": b"esto no es JSON",
            "ultima_version": 1,
        }],
    )

    results = seal.find_published_programs()

    assert len(results) == 1
    assert results[0]["manifest_data"] is None
    assert results[0]["ultima_version"] is None


def test_verify_program_reports_missing_release(monkeypatch):
    monkeypatch.setattr(seal, "init_db", lambda **kwargs: None)
    monkeypatch.setattr(
        seal, "get_release_by_id", lambda *args, **kwargs: None
    )

    result = seal.verify_program("demo.bin", 12)

    assert result["status"] == "release_not_found"
    assert result["valid"] is False


def test_verify_program_rejects_invalid_release_id():
    with pytest.raises(TypeError):
        seal.verify_program("demo.bin", True)

    with pytest.raises(ValueError):
        seal.verify_program("demo.bin", 0)


def test_verify_program_handles_signature_exception(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    def signature_error(*args):
        raise RuntimeError("firma corrupta")

    monkeypatch.setattr(
        seal, "verify_manifest_signature", signature_error
    )

    result = seal.verify_program(file_path, 12)

    assert result["status"] == "invalid_signature"
    assert result["valid"] is False


def test_verify_program_reports_invalid_manifest(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path, manifest=b"no es JSON")

    result = seal.verify_program(file_path, 12)

    assert result["status"] == "invalid_manifest"
    assert result["valid"] is False


def test_verify_program_reports_missing_file(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    result = seal.verify_program(tmp_path / "no-existe.bin", 12)

    assert result["status"] == "file_not_found"


def test_verify_program_reports_directory(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    result = seal.verify_program(tmp_path, 12)

    assert result["status"] == "not_a_file"


def test_verify_program_handles_file_read_error(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    def read_error(path):
        raise OSError("error de lectura simulado")

    monkeypatch.setattr(seal, "calculate_sha256", read_error)

    result = seal.verify_program(file_path, 12)

    assert result["status"] == "file_error"


def test_verify_program_detects_file_changed_during_check(
    monkeypatch, tmp_path
):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    def change_file(path):
        path.write_bytes(b"contenido alterado")
        return "a" * 64

    monkeypatch.setattr(seal, "calculate_sha256", change_file)

    result = seal.verify_program(file_path, 12)

    assert result["status"] == "file_changed_during_check"


def test_verify_program_reports_hash_mismatch(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido original")
    prepare_verify(monkeypatch, file_path)

    file_path.write_bytes(b"contenido alterado")
    result = seal.verify_program(file_path, 12)

    assert result["status"] == "hash_mismatch"
    assert result["valid"] is False
    assert result["expected_sha256"] != result["actual_sha256"]


def test_verify_program_success(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    prepare_verify(monkeypatch, file_path)

    result = seal.verify_program(file_path, 12)

    assert result["status"] == "verified"
    assert result["valid"] is True
    assert result["username"] == "alice"
    assert result["ultima_version"] == 1