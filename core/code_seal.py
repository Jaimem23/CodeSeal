"""Lógica principal de CodeSeal.

Este módulo coordina autenticación, criptografía y almacenamiento:
- registra usuarios usando auth.py;
- crea y valida manifiestos JSON;
- publica programas con hash SHA-256 y firma Ed25519;
- busca publicaciones;
- verifica manifiestos, firmas y archivos descargados.

El campo `ultima_version` no forma parte del manifiesto ni de la firma.
Se calcula al consultar SQLite, comparando la fecha de publicación y el ID.
Por tanto, publicar una versión nueva no obliga a recalcular hashes ni a
modificar o volver a firmar publicaciones anteriores.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping

from auth.auth import (
    AuthenticationError,
    authenticate_user,
    register_user as auth_register_user,
    unlock_private_key,
)
from cripto.integridad import (
    calculate_sha256,
    sign_manifest,
    verify_manifest_signature,
)
from database.database import (
    DEFAULT_DB_PATH,
    find_releases,
    save_release,
    get_release_by_id,
    get_user_by_id,
    get_user_by_username,
    init_db,
)


MANIFEST_VERSION = 2
SUPPORTED_MANIFEST_VERSIONS = {1, 2}
HASH_ALGORITHM = "SHA-256"
_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


# ---------------------------------------------------------------------------
# Validaciones y utilidades internas
# ---------------------------------------------------------------------------


def _resolve_db_path(db_path: str | Path | None) -> Path:
    """Devuelve siempre una ruta absoluta y estable para SQLite."""
    path = Path(db_path) if db_path is not None else Path(DEFAULT_DB_PATH)
    return path.expanduser().resolve()


def _validate_author_id(author_id: int) -> int:
    """Comprueba que el identificador de autor sea un entero positivo."""
    if not isinstance(author_id, int) or isinstance(author_id, bool):
        raise TypeError("author_id debe ser un número entero.")
    if author_id <= 0:
        raise ValueError("author_id debe ser un identificador positivo.")
    return author_id


def _required_text(value: str, field_name: str) -> str:
    """Comprueba que un campo de texto no esté vacío."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} debe ser texto.")
    value = value.strip()
    if not value:
        raise ValueError(f"{field_name} no puede estar vacío.")
    return value


def _canonical_json_bytes(data: Mapping[str, Any]) -> bytes:
    """Convierte un diccionario en JSON canónico codificado en UTF-8."""
    try:
        text = json.dumps(
            dict(data),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return text.encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValueError("El manifiesto contiene datos que no se pueden serializar.") from error


def _decode_manifest(
    manifest: bytes | bytearray | memoryview | str | Mapping[str, Any]
) -> dict[str, Any]:
    """Decodifica un manifiesto JSON y devuelve un diccionario."""

    if isinstance(manifest, Mapping):
        data = dict(manifest)

    else:
        if isinstance(manifest, str):
            raw = manifest.encode("utf-8")
        elif isinstance(manifest, (bytes, bytearray, memoryview)):
            raw = bytes(manifest)
        else:
            raise TypeError(
                "El manifiesto debe ser bytes, texto o un diccionario."
            )

        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError(
                "El manifiesto no está codificado en UTF-8."
            ) from error

        try:
            data = json.loads(decoded)
        except json.JSONDecodeError as error:
            raise ValueError(
                "El manifiesto no contiene un JSON válido."
            ) from error

    if not isinstance(data, dict):
        raise ValueError(
            "El contenido del manifiesto debe ser un objeto JSON."
        )

    # Compatibilidad con manifiestos antiguos.
    if (
        "username" not in data
        and isinstance(data.get("author_username"), str)
    ):
        data["username"] = data["author_username"]

    return data


def _manifest_matches_release(
    manifest_data: Mapping[str, Any], release: Mapping[str, Any]
) -> bool:
    """Comprueba que el manifiesto firmado coincide con los campos de SQLite."""
    expected = {
        "author_id": release.get("author_id"),
        "username": release.get("author_username"),
        "program_name": release.get("program_name"),
        "version": release.get("version"),
        "filename": release.get("filename"),
        "sha256": release.get("sha256"),
    }
    return all(manifest_data.get(key) == value for key, value in expected.items())


def _verification_result(
    valid: bool,
    status: str,
    message: str,
    **extra: Any,
) -> dict[str, Any]:
    """Construye una respuesta homogénea para verify_program()."""
    return {"valid": valid, "status": status, "message": message, **extra}


# ---------------------------------------------------------------------------
# Crear y validar manifiestos
# ---------------------------------------------------------------------------


def create_manifest(
    author_id: int,
    username: str,
    program_name: str,
    version: str,
    filename: str,
    sha256: str,
    file_size_bytes: int,
) -> bytes:
    """Crea un manifiesto JSON canónico y lo devuelve codificado en UTF-8.

    El manifiesto contiene los datos que deben quedar protegidos por la firma.
    `ultima_version` se omite deliberadamente: es información del catálogo y
    se calcula dinámicamente en database.py al consultar las publicaciones.
    """
    _validate_author_id(author_id)
    username = _required_text(username, "username")
    program_name = _required_text(program_name, "program_name")
    version = _required_text(version, "version")
    filename = _required_text(filename, "filename")

    if not isinstance(sha256, str) or not _SHA256_PATTERN.fullmatch(sha256):
        raise ValueError("sha256 debe contener exactamente 64 caracteres hexadecimales.")
    if not isinstance(file_size_bytes, int) or isinstance(file_size_bytes, bool):
        raise TypeError("file_size_bytes debe ser un entero.")
    if file_size_bytes < 0:
        raise ValueError("file_size_bytes no puede ser negativo.")

    manifest_data = {
        "manifest_version": MANIFEST_VERSION,
        "hash_algorithm": HASH_ALGORITHM,
        "author_id": author_id,
        "username": username,
        "program_name": program_name,
        "version": version,
        "filename": filename,
        "sha256": sha256.lower(),
        "file_size_bytes": file_size_bytes,
    }
    return _canonical_json_bytes(manifest_data)


def validate_manifest(
    manifest: bytes | bytearray | memoryview | str | Mapping[str, Any],
    expected_release: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Valida la estructura del manifiesto y su correspondencia con SQLite.

    Acepta manifiestos v2 (formato actual) y v1 (publicaciones anteriores).
    En v1 puede aparecer `ultima_version`; se ignora porque el valor vigente
    se obtiene de SQLite y no debe confundirse con el antiguo valor firmado.
    """
    data = _decode_manifest(manifest)

    manifest_version = data.get("manifest_version")
    if (
        not isinstance(manifest_version, int)
        or isinstance(manifest_version, bool)
        or manifest_version not in SUPPORTED_MANIFEST_VERSIONS
    ):
        raise ValueError("Versión de manifiesto desconocida o no válida.")
    if data.get("hash_algorithm") != HASH_ALGORITHM:
        raise ValueError("El algoritmo del manifiesto no es SHA-256.")

    _validate_author_id(data.get("author_id"))
    for field in ("username", "program_name", "version", "filename"):
        _required_text(data.get(field), field)

    sha256 = data.get("sha256")
    if not isinstance(sha256, str) or not _SHA256_PATTERN.fullmatch(sha256):
        raise ValueError("El SHA-256 del manifiesto no es válido.")

    file_size = data.get("file_size_bytes")
    if not isinstance(file_size, int) or isinstance(file_size, bool) or file_size < 0:
        raise ValueError("El tamaño del archivo del manifiesto no es válido.")

    # Elimina el indicador antiguo solo de la copia decodificada. Los bytes
    # originales almacenados y su firma no se modifican.
    data.pop("ultima_version", None)
    data["sha256"] = sha256.lower()

    if expected_release is not None and not _manifest_matches_release(data, expected_release):
        raise ValueError("El manifiesto no coincide con los datos de la publicación.")

    return data


# ---------------------------------------------------------------------------
# Registro y autenticación: integración con auth.py
# ---------------------------------------------------------------------------


def register_user(
    username: str,
    password: str,
    password_confirmation: str,
    db_path: str | Path | None = None,
) -> int:
    """Registra un usuario comprobando nombre y repetición de contraseña.

    La generación de claves, Argon2id, cifrado de la clave privada y escritura
    de datos los realiza auth.register_user(). La contraseña en claro nunca
    se guarda en la base de datos.
    """
    username = _required_text(username, "username")
    if not isinstance(password, str) or not isinstance(password_confirmation, str):
        raise TypeError("Las contraseñas deben ser texto.")
    if password != password_confirmation:
        raise ValueError("Las contraseñas no coinciden.")

    database_path = _resolve_db_path(db_path)
    init_db(db_path=database_path)

    if get_user_by_username(username, db_path=database_path) is not None:
        raise ValueError("Ese nombre de usuario ya está registrado.")

    # auth.py hace las validaciones de política y crea/cifra las claves.
    # También vuelve a comprobar la unicidad al insertar (protección ante carreras).
    return auth_register_user(
        username=username,
        password=password,
        db_path=database_path,
    )


# Alias explícito para quien prefiera el nombre "registrar autor".
register_author = register_user


def login_user(
    username: str,
    password: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Autentica a un usuario mediante auth.py."""
    database_path = _resolve_db_path(db_path)
    init_db(db_path=database_path)
    return authenticate_user(username, password, db_path=database_path)


def get_author_private_key(
    author_id: int,
    password: str,
    db_path: str | Path | None = None,
) -> bytes:
    """Desbloquea la clave privada del autor mediante auth.py."""
    _validate_author_id(author_id)
    database_path = _resolve_db_path(db_path)
    return unlock_private_key(author_id, password, db_path=database_path)


# ---------------------------------------------------------------------------
# Publicar un programa
# ---------------------------------------------------------------------------


def publish_program(
    file_path: str | Path,
    author_id: int,
    program_name: str,
    version: str,
    private_key_bytes: bytes,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Calcula el hash, firma un manifiesto y guarda una publicación en SQLite.

    No modifica las publicaciones anteriores. `ultima_version` se calcula
    posteriormente en las consultas de database.py, por lo que no hay que
    recalcular SHA-256 ni volver a firmar manifiestos antiguos.
    """
    _validate_author_id(author_id)
    program_name = _required_text(program_name, "program_name")
    version = _required_text(version, "version")
    if not isinstance(private_key_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("private_key_bytes debe ser de tipo bytes.")
    private_key_bytes = bytes(private_key_bytes)
    if len(private_key_bytes) != 32:
        raise ValueError("La clave privada Ed25519 debe ocupar 32 bytes.")

    path = Path(file_path).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"No existe el archivo: {path}")
    if not path.is_file():
        raise ValueError("La ruta indicada no corresponde a un archivo.")

    database_path = _resolve_db_path(db_path)
    init_db(db_path=database_path)

    author = get_user_by_id(author_id, db_path=database_path)
    if author is None:
        raise ValueError("No existe el autor indicado en la base de datos.")

    public_key = bytes(author["public_key"])
    if len(public_key) != 32:
        raise ValueError("La clave pública Ed25519 almacenada no es válida.")

    # Calculamos el hash del archivo y comprobamos que no haya cambiado
    # durante la lectura.
    before = path.stat()
    sha256 = calculate_sha256(path)
    after = path.stat()
    if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
        raise RuntimeError("El archivo ha cambiado mientras se calculaba su hash.")
    file_size_bytes = after.st_size

    # Comprobamos que la clave privada pertenece al usuario indicado.
    test_manifest = b"CodeSeal: comprobacion de correspondencia de clave"
    try:
        test_signature = sign_manifest(test_manifest, private_key_bytes)
        key_matches = verify_manifest_signature(test_manifest, test_signature, public_key)
    except Exception as error:
        raise ValueError("No se ha podido comprobar la clave privada del autor.") from error
    if not key_matches:
        raise ValueError("La clave privada no corresponde al autor indicado.")

    # El manifiesto contiene solo datos propios de esta publicación. La última
    # versión se calcula aparte desde SQLite y no forma parte de la firma.
    manifest = create_manifest(
        author_id=author_id,
        username=author["username"],
        program_name=program_name,
        version=version,
        filename=path.name,
        sha256=sha256,
        file_size_bytes=file_size_bytes,
    )
    signature = sign_manifest(manifest, private_key_bytes)
    if not verify_manifest_signature(manifest, signature, public_key):
        raise ValueError("La firma generada no ha superado su propia verificación.")

    # Solo se inserta la nueva fila. Las versiones antiguas no se modifican.
    release_id = save_release(
        author_id=author_id,
        program_name=program_name,
        version=version,
        filename=path.name,
        sha256=sha256,
        manifest=manifest,
        signature=signature,
        db_path=database_path,
    )

    # Leemos el indicador calculado por SQLite para devolver el mismo formato
    # que usa find_published_programs() y verify_program().
    saved_release = get_release_by_id(release_id, db_path=database_path)
    latest_flag = int(saved_release["ultima_version"]) if saved_release else 1

    return {
        "release_id": release_id,
        "author_id": author_id,
        "username": author["username"],
        "program_name": program_name,
        "version": version,
        "filename": path.name,
        "sha256": sha256.lower(),
        "file_size_bytes": file_size_bytes,
        "ultima_version": latest_flag,
        "manifest": manifest,
        "signature": signature,
        "db_path": str(database_path),
    }


# ---------------------------------------------------------------------------
# Buscar programas publicados
# ---------------------------------------------------------------------------


def find_published_programs(
    program_name: str | None = None,
    version: str | None = None,
    author_id: int | None = None,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Busca publicaciones y añade los datos decodificados del manifiesto."""
    if author_id is not None:
        _validate_author_id(author_id)
    database_path = _resolve_db_path(db_path)
    init_db(db_path=database_path)

    releases = find_releases(
        program_name=program_name,
        version=version,
        author_id=author_id,
        db_path=database_path,
    )

    results: list[dict[str, Any]] = []
    for release in releases:
        item = dict(release)
        try:
            item["manifest_data"] = validate_manifest(item["manifest"])
            item["ultima_version"] = int(item["ultima_version"])
        except (TypeError, ValueError, KeyError):
            item["manifest_data"] = None
            item["ultima_version"] = None
        results.append(item)
    return results


# Nombre alternativo más corto.
find_programs = find_published_programs


# ---------------------------------------------------------------------------
# Verificar manifiesto y archivo descargado
# ---------------------------------------------------------------------------


def verify_program(file_path: str | Path, release_id: int, db_path: str | Path | None = None,) -> dict[str, Any]:
    """Verifica firma, coherencia del manifiesto, SHA-256 y tamaño del archivo."""
    if not isinstance(release_id, int) or isinstance(release_id, bool):
        raise TypeError("release_id debe ser un entero.")
    if release_id <= 0:
        raise ValueError("release_id debe ser positivo.")

    database_path = _resolve_db_path(db_path)
    init_db(db_path=database_path)
    release = get_release_by_id(release_id, db_path=database_path)

    if release is None:
        return _verification_result(
            False,
            "release_not_found",
            "No se ha encontrado esa publicación en la base de datos.",
            release_id=release_id,
        )

    manifest_bytes = bytes(release["manifest"])
    signature = bytes(release["signature"])
    public_key = bytes(get_trusted_public_key(
        release["author_id"],
        db_path
    ))

    # Primero se comprueba la firma: no se confía en el contenido sin autenticar.
    try:
        signature_valid = verify_manifest_signature(
            manifest_bytes, signature, public_key
        )
    except Exception:
        signature_valid = False
    if not signature_valid:
        return _verification_result(
            False,
            "invalid_signature",
            "La firma digital no es válida. El manifiesto puede haber sido alterado.",
            release_id=release_id,
        )

    try:
        manifest_data = validate_manifest(manifest_bytes, expected_release=release)
    except (TypeError, ValueError) as error:
        return _verification_result(
            False,
            "invalid_manifest",
            f"El manifiesto no es válido: {error}",
            release_id=release_id,
        )

    path = Path(file_path).expanduser().resolve()
    if not path.exists():
        return _verification_result(
            False,
            "file_not_found",
            "No se encuentra el archivo que se quiere verificar.",
            release_id=release_id,
            manifest=manifest_data,
        )
    if not path.is_file():
        return _verification_result(
            False,
            "not_a_file",
            "La ruta indicada no corresponde a un archivo.",
            release_id=release_id,
            manifest=manifest_data,
        )

    try:
        before = path.stat()
        calculated_sha256 = calculate_sha256(path)
        after = path.stat()
    except OSError as error:
        return _verification_result(
            False,
            "file_error",
            f"No se ha podido leer el archivo: {error}",
            release_id=release_id,
            manifest=manifest_data,
        )

    if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
        return _verification_result(
            False,
            "file_changed_during_check",
            "El archivo ha cambiado durante la verificación. Repite la operación.",
            release_id=release_id,
            manifest=manifest_data,
        )

    actual_size = after.st_size
    expected_sha256 = manifest_data["sha256"]
    expected_size = manifest_data["file_size_bytes"]
    hash_matches = calculated_sha256.lower() == expected_sha256
    size_matches = actual_size == expected_size

    if not hash_matches or not size_matches:
        return _verification_result(
            False,
            "hash_mismatch",
            "El archivo no coincide con el publicado: su hash SHA-256 o su tamaño son distintos.",
            release_id=release_id,
            expected_sha256=expected_sha256,
            actual_sha256=calculated_sha256.lower(),
            expected_size_bytes=expected_size,
            actual_size_bytes=actual_size,
            manifest=manifest_data,
        )

    return _verification_result(
        True,
        "verified",
        "Firma, manifiesto y archivo verificados correctamente. El archivo coincide con la publicación.",
        release_id=release_id,
        author_id=manifest_data["author_id"],
        username=manifest_data["username"],
        program_name=manifest_data["program_name"],
        version=manifest_data["version"],
        filename=manifest_data["filename"],
        sha256=calculated_sha256.lower(),
        file_size_bytes=actual_size,
        ultima_version=int(release["ultima_version"]),
        manifest=manifest_data,
    )


def get_trusted_public_key(author_id, db_path=None):
    """
    Obtiene la clave pública registrada para un autor.

    Actualmente consulta la base de datos SQLite.

    En una futura integración PKI, esta función deberá:
    1. Obtener el certificado del autor.
    2. Validar su cadena de confianza contra una CA externa.
    3. Comprobar su periodo de validez y posible revocación.
    4. Devolver la clave pública únicamente si el certificado
       es válido y pertenece al autor solicitado.

    IMPORTANTE:
    En la implementación actual, la clave pública procede
    directamente de SQLite y no tiene validación PKI.
    """
    user = get_user_by_id(author_id, db_path)

    if user is None:
        raise ValueError("No se ha encontrado el autor.")

    public_key = user["public_key"]

    if not public_key:
        raise ValueError("El autor no tiene una clave pública registrada.")

    return public_key


__all__ = [
    "AuthenticationError",
    "create_manifest",
    "publish_program",
    "find_published_programs",
    "find_programs",
    "validate_manifest",
    "verify_program",
    "register_user",
    "register_author",
    "login_user",
    "get_author_private_key",
    "get_trusted_public_key",
]
