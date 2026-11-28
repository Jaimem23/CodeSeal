"""Pruebas del módulo criptográfico de CodeSeal (cripto.cifrado y cripto.integridad).

Con pytest:
    python -m pytest tests/test_cripto.py -v

Como demostración legible (útil para las capturas de la memoria):
    python tests/test_cripto.py
"""

from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

# Permite importar el paquete cripto aunque el directorio actual sea tests/.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest  # noqa: E402

from cripto.cifrado import (  # noqa: E402
    DEFAULT_KDF_PARAMETERS,
    decrypt_private_key,
    encrypt_private_key,
)
from cripto.integridad import (  # noqa: E402
    calculate_sha256,
    generate_ed25519_key_pair,
    sign_manifest,
    verify_manifest_signature,
)


TEST_PASSWORD = "CodeSeal-Test-Password-2026!"


def _decrypt(encrypted_data: dict, password: str) -> bytes:
    """Llama a descifrado utilizando el formato devuelto por encrypt_private_key."""
    return decrypt_private_key(
        encrypted_private_key=encrypted_data["encrypted_private_key"],
        password=password,
        salt=encrypted_data["private_key_salt"],
        nonce=encrypted_data["private_key_nonce"],
        kdf_parameters=encrypted_data["kdf_parameters"],
    )


def _create_encrypted_test_key() -> tuple[bytes, dict]:
    """Genera una clave Ed25519 temporal y la cifra para las pruebas."""
    private_key, _ = generate_ed25519_key_pair()
    encrypted_data = encrypt_private_key(private_key, TEST_PASSWORD)
    return private_key, encrypted_data


def _encrypted_key_fixture():
    private_key = b"K" * 32
    password = "Una contraseña fuerte 2026"
    encrypted = encrypt_private_key(private_key, password)
    return private_key, password, encrypted


# ---------------------------------------------------------------------------
# Cifrado (AES-256-GCM + Argon2id): casos de funcionamiento y rechazo
# ---------------------------------------------------------------------------


def test_private_key_can_be_encrypted_and_decrypted() -> None:
    """La clave recuperada debe ser idéntica a la clave original."""
    original_private_key, encrypted_data = _create_encrypted_test_key()

    recovered_private_key = _decrypt(encrypted_data, TEST_PASSWORD)

    assert recovered_private_key == original_private_key


def test_wrong_password_is_rejected() -> None:
    """Una contraseña incorrecta no debe permitir recuperar la clave."""
    _, encrypted_data = _create_encrypted_test_key()

    with pytest.raises(ValueError, match="contraseña incorrecta|datos cifrados modificados"):
        _decrypt(encrypted_data, "Esta-No-Es-La-Contraseña-Correcta")


def test_modified_ciphertext_is_rejected() -> None:
    """La etiqueta GCM debe detectar cambios en el contenido cifrado."""
    _, encrypted_data = _create_encrypted_test_key()
    tampered_data = dict(encrypted_data)
    tampered_ciphertext = bytearray(tampered_data["encrypted_private_key"])
    tampered_ciphertext[0] ^= 0x01
    tampered_data["encrypted_private_key"] = bytes(tampered_ciphertext)

    with pytest.raises(ValueError, match="contraseña incorrecta|datos cifrados modificados"):
        _decrypt(tampered_data, TEST_PASSWORD)


def test_modified_salt_is_rejected() -> None:
    """Un salt alterado deriva otra clave y la autenticación GCM debe fallar."""
    _, encrypted_data = _create_encrypted_test_key()
    tampered_data = dict(encrypted_data)
    tampered_salt = bytearray(tampered_data["private_key_salt"])
    tampered_salt[0] ^= 0x01
    tampered_data["private_key_salt"] = bytes(tampered_salt)

    with pytest.raises(ValueError, match="contraseña incorrecta|datos cifrados modificados"):
        _decrypt(tampered_data, TEST_PASSWORD)


def test_modified_nonce_is_rejected() -> None:
    """Un nonce alterado debe impedir la verificación de la etiqueta GCM."""
    _, encrypted_data = _create_encrypted_test_key()
    tampered_data = dict(encrypted_data)
    tampered_nonce = bytearray(tampered_data["private_key_nonce"])
    tampered_nonce[0] ^= 0x01
    tampered_data["private_key_nonce"] = bytes(tampered_nonce)

    with pytest.raises(ValueError, match="contraseña incorrecta|datos cifrados modificados"):
        _decrypt(tampered_data, TEST_PASSWORD)


def test_each_encryption_generates_a_new_salt_and_nonce() -> None:
    """Dos cifrados con la misma clave y contraseña deben usar salt y nonce nuevos."""
    private_key, _ = generate_ed25519_key_pair()

    first_encryption = encrypt_private_key(private_key, TEST_PASSWORD)
    second_encryption = encrypt_private_key(private_key, TEST_PASSWORD)

    assert first_encryption["private_key_salt"] != second_encryption["private_key_salt"]
    assert first_encryption["private_key_nonce"] != second_encryption["private_key_nonce"]


def test_invalid_ed25519_private_key_length_is_rejected() -> None:
    """No se deben cifrar datos que no tengan el tamaño de una clave Ed25519."""
    with pytest.raises(ValueError, match="32 bytes"):
        encrypt_private_key(b"clave demasiado corta", TEST_PASSWORD)


@pytest.mark.parametrize(
    "parameters, expected_exception",
    [
        (None, TypeError),
        ([], TypeError),
        ({}, ValueError),
        ({**DEFAULT_KDF_PARAMETERS, "algorithm": "Argon2d"}, ValueError),
        ({**DEFAULT_KDF_PARAMETERS, "time_cost": 0}, ValueError),
        # Un valor desmesurado debe rechazarse antes de ejecutar Argon2id.
        ({**DEFAULT_KDF_PARAMETERS, "memory_cost": 2**31}, ValueError),
        ({**DEFAULT_KDF_PARAMETERS, "unexpected": "value"}, ValueError),
    ],
)
def test_decrypt_rejects_invalid_or_unsupported_kdf_parameters(
    parameters, expected_exception
):
    _, password, encrypted = _encrypted_key_fixture()

    with pytest.raises(expected_exception):
        decrypt_private_key(
            encrypted["encrypted_private_key"],
            password,
            encrypted["private_key_salt"],
            encrypted["private_key_nonce"],
            parameters,
        )


@pytest.mark.parametrize(
    "field, value, expected_exception",
    [
        ("salt", "not-bytes", TypeError),
        ("salt", b"S" * 15, ValueError),
        ("nonce", "not-bytes", TypeError),
        ("nonce", b"N" * 11, ValueError),
        ("encrypted_private_key", b"too-short", ValueError),
        ("encrypted_private_key", bytearray(b"X" * 64), TypeError),
    ],
)
def test_decrypt_rejects_invalid_salt_nonce_or_ciphertext(
    field, value, expected_exception
):
    _, password, encrypted = _encrypted_key_fixture()
    arguments = {
        "encrypted_private_key": encrypted["encrypted_private_key"],
        "salt": encrypted["private_key_salt"],
        "nonce": encrypted["private_key_nonce"],
    }
    arguments[field] = value

    with pytest.raises(expected_exception):
        decrypt_private_key(
            arguments["encrypted_private_key"],
            password,
            arguments["salt"],
            arguments["nonce"],
            encrypted["kdf_parameters"],
        )


# ---------------------------------------------------------------------------
# Integridad: SHA-256 y firma digital Ed25519
# ---------------------------------------------------------------------------


def test_sha256_matches_expected_value(tmp_path: Path) -> None:
    """Comprueba que SHA-256 calcula el resumen esperado del archivo."""
    file_path = tmp_path / "sample.bin"
    content = b"CodeSeal - test de SHA-256"
    file_path.write_bytes(content)

    expected_hash = hashlib.sha256(content).hexdigest()
    assert calculate_sha256(file_path) == expected_hash


@pytest.mark.parametrize("chunk_size", [0, -1, True, 1.5])
def test_sha256_rejects_invalid_chunk_sizes(tmp_path, chunk_size):
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"data")

    with pytest.raises(ValueError):
        calculate_sha256(file_path, chunk_size)


def test_sha256_handles_empty_file_and_rejects_missing_path_or_directory(tmp_path):
    empty_file = tmp_path / "empty.bin"
    empty_file.write_bytes(b"")
    assert calculate_sha256(empty_file) == hashlib.sha256(b"").hexdigest()

    with pytest.raises(FileNotFoundError):
        calculate_sha256(tmp_path / "does-not-exist.bin")

    with pytest.raises(IsADirectoryError):
        calculate_sha256(tmp_path)


def test_generate_ed25519_keys_have_expected_lengths_and_match():
    private_key, public_key = generate_ed25519_key_pair()

    assert len(private_key) == 32
    assert len(public_key) == 32

    message = b"CodeSeal key-pair self-check"
    signature = sign_manifest(message, private_key)
    assert len(signature) == 64
    assert verify_manifest_signature(message, signature, public_key) is True


def test_valid_manifest_signature_is_accepted() -> None:
    """Una firma válida debe verificarse correctamente."""
    private_key, public_key = generate_ed25519_key_pair()
    manifest = b"CodeSeal - PhotoEditor - Version 1.0"
    signature = sign_manifest(manifest, private_key)

    assert verify_manifest_signature(manifest, signature, public_key) is True


def test_modified_manifest_is_rejected() -> None:
    """Una modificación del manifiesto debe invalidar su firma."""
    private_key, public_key = generate_ed25519_key_pair()
    manifest = b"CodeSeal - PhotoEditor - Version 1.0"
    signature = sign_manifest(manifest, private_key)
    modified_manifest = b"CodeSeal - PhotoEditor - Version 2.0"

    assert verify_manifest_signature(modified_manifest, signature, public_key) is False


def test_modified_signature_is_rejected() -> None:
    """Una firma manipulada debe ser rechazada."""
    private_key, public_key = generate_ed25519_key_pair()
    manifest = b"CodeSeal - PhotoEditor - Version 1.0"
    signature = sign_manifest(manifest, private_key)
    modified_signature = bytearray(signature)
    modified_signature[0] ^= 0x01

    assert verify_manifest_signature(
        manifest,
        bytes(modified_signature),
        public_key,
    ) is False


def test_signature_from_another_key_is_rejected() -> None:
    """Una firma no debe verificarse con la clave pública de otro autor."""
    private_key, _ = generate_ed25519_key_pair()
    _, another_public_key = generate_ed25519_key_pair()
    manifest = b"CodeSeal - PhotoEditor - Version 1.0"
    signature = sign_manifest(manifest, private_key)

    assert verify_manifest_signature(manifest, signature, another_public_key) is False


@pytest.mark.parametrize(
    "signature, public_key",
    [
        (b"S" * 63, b"P" * 32),
        (b"S" * 64, b"P" * 31),
    ],
)
def test_signature_verification_returns_false_for_wrong_key_or_signature_length(
    signature, public_key
):
    assert verify_manifest_signature(b"manifest", signature, public_key) is False


# ---------------------------------------------------------------------------
# Demostraciones legibles (python tests/test_cripto.py)
# ---------------------------------------------------------------------------


def run_demo_cifrado() -> None:
    """Demostración legible del módulo de cifrado."""
    print("=" * 55)
    print("          PRUEBAS DEL MODULO DE CIFRADO - CODESEAL")
    print("=" * 55)

    original_private_key, encrypted_data = _create_encrypted_test_key()
    print("Clave privada cifrada correctamente.")
    print("Salt generado:", len(encrypted_data["private_key_salt"]), "bytes")
    print("Nonce generado:", len(encrypted_data["private_key_nonce"]), "bytes")
    print("Contenido cifrado:", len(encrypted_data["encrypted_private_key"]), "bytes")

    recovered_private_key = _decrypt(encrypted_data, TEST_PASSWORD)
    print("Descifrado con contraseña correcta:", recovered_private_key == original_private_key)
    assert recovered_private_key == original_private_key

    try:
        _decrypt(encrypted_data, "Contraseña-incorrecta")
    except ValueError:
        print("Contraseña incorrecta: rechazada correctamente.")
    else:
        raise AssertionError("Se ha aceptado una contraseña incorrecta.")

    tampered_data = dict(encrypted_data)
    tampered_ciphertext = bytearray(tampered_data["encrypted_private_key"])
    tampered_ciphertext[0] ^= 0x01
    tampered_data["encrypted_private_key"] = bytes(tampered_ciphertext)

    try:
        _decrypt(tampered_data, TEST_PASSWORD)
    except ValueError:
        print("Ciphertext modificado: rechazado correctamente.")
    else:
        raise AssertionError("Se ha aceptado un ciphertext modificado.")

    print("\nTodas las comprobaciones de la demostración han terminado correctamente.")


def run_demo_integridad() -> None:
    """Demostración legible del módulo de integridad y firma."""
    print("=" * 55)
    print("        PRUEBAS DEL MODULO DE INTEGRIDAD - CODESEAL")
    print("=" * 55)

    with tempfile.TemporaryDirectory() as temporary_directory:
        sample_file = Path(temporary_directory) / "PhotoEditor.exe"
        sample_file.write_bytes(b"Contenido de ejemplo de PhotoEditor")
        print("SHA-256:", calculate_sha256(sample_file))

    private_key, public_key = generate_ed25519_key_pair()
    manifest = b"CodeSeal - PhotoEditor - Version 1.0"
    signature = sign_manifest(manifest, private_key)

    valid_result = verify_manifest_signature(manifest, signature, public_key)
    print("Firma original:", valid_result)
    assert valid_result is True

    modified_manifest = b"CodeSeal - PhotoEditor - Version 2.0"
    modified_result = verify_manifest_signature(
        modified_manifest,
        signature,
        public_key,
    )
    print("Firma con manifiesto modificado:", modified_result)
    assert modified_result is False

    modified_signature = bytearray(signature)
    modified_signature[0] ^= 0x01
    signature_result = verify_manifest_signature(
        manifest,
        bytes(modified_signature),
        public_key,
    )
    print("Firma modificada:", signature_result)
    assert signature_result is False

    print("\nTodas las comprobaciones de la demostración han terminado correctamente.")


if __name__ == "__main__":
    run_demo_cifrado()
    print()
    run_demo_integridad()