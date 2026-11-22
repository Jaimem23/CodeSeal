from __future__ import annotations

import sys
from pathlib import Path

# Permite importar el paquete cripto aunque el directorio actual sea tests/.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest  # noqa: E402

from cripto.cifrado import (  # noqa: E402
    decrypt_private_key,
    encrypt_private_key,
)
from cripto.integridad import generate_ed25519_key_pair  # noqa: E402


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


def run_demo() -> None:
    """Ejecuta una demostración legible al lanzar este archivo directamente."""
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


if __name__ == "__main__":
    run_demo()
