"""Pruebas y demostración manual del módulo cripto.integridad.

Se puede ejecutar desde la raíz del proyecto:
    python tests/test_integridad.py

O entrando primero en la carpeta tests:
    python test_integridad.py

También es compatible con pytest:
    python -m pytest tests/test_integridad.py -v
"""

from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

# Añadimos la raíz del proyecto a sys.path para que funcionen las
# importaciones tanto ejecutando el script desde la raíz como desde tests/.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cripto.integridad import (  # noqa: E402
    calculate_sha256,
    generate_ed25519_key_pair,
    sign_manifest,
    verify_manifest_signature,
)


def test_sha256_matches_expected_value(tmp_path: Path) -> None:
    """Comprueba que SHA-256 calcula el resumen esperado del archivo."""
    file_path = tmp_path / "sample.bin"
    content = b"CodeSeal - test de SHA-256"
    file_path.write_bytes(content)

    expected_hash = hashlib.sha256(content).hexdigest()
    assert calculate_sha256(file_path) == expected_hash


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


def run_demo() -> None:
    """Ejecuta una demostración legible al lanzar este archivo directamente."""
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
    run_demo()
