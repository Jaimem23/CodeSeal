"""Operaciones de integridad y firma digital de CodeSeal.

Este módulo reúne las operaciones que permiten:
- Calcular el SHA-256 de un ejecutable.
- Generar un par de claves Ed25519.
- Firmar los bytes exactos de un manifiesto.
- Verificar la firma de un manifiesto.

Las claves Ed25519 se devuelven en formato raw. La clave privada ocupa 32
bytes y debe cifrarse con el módulo cripto.cifrado antes de almacenarse.
La clave pública ocupa 32 bytes y puede guardarse en la base de datos, pero
su asociación con la identidad del autor debe establecerse mediante un
mecanismo de confianza usando auth.
"""

from __future__ import annotations

import hashlib
# Libreria para trabajar con rutas
from pathlib import Path

# Libreria para cuando una firma no sea válida
from cryptography.exceptions import InvalidSignature
# Librería para convertir a bytes las firmas y utilizarlas en el futuro
from cryptography.hazmat.primitives import serialization
# Librería para usar claves públicas y privadas, y cifrado asimétrico
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


#
# CONSTANTES
#


DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB
# Constante dada por el estandar de ED25519. La pública y privada tienen el mismo valor
ED25519_KEY_SIZE = 32
# Constante también dada por el estandar de ED25519.
ED25519_SIGNATURE_SIZE = 64


def calculate_sha256(file_path, chunk_size = DEFAULT_CHUNK_SIZE):
    """Calcula y devuelve el SHA-256 de un archivo en hexadecimal.

    El archivo se lee por bloques para no cargar ejecutables grandes
    completamente en memoria.

    Args:
        file_path: Ruta del ejecutable o archivo que se quiere resumir.
        chunk_size: Número de bytes que se leen en cada bloque.
    """
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size debe ser un entero positivo.")

    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"No se encuentra el archivo: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"La ruta no corresponde a un archivo: {path}")

    # Hash
    digest = hashlib.sha256()

    # Open it with read binary mode (Al ser ejecutables debemos leer los bytes)
    with path.open("rb") as file:
        # Cargar el primer chunk
        chunk = file.read(chunk_size) 
        while chunk:
            digest.update(chunk)
            chunk = file.read(chunk_size)

    return digest.hexdigest()


def generate_ed25519_key_pair():
    """Genera un par Ed25519 y devuelve (clave_privada_raw, clave_publica_raw).

    Ambas claves tienen 32 bytes. La clave privada se devuelve sin cifrar
    únicamente para que el que llame pueda protegerla inmediatamente con
    cripto.cifrado. Nunca debe guardarse ni registrarse en texto plano ya que esta clave es privada.
    """
    private_key = Ed25519PrivateKey.generate()
    # Recordar que la clave pública se crea a partir de la privada
    public_key = private_key.public_key()

    # Convertir a bytes
    private_key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        #La protección de la clave privada deberá encargarse exclusivamente cifrado.py
        encryption_algorithm=serialization.NoEncryption(),
    )
    # Convertir a bytes
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    return private_key_bytes, public_key_bytes


def sign_manifest(manifest: bytes, private_key_bytes: bytes) -> bytes:
    """Firma los bytes exactos del manifiesto con una clave privada Ed25519.

    El manifiesto debe serializarse una sola vez y esos mismos bytes deben
    almacenarse y utilizarse posteriormente para verificar la firma.

    Args:
        manifest: Bytes exactos que representan el manifiesto.
        private_key_bytes: Clave privada Ed25519 raw de 32 bytes.

    Returns:
        Firma Ed25519 de 64 bytes.
    """
    if not isinstance(manifest, bytes):
        raise TypeError("manifest debe ser de tipo bytes.")
    if not isinstance(private_key_bytes, bytes):
        raise TypeError("private_key_bytes debe ser de tipo bytes.")
    if len(private_key_bytes) != ED25519_KEY_SIZE:
        raise ValueError("La clave privada Ed25519 debe ocupar 32 bytes.")

    # Convertir a clave
    private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return private_key.sign(manifest)


def verify_manifest_signature(manifest: bytes, signature: bytes, public_key_bytes: bytes) -> bool:
    """Comprueba una firma Ed25519 sobre los bytes exactos del manifiesto.

    Devuelve False si la firma no coincide, si está mal formada o si la clave
    pública tiene una longitud incorrecta. Los errores de tipo se notifican
    para que el llamador pueda detectar un uso incorrecto de la función.
    """
    if not isinstance(manifest, bytes):
        raise TypeError("manifest debe ser de tipo bytes.")
    if not isinstance(signature, bytes):
        raise TypeError("signature debe ser de tipo bytes.")
    if not isinstance(public_key_bytes, bytes):
        raise TypeError("public_key_bytes debe ser de tipo bytes.")

    if len(public_key_bytes) != ED25519_KEY_SIZE:
        return False
    if len(signature) != ED25519_SIGNATURE_SIZE:
        return False

    try:
        # Convertir a clave
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        
        #Devuelve None si es correcto
        public_key.verify(signature, manifest)
        return True
    except (InvalidSignature, ValueError):
        return False
