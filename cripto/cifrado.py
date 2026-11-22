"""Cifrado y descifrado de claves privadas para CodeSeal.

Este módulo protege las claves privadas Ed25519 de los desarrolladores:

1. Argon2id deriva una clave AES de 256 bits a partir de la contraseña.
2. AES-256-GCM cifra la clave privada y autentica los datos cifrados.
3. Para descifrar se necesitan la contraseña, el salt, el nonce y los
   parámetros de Argon2id utilizados durante el cifrado.

La contraseña y la clave AES derivada nunca se guardan en la base de datos.
AESGCM devuelve el ciphertext con la etiqueta de autenticación adjunta.

Se ha elegido Argon2id en vez de bcrypt por su seguridad frente al desarrollo de las GPUs
"""

from __future__ import annotations

import json
import secrets
from typing import Any

from argon2.low_level import ARGON2_VERSION, Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Parámetros criptográficos.
# Argon2id: valores de referencia que deben probarse en los equipos objetivo. Estos son los recomendables según el algoritmo
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 64 * 1024  # KiB, es decir, 64 MiB.
ARGON2_PARALLELISM = 4
ARGON2_HASH_LENGTH = 32  # 32 bytes = 256 bits para AES-256.

SALT_SIZE = 16  # 128 bits; salt aleatorio y único por cifrado.
AES_KEY_SIZE = 32  # 256 bits.
GCM_NONCE_SIZE = 12  # 96 bits, tamaño recomendado para AES-GCM.
GCM_TAG_SIZE = 16  # 128 bits; AESGCM añade la etiqueta al ciphertext.
ED25519_PRIVATE_KEY_SIZE = 32  # Clave privada raw de Ed25519.

# Identifica el propósito y la versión del formato cifrado. Se usa como AAD.
ASSOCIATED_DATA_PREFIX = b"CodeSeal:Ed25519-private-key:v1"


# Estos parámetros se almacenan junto al ciphertext para saber cómo derivar
# la clave al descifrar. Se validan estrictamente porque proceden de la BD.
DEFAULT_KDF_PARAMETERS= {
    "algorithm": "Argon2id",
    "version": ARGON2_VERSION,
    "time_cost": ARGON2_TIME_COST,
    "memory_cost": ARGON2_MEMORY_COST,
    "parallelism": ARGON2_PARALLELISM,
    "hash_len": ARGON2_HASH_LENGTH,
}


def _validate_password(password) -> bytes:
    """Valida la contraseña y la convierte a bytes UTF-8.

    No se eliminan espacios al principio o al final: forman parte de la
    contraseña que eligió el usuario.
    """
    if not isinstance(password, str):
        raise TypeError("password debe ser una cadena de texto.")
    if not password:
        raise ValueError("La contraseña no puede estar vacía.")
    if len(password) > 1024:
        raise ValueError("La contraseña no puede superar 1024 caracteres.")

    return password.encode("utf-8")


def _validate_kdf_parameters(parameters: dict):
    """Comprueba que los parámetros de Argon2id son los admitidos.

    En esta primera versión se aceptan exactamente los parámetros con los que
    cifra CodeSeal. Esto evita que unos parámetros manipulados en la base de
    datos provoquen un consumo excesivo de memoria o CPU durante el descifrado.
    Si se quieren cambiar los parámetros, habrá que incorporar una nueva
    versión del formato y mantener compatibilidad con las versiones anteriores.
    """
    if not isinstance(parameters, dict):
        raise TypeError("kdf_parameters debe ser un diccionario.")

    if parameters != DEFAULT_KDF_PARAMETERS:
        raise ValueError("Los parámetros de Argon2id no son válidos o no están soportados.")

    return dict(DEFAULT_KDF_PARAMETERS)


def _build_associated_data(parameters: dict[str, int | str]) -> bytes:
    """Genera los datos asociados autenticados por AES-GCM.

    Estos datos no se cifran, pero AES-GCM comprueba que no hayan cambiado.
    Así vinculamos el ciphertext al propósito y a los parámetros de Argon2id.
    """
    serialized_parameters = json.dumps(
        parameters,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return ASSOCIATED_DATA_PREFIX + b":" + serialized_parameters


def _derive_aes_key(password, salt, parameters):
    """Deriva una clave AES-256 a partir de la contraseña mediante Argon2id."""
    password_bytes = _validate_password(password)

    if not isinstance(salt, bytes):
        raise TypeError("salt debe ser de tipo bytes.")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"El salt debe ocupar exactamente {SALT_SIZE} bytes.")

    validated_parameters = _validate_kdf_parameters(parameters)

    return hash_secret_raw(
        secret=password_bytes,
        salt=salt,
        time_cost=validated_parameters["time_cost"],
        memory_cost=validated_parameters["memory_cost"],
        parallelism=validated_parameters["parallelism"],
        hash_len=validated_parameters["hash_len"],
        type=Type.ID,
        version=validated_parameters["version"],
    )


def encrypt_private_key( private_key_bytes, password):
    """Cifra una clave privada Ed25519 y devuelve los datos para almacenarla.

    Args:
        private_key_bytes: Clave privada Ed25519 en formato raw (32 bytes).
        password: Contraseña del desarrollador. No se almacena.

    Returns:
        Diccionario compatible con database.create_user():
        - encrypted_private_key: ciphertext y etiqueta GCM.
        - private_key_salt: salt aleatorio de Argon2id.
        - private_key_nonce: nonce aleatorio de AES-GCM.
        - kdf_parameters: parámetros necesarios para derivar la clave AES.
    """
    if not isinstance(private_key_bytes, bytes):
        raise TypeError("private_key_bytes debe ser de tipo bytes.")
    if len(private_key_bytes) != ED25519_PRIVATE_KEY_SIZE:
        raise ValueError(
            f"La clave privada Ed25519 debe ocupar exactamente "
            f"{ED25519_PRIVATE_KEY_SIZE} bytes."
        )

    # secrets.token_bytes utiliza una fuente criptográficamente segura.
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(GCM_NONCE_SIZE)
    kdf_parameters = dict(DEFAULT_KDF_PARAMETERS)

    # Argon2id convierte la contraseña en una clave AES de 256 bits.
    aes_key = _derive_aes_key(password, salt, kdf_parameters)

    # AES-GCM autentica también el propósito y los parámetros del cifrado.
    associated_data = _build_associated_data(kdf_parameters)
    encrypted_private_key = AESGCM(aes_key).encrypt(
        nonce,
        private_key_bytes,
        associated_data,
    )

    return {
        "encrypted_private_key": encrypted_private_key,
        "private_key_salt": salt,
        "private_key_nonce": nonce,
        "kdf_parameters": kdf_parameters,
    }


def decrypt_private_key(encrypted_private_key: bytes, password: str, salt: bytes, nonce: bytes, kdf_parameters):
    """Descifra una clave privada Ed25519 protegida con Argon2id y AES-GCM.

    Si la contraseña es incorrecta o se han modificado los datos cifrados,
    AES-GCM lanza InvalidTag y la función devuelve un ValueError controlado.

    Args:
        encrypted_private_key: Ciphertext con la etiqueta GCM adjunta.
        password: Contraseña introducida por el desarrollador.
        salt: Salt utilizado originalmente por Argon2id.
        nonce: Nonce utilizado originalmente por AES-GCM.
        kdf_parameters: Parámetros Argon2id guardados durante el cifrado.

    Returns:
        Clave privada Ed25519 original en formato raw (32 bytes).

    Raises:
        TypeError: Si algún argumento tiene un tipo incorrecto.
        ValueError: Si los datos son incorrectos, la contraseña no coincide
                    o la autenticación GCM falla.
    """
    if not isinstance(encrypted_private_key, bytes):
        raise TypeError("encrypted_private_key debe ser de tipo bytes.")
    if len(encrypted_private_key) < GCM_TAG_SIZE:
        raise ValueError("El contenido cifrado es demasiado corto.")

    if not isinstance(nonce, bytes):
        raise TypeError("nonce debe ser de tipo bytes.")
    if len(nonce) != GCM_NONCE_SIZE:
        raise ValueError(f"El nonce debe ocupar exactamente {GCM_NONCE_SIZE} bytes.")

    validated_parameters = _validate_kdf_parameters(kdf_parameters)
    aes_key = _derive_aes_key(password, salt, validated_parameters)
    associated_data = _build_associated_data(validated_parameters)

    try:
        private_key_bytes = AESGCM(aes_key).decrypt(
            nonce,
            encrypted_private_key,
            associated_data,
        )
    except InvalidTag as error:
        raise ValueError(
            "No se pudo descifrar la clave privada: contraseña incorrecta "
            "o datos cifrados modificados."
        ) from error

    if len(private_key_bytes) != ED25519_PRIVATE_KEY_SIZE:
        raise ValueError("El contenido descifrado no tiene el tamaño de una clave Ed25519.")

    return private_key_bytes
