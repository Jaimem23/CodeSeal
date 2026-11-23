"""Registro y autenticación de usuarios de CodeSeal.

Este módulo gestiona a los desarrolladores que publican programas firmados:

1. Registro: valida el nombre y la contraseña, genera el par de claves
   Ed25519, protege la clave privada con la contraseña (cripto.cifrado) y
   guarda todo en la base de datos (database.database).
2. Autenticación: comprueba la contraseña frente a su hash Argon2id.
3. Desbloqueo de la clave privada: descifra la clave privada de un usuario
   cuando hace falta firmar.

Argon2id se usa en dos sitios distintos y no deben mezclarse:
- password_hash: sirve para comprobar la contraseña al iniciar sesión. Lo
  genera PasswordHasher y lleva su propio salt dentro del texto del hash.
- clave AES de la clave privada: se deriva en cripto.cifrado con otro salt
  independiente, guardado en private_key_salt.
Así, el hash almacenado no coincide con la clave AES y no sirve como atajo
para descifrar la clave privada.

La contraseña nunca se guarda ni se escribe en los logs.
"""

from __future__ import annotations

import json
import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

from cripto.cifrado import decrypt_private_key, encrypt_private_key
from cripto.integridad import generate_ed25519_key_pair
from database.database import create_user, get_user_by_id, get_user_by_username


logger = logging.getLogger(__name__)


# Parámetros de Argon2id para el hash de la contraseña (mismos valores que
# usa cripto.cifrado para derivar la clave AES).
PASSWORD_HASH_TIME_COST = 3
PASSWORD_HASH_MEMORY_COST = 64 * 1024  # KiB, es decir, 64 MiB.
PASSWORD_HASH_PARALLELISM = 4
PASSWORD_HASH_LENGTH = 32  # bytes
PASSWORD_HASH_SALT_LENGTH = 16  # bytes; salt aleatorio generado por la librería.

# Política de nombres de usuario y contraseñas.
# El límite máximo de contraseña (128) está por debajo del que acepta
# cripto.cifrado (1024), así que una contraseña válida aquí siempre vale allí.
_USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]{3,32}")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Lista mínima de contraseñas muy comunes que superan la longitud mínima.
# En un sistema real se usaría una lista mucho más larga.
COMMON_PASSWORDS = frozenset({
    "password1234",
    "password12345",
    "123456789012",
    "1234567890123",
    "qwertyuiop123",
    "contraseña123",
    "contraseña1234",
    "administrador",
})

# Mensaje único para cualquier fallo de inicio de sesión: no debe revelar si
# el usuario existe o si lo que falló fue la contraseña.
_LOGIN_ERROR_MESSAGE = "Usuario o contraseña incorrectos."

_PASSWORD_HASHER = PasswordHasher(
    time_cost=PASSWORD_HASH_TIME_COST,
    memory_cost=PASSWORD_HASH_MEMORY_COST,
    parallelism=PASSWORD_HASH_PARALLELISM,
    hash_len=PASSWORD_HASH_LENGTH,
    salt_len=PASSWORD_HASH_SALT_LENGTH,
    type=Type.ID,
)


class AuthenticationError(Exception):
    """Fallo de autenticación: credenciales incorrectas o datos inutilizables.

    El mensaje es deliberadamente genérico para no dar pistas a un atacante.
    """


def _validate_username(username) -> str:
    """Comprueba que el nombre de usuario cumple la política y lo devuelve."""
    if not isinstance(username, str):
        raise TypeError("username debe ser una cadena de texto.")
    if not _USERNAME_PATTERN.fullmatch(username):
        raise ValueError(
            "El nombre de usuario debe tener entre 3 y 32 caracteres: "
            "letras, números, '_', '.' o '-'."
        )

    return username


def _validate_password_strength(password, username: str) -> None:
    """Comprueba que la contraseña es lo bastante robusta para registrarse.

    No se eliminan espacios: forman parte de la contraseña elegida.
    """
    if not isinstance(password, str):
        raise TypeError("password debe ser una cadena de texto.")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"La contraseña debe tener entre {MIN_PASSWORD_LENGTH} y "
            f"{MAX_PASSWORD_LENGTH} caracteres."
        )

    lowered = password.lower()
    if username.lower() in lowered:
        raise ValueError("La contraseña no puede contener el nombre de usuario.")
    if lowered in COMMON_PASSWORDS:
        raise ValueError("La contraseña es demasiado común.")


@lru_cache(maxsize=1)
def _get_dummy_hash() -> str:
    """Devuelve un hash ficticio, calculado una sola vez.

    Si el usuario no existe, se comprueba la contraseña contra este hash para
    que el inicio de sesión tarde lo mismo que con un usuario real. Así no se
    puede descubrir qué usuarios existen midiendo el tiempo de respuesta.
    """
    return _PASSWORD_HASHER.hash("contraseña-ficticia-que-nadie-usa")


def register_user(
    username: str,
    password: str,
    db_path: str | Path | None = None,
) -> int:
    """Registra un desarrollador y devuelve su ID.

    Pasos: valida los datos, genera su par de claves Ed25519, cifra la clave
    privada con la contraseña, calcula el hash Argon2id de la contraseña y lo
    guarda todo. La base de datos debe estar inicializada (init_db).

    Args:
        username: Nombre de usuario (3-32 caracteres; no distingue mayúsculas).
        password: Contraseña elegida (12-128 caracteres). No se almacena.
        db_path: Ruta alternativa de la base de datos (pruebas).

    Returns:
        ID del usuario creado.

    Raises:
        TypeError: Si username o password no son texto.
        ValueError: Si el nombre o la contraseña no cumplen la política, o si
                    el nombre de usuario ya está registrado.
    """
    username = _validate_username(username)
    _validate_password_strength(password, username)

    private_key, public_key = generate_ed25519_key_pair()
    protected_key = encrypt_private_key(private_key, password)
    password_hash = _PASSWORD_HASHER.hash(password)

    user_id = create_user(
        username=username,
        password_hash=password_hash,
        public_key=public_key,
        encrypted_private_key=protected_key["encrypted_private_key"],
        private_key_salt=protected_key["private_key_salt"],
        private_key_nonce=protected_key["private_key_nonce"],
        kdf_parameters=protected_key["kdf_parameters"],
        db_path=db_path,
    )

    logger.info(
        "Usuario registrado (id=%s): contraseña con Argon2id; clave privada "
        "Ed25519 de 256 bits cifrada con AES-256-GCM.",
        user_id,
    )
    return user_id


def authenticate_user(
    username: str,
    password: str,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Comprueba las credenciales de un usuario.

    Args:
        username: Nombre de usuario (no distingue mayúsculas).
        password: Contraseña introducida.
        db_path: Ruta alternativa de la base de datos (pruebas).

    Returns:
        Diccionario con id, username y public_key. No incluye el hash de la
        contraseña ni la clave privada cifrada.

    Raises:
        TypeError: Si username o password no son texto.
        AuthenticationError: Si las credenciales no son correctas. El mensaje
                             es el mismo tanto si el usuario no existe como
                             si la contraseña es incorrecta.
    """
    if not isinstance(username, str):
        raise TypeError("username debe ser una cadena de texto.")
    if not isinstance(password, str):
        raise TypeError("password debe ser una cadena de texto.")

    # Entradas imposibles: se rechazan sin consultar la base de datos.
    if not _USERNAME_PATTERN.fullmatch(username):
        logger.warning("Autenticación fallida.")
        raise AuthenticationError(_LOGIN_ERROR_MESSAGE)
    if not 0 < len(password) <= MAX_PASSWORD_LENGTH:
        logger.warning("Autenticación fallida.")
        raise AuthenticationError(_LOGIN_ERROR_MESSAGE)

    user = get_user_by_username(username, db_path)

    # Con usuario inexistente se verifica igualmente contra un hash ficticio.
    stored_hash = user["password_hash"] if user is not None else _get_dummy_hash()

    try:
        _PASSWORD_HASHER.verify(stored_hash, password)
    except (VerificationError, InvalidHashError) as error:
        logger.warning("Autenticación fallida.")
        raise AuthenticationError(_LOGIN_ERROR_MESSAGE) from error

    if user is None:
        logger.warning("Autenticación fallida.")
        raise AuthenticationError(_LOGIN_ERROR_MESSAGE)

    logger.info("Autenticación correcta (id=%s).", user["id"])
    return {
        "id": user["id"],
        "username": user["username"],
        "public_key": user["public_key"],
    }


def unlock_private_key(
    user_id: int,
    password: str,
    db_path: str | Path | None = None,
) -> bytes:
    """Descifra y devuelve la clave privada Ed25519 de un usuario.

    Se usa justo antes de firmar. La clave devuelta está en claro: quien la
    reciba no debe guardarla ni escribirla en logs. AES-GCM comprueba a la
    vez la contraseña y que los datos cifrados no se han modificado.

    Args:
        user_id: ID del usuario (el que devuelve authenticate_user).
        password: Contraseña del usuario.
        db_path: Ruta alternativa de la base de datos (pruebas).

    Returns:
        Clave privada Ed25519 en formato raw (32 bytes).

    Raises:
        TypeError: Si user_id o password tienen un tipo incorrecto.
        ValueError: Si user_id no es un entero positivo.
        AuthenticationError: Si el usuario no existe, la contraseña es
                             incorrecta o los datos almacenados están
                             dañados o modificados.
    """
    if not isinstance(user_id, int) or isinstance(user_id, bool):
        raise TypeError("user_id debe ser un entero.")
    if user_id <= 0:
        raise ValueError("user_id debe ser un identificador positivo.")
    if not isinstance(password, str):
        raise TypeError("password debe ser una cadena de texto.")

    user = get_user_by_id(user_id, db_path)
    if user is None:
        logger.warning("No se pudo desbloquear la clave privada.")
        raise AuthenticationError("No se pudo desbloquear la clave privada.")

    try:
        # La base de datos guarda kdf_parameters como texto JSON; cripto.cifrado
        # espera un diccionario.
        kdf_parameters = json.loads(user["kdf_parameters"])
        private_key = decrypt_private_key(
            user["encrypted_private_key"],
            password,
            user["private_key_salt"],
            user["private_key_nonce"],
            kdf_parameters,
        )
    except ValueError as error:
        logger.warning("No se pudo desbloquear la clave privada (id=%s).", user_id)
        raise AuthenticationError(
            "No se pudo desbloquear la clave privada: contraseña incorrecta "
            "o datos almacenados modificados."
        ) from error

    return private_key