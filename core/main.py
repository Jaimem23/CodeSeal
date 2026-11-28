"""Punto de entrada por terminal de CodeSeal.

Ejecuta desde la carpeta raíz del proyecto:
    python -m core.main
    python -m core.main --verbose

La interfaz se ocupa de la interacción con el usuario. La lógica de negocio,
las operaciones criptográficas y las consultas SQL permanecen en sus módulos.
"""

from __future__ import annotations

import argparse
import logging
from getpass import getpass
from pathlib import Path
from typing import Any

from core.code_seal import (
    AuthenticationError,
    find_published_programs,
    get_author_private_key,
    login_user,
    publish_program,
    register_user,
    verify_program,
)
from cripto.integridad import calculate_sha256
from database.database import DEFAULT_DB_PATH, init_db


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Utilidades generales de interfaz
# ---------------------------------------------------------------------------


def _show_title(title: str) -> None:
    print("\n" + "=" * 64)
    print(f" {title}")
    print("=" * 64)


def _ask_required(prompt: str) -> str | None:
    """Pide un valor obligatorio. Escribir q permite cancelar."""
    while True:
        try:
            value = input(prompt).strip()
        except EOFError:
            print("\nEntrada finalizada. Operación cancelada.")
            return None

        if value.lower() == "q":
            print("Operación cancelada.")
            return None
        if value:
            return value
        print("Este campo es obligatorio. Escribe un valor o q para cancelar.")


def _ask_with_default(prompt: str, default: str) -> str | None:
    """Enter acepta el valor sugerido; q cancela."""
    try:
        value = input(f"{prompt} [{default}] (Enter para aceptar, q para cancelar): ").strip()
    except EOFError:
        print("\nEntrada finalizada. Operación cancelada.")
        return None
    if value.lower() == "q":
        print("Operación cancelada.")
        return None
    return value or default


def _ask_yes_no(prompt: str, default: bool = True) -> bool:
    suffix = "[S/n]" if default else "[s/N]"
    while True:
        try:
            answer = input(f"{prompt} {suffix}: ").strip().lower()
        except EOFError:
            return False
        if not answer:
            return default
        if answer in {"s", "si", "sí", "y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False
        print("Responde s (sí) o n (no).")


def _clean_path_text(raw: str) -> str:
    """Limpia comillas y espacios de rutas pegadas o arrastradas al terminal."""
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        value = value[1:-1].strip()
    return value


def _ask_path(prompt: str) -> Path | None:
    """Solicita una ruta; q o una entrada vacía cancelan la operación."""
    while True:
        try:
            raw = _clean_path_text(input(prompt))
        except EOFError:
            print("\nEntrada finalizada. Operación cancelada.")
            return None

        if not raw or raw.lower() == "q":
            print("Operación cancelada.")
            return None

        path = Path(raw).expanduser()
        if not path.exists():
            print(f"No se encuentra el archivo: {path}")
            print("Comprueba la ruta, vuelve a intentarlo o escribe q para cancelar.")
            continue
        if not path.is_file():
            print("La ruta indicada no corresponde a un archivo.")
            continue
        return path


def _show_error(user_message: str, error: Exception) -> None:
    """Muestra un mensaje sencillo y conserva el detalle para el modo verbose."""
    print(f"\n[ERROR] {user_message}")
    logger.exception("%s", user_message, exc_info=error)
    if logger.isEnabledFor(logging.INFO):
        print("Se ha registrado información técnica para facilitar el diagnóstico.")


def _describe_release(release: dict[str, Any]) -> str:
    return (
        f"#{release.get('id', '?')} - {release.get('program_name', '?')} "
        f"{release.get('version', '?')} "
        f"(autor: {release.get('author_username', '?')})"
    )


def _show_release_list(releases: list[dict[str, Any]]) -> None:
    if not releases:
        print("No se han encontrado publicaciones.")
        return

    print()
    print(f"{'ID':<6} {'PROGRAMA':<22} {'VERSIÓN':<12} {'AUTOR':<18} ESTADO")
    print("-" * 82)
    for release in releases:
        program = str(release.get("program_name", ""))[:21]
        version = str(release.get("version", ""))[:11]
        author = str(release.get("author_username", ""))[:17]
        latest = release.get("ultima_version")
        status = "Última" if latest == 1 else "Anterior" if latest == 0 else "No disponible"
        print(
            f"{release.get('id', '?'):<6} {program:<22} {version:<12} "
            f"{author:<18} {status}"
        )


def _choose_release(
    releases: list[dict[str, Any]], prompt: str
) -> dict[str, Any] | None:
    """Permite reintentar un ID incorrecto; q cancela la selección."""
    if not releases:
        return None

    valid_ids = {str(item.get("id")): item for item in releases}
    while True:
        try:
            raw = input(prompt).strip()
        except EOFError:
            print("\nSelección cancelada.")
            return None

        if raw.lower() == "q" or not raw:
            print("Selección cancelada.")
            return None
        selected = valid_ids.get(raw)
        if selected is not None:
            print(f"Seleccionado: {_describe_release(selected)}")
            return selected
        print("Ese ID no aparece en la lista. Introduce uno de los ID mostrados o q para cancelar.")


# ---------------------------------------------------------------------------
# Registro e inicio de sesión
# ---------------------------------------------------------------------------


def register_flow() -> dict[str, Any] | None:
    _show_title("CREAR UNA CUENTA")
    print("Usuario: de 3 a 32 caracteres (letras, números, '_', '.' o '-').")
    print("Contraseña: mínimo 12 caracteres y sin incluir tu nombre de usuario.")
    print("Importante: si pierdes la contraseña, la clave de firma no se puede recuperar.")
    print("Escribe q en el nombre de usuario para cancelar.\n")

    username = _ask_required("Nombre de usuario: ")
    if username is None:
        return None

    try:
        password = getpass("Contraseña: ")
        confirmation = getpass("Repite la contraseña: ")
    except (EOFError, KeyboardInterrupt):
        print("\nRegistro cancelado.")
        return None

    try:
        user_id = register_user(username, password, confirmation)
    except (AuthenticationError, TypeError, ValueError) as error:
        print(f"\nNo se ha podido completar el registro: {error}")
        return None
    except Exception as error:
        _show_error("No se ha podido completar el registro.", error)
        return None

    print(f"\nCuenta creada correctamente. Identificador: {user_id}")
    print("Iniciando sesión para que puedas continuar sin repetir tus datos...")
    try:
        user = login_user(username, password)
    except Exception as error:
        _show_error("La cuenta se creó, pero no se pudo iniciar sesión automáticamente.", error)
        print("Puedes iniciar sesión más tarde desde la opción 2.")
        return None
    finally:
        password = ""
        confirmation = ""

    print(f"Sesión iniciada como {user['username']}.")
    return user


def login_flow() -> dict[str, Any] | None:
    _show_title("INICIAR SESIÓN")
    username = _ask_required("Nombre de usuario (q para cancelar): ")
    if username is None:
        return None

    try:
        password = getpass("Contraseña (Ctrl+C para cancelar): ")
    except (EOFError, KeyboardInterrupt):
        print("\nInicio de sesión cancelado.")
        return None

    try:
        user = login_user(username, password)
    except AuthenticationError:
        print("\nUsuario o contraseña incorrectos.")
        print("Comprueba los datos e inténtalo de nuevo. Si no tienes cuenta, puedes registrarte.")
        return None
    except (TypeError, ValueError) as error:
        print(f"\nNo se ha podido iniciar sesión: {error}")
        return None
    except Exception as error:
        _show_error("Ha ocurrido un problema al iniciar sesión.", error)
        return None
    finally:
        password = ""

    print(f"\nSesión iniciada. Bienvenido/a, {user['username']}.")
    return user


# ---------------------------------------------------------------------------
# Publicar un programa
# ---------------------------------------------------------------------------


def _show_previous_versions(user: dict[str, Any], program_name: str) -> None:
    try:
        previous = find_published_programs(
            program_name=program_name, author_id=user["id"]
        )
    except Exception as error:
        logger.warning("No se pudieron consultar las versiones anteriores: %s", error)
        return

    versions = [str(item["version"]) for item in previous if item.get("version")]
    if versions:
        print(f"Versiones que ya has publicado de '{program_name}': {', '.join(versions)}")


def publish_flow(user: dict[str, Any]) -> None:
    _show_title("PUBLICAR UN PROGRAMA")
    print("CodeSeal calculará el SHA-256 y firmará la publicación con tu clave privada.")
    print("Puedes arrastrar el archivo a esta ventana. Escribe q para cancelar.\n")

    path = _ask_path("Archivo que quieres publicar: ")
    if path is None:
        return

    program_name = _ask_with_default("Nombre del programa", path.stem)
    if program_name is None:
        return
    _show_previous_versions(user, program_name)

    version = _ask_required("Versión (por ejemplo, 1.0.0; q para cancelar): ")
    if version is None:
        return

    try:
        password = getpass("Contraseña para desbloquear tu clave de firma: ")
    except (EOFError, KeyboardInterrupt):
        print("\nPublicación cancelada.")
        return

    private_key = None
    try:
        print("\nPreparando la publicación...")
        private_key = get_author_private_key(user["id"], password)
        publication = publish_program(
            file_path=path,
            author_id=user["id"],
            program_name=program_name,
            version=version,
            private_key_bytes=private_key,
        )
    except (AuthenticationError, TypeError, ValueError, FileNotFoundError) as error:
        print(f"\nNo se ha podido publicar el programa: {error}")
        return
    except Exception as error:
        _show_error("Ha ocurrido un problema durante la publicación.", error)
        return
    finally:
        private_key = None
        password = ""

    _show_title("PUBLICACIÓN COMPLETADA")
    print("Tu programa se ha publicado correctamente.\n")
    print(f"ID de publicación: {publication['release_id']}")
    print(f"Programa:          {publication['program_name']}")
    print(f"Versión:           {publication['version']}")
    print(f"Archivo:           {publication['filename']}")
    print(f"SHA-256:           {publication['sha256']}")
    print(f"Tamaño:            {publication['file_size_bytes']} bytes")
    print(f"Última versión:    {'Sí' if publication['ultima_version'] else 'No'}")

    if _ask_yes_no("¿Quieres verificar ahora el archivo que acabas de publicar?", True):
        _verify_file(path)


# ---------------------------------------------------------------------------
# Buscar publicaciones
# ---------------------------------------------------------------------------


def search_flow() -> list[dict[str, Any]]:
    _show_title("BUSCAR PROGRAMAS PUBLICADOS")
    print("Puedes dejar un campo vacío para no aplicar ese filtro.")
    print("Pulsa Enter en ambos campos para mostrar todas las publicaciones.\n")

    try:
        program_name = input("Nombre del programa (opcional): ").strip()
        version = input("Versión (opcional): ").strip()
    except EOFError:
        print("\nBúsqueda cancelada.")
        return []

    try:
        releases = find_published_programs(
            program_name=program_name or None,
            version=version or None,
        )
    except Exception as error:
        _show_error("No se ha podido realizar la búsqueda.", error)
        return []

    _show_release_list(releases)
    return releases


# ---------------------------------------------------------------------------
# Verificar un archivo
# ---------------------------------------------------------------------------


def _find_release_for_file(
    releases: list[dict[str, Any]], digest: str
) -> dict[str, Any] | None:
    matches = [
        release
        for release in releases
        if str(release.get("sha256", "")).lower() == digest.lower()
    ]

    if len(matches) == 1:
        print(f"Coincidencia encontrada: {_describe_release(matches[0])}")
        return matches[0]

    if len(matches) > 1:
        print("El archivo coincide con varias publicaciones:")
        _show_release_list(matches)
        return _choose_release(
            matches,
            "Elige el ID de la publicación (q para cancelar): ",
        )

    print("\n[AVISO] El SHA-256 no coincide con ninguna publicación del catálogo.")
    print("Esto no demuestra por sí solo que el archivo sea malicioso, pero todavía no está verificado.")
    print("Si sabes qué publicación debería corresponderle, puedes compararlo con ella.\n")
    _show_release_list(releases)
    return _choose_release(
        releases,
        "ID de la publicación con la que quieres compararlo (q para cancelar): ",
    )


def _show_verification_result(
    result: dict[str, Any], selected_release: dict[str, Any]
) -> None:
    _show_title("RESULTADO DE LA VERIFICACIÓN")
    print(result.get("message", "La verificación ha terminado."))
    status = result.get("status")

    if status == "verified":
        print("\n[VERIFICADO] La firma y la integridad del archivo se han comprobado correctamente.")
        print(f"Programa: {result.get('program_name')}")
        print(f"Versión:  {result.get('version')}")
        print(f"Autor:    {result.get('username')}")
        print(f"SHA-256:  {result.get('sha256')}")

        latest = result.get("ultima_version")
        if latest is None:
            latest = selected_release.get("ultima_version")

        if latest == 0:
            print("\n[AVISO] Has verificado una versión anterior.")
            print("Puede que existan versiones posteriores con correcciones o mejoras.")
            print("Este aviso no significa que se haya confirmado una vulnerabilidad.")
        elif latest == 1:
            print("\nEsta es la última versión de este autor en el catálogo local de CodeSeal.")

    elif status == "hash_mismatch":
        print("\n[NO VERIFICADO] El archivo no coincide con la publicación seleccionada.")
        print("No lo consideres auténtico ni íntegro basándote en esta comprobación.")
        expected_hash = result.get("expected_sha256")
        actual_hash = result.get("actual_sha256")
        if expected_hash:
            print(f"SHA-256 esperado:  {expected_hash}")
        if actual_hash:
            print(f"SHA-256 calculado: {actual_hash}")

    else:
        print("\n[NO VERIFICADO] No se ha podido confirmar la autenticidad y la integridad.")
        print("No ejecutes el archivo basándote en esta comprobación.")


def _verify_file(path: Path) -> None:
    """Verifica una ruta ya seleccionada, sin volver a pedirla al usuario."""
    try:
        print("\nLeyendo el archivo y calculando SHA-256...")
        digest = calculate_sha256(path)
    except OSError as error:
        print(f"\nNo se ha podido leer el archivo: {error}")
        return
    except Exception as error:
        _show_error("No se ha podido calcular la huella del archivo.", error)
        return

    try:
        print("Consultando las publicaciones disponibles...")
        releases = find_published_programs()
    except Exception as error:
        _show_error("No se ha podido consultar el catálogo de CodeSeal.", error)
        return

    if not releases:
        print("\nTodavía no hay publicaciones disponibles en el catálogo de CodeSeal.")
        return

    print(f"SHA-256 calculado: {digest}")
    selected_release = _find_release_for_file(releases, digest)
    if selected_release is None:
        return

    try:
        print("\nComprobando firma, manifiesto e integridad...")
        result = verify_program(
            file_path=path,
            release_id=selected_release["id"],
        )
    except (TypeError, ValueError, OSError) as error:
        print(f"\nNo se ha podido completar la verificación: {error}")
        return
    except Exception as error:
        _show_error("Ha ocurrido un problema durante la verificación.", error)
        return

    _show_verification_result(result, selected_release)


def verify_flow() -> None:
    _show_title("VERIFICAR UN ARCHIVO DESCARGADO")
    print("No necesitas crear una cuenta ni iniciar sesión.")
    print("Selecciona el archivo descargado o arrástralo a esta ventana.")
    print("Escribe q o deja la ruta vacía para cancelar.\n")

    path = _ask_path("Archivo que quieres verificar: ")
    if path is not None:
        _verify_file(path)


# ---------------------------------------------------------------------------
# Menú principal
# ---------------------------------------------------------------------------


def _show_menu(user: dict[str, Any] | None) -> None:
    print("\n" + "=" * 64)
    print("                         CODESEAL")
    print("          Integridad y autenticidad de programas")
    print("=" * 64)
    if user is None:
        print("Sesión: no iniciada")
    else:
        print(f"Sesión: {user['username']}")
    print("-" * 64)
    print("1. Crear una cuenta")
    print("2. Iniciar sesión")
    print("3. Publicar un programa (requiere iniciar sesión)")
    print("4. Buscar programas publicados")
    print("5. Verificar un archivo descargado (no requiere cuenta)")
    print("6. Cerrar sesión")
    print("0. Salir")
    print("-" * 64)
    if user is None:
        print("Consejo: puedes verificar un archivo sin registrarte; elige la opción 5.")
    else:
        print("Consejo: para publicar una nueva versión, elige la opción 3.")


def _handle_option(
    option: str, current_user: dict[str, Any] | None
) -> dict[str, Any] | None:
    if option == "1":
        new_user = register_flow()
        return new_user if new_user is not None else current_user

    if option == "2":
        if current_user is not None:
            print(f"\nYa has iniciado sesión como {current_user['username']}.")
            return current_user
        new_user = login_flow()
        return new_user if new_user is not None else current_user

    if option == "3":
        if current_user is None:
            print("\nPara publicar, primero debes iniciar sesión o crear una cuenta.")
            return current_user
        publish_flow(current_user)
        return current_user

    if option == "4":
        search_flow()
        return current_user

    if option == "5":
        verify_flow()
        return current_user

    if option == "6":
        if current_user is None:
            print("\nNo hay ninguna sesión iniciada.")
        else:
            print(f"\nSesión de {current_user['username']} cerrada.")
        return None

    print("\nOpción no válida. Elige una opción del menú (0–6).")
    return current_user


def main() -> None:
    try:
        init_db()
    except Exception as error:
        _show_error("No se ha podido inicializar la base de datos.", error)
        print(f"Ruta de base de datos prevista: {DEFAULT_DB_PATH}")
        return

    current_user: dict[str, Any] | None = None

    while True:
        _show_menu(current_user)
        try:
            option = input("Selecciona una opción: ").strip()
        except EOFError:
            print("\nEntrada finalizada. Hasta pronto.")
            break

        if option == "0":
            print("\nGracias por utilizar CodeSeal. Hasta pronto.")
            break

        try:
            current_user = _handle_option(option, current_user)
        except KeyboardInterrupt:
            print("\n\nOperación cancelada. Volviendo al menú principal...")
        except Exception as error:
            _show_error("Se ha producido un error inesperado en esta operación.", error)



# ---------------------------------------------------------------------------
# Arranque
# ---------------------------------------------------------------------------


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m core.main",
        description="CodeSeal: publicación y verificación de programas.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="muestra información técnica adicional para diagnosticar errores",
    )
    return parser.parse_args(argv)


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.INFO if verbose else logging.CRITICAL,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


if __name__ == "__main__":
    arguments = _parse_args()
    _configure_logging(arguments.verbose)
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n\nEjecución interrumpida. Hasta pronto.")
