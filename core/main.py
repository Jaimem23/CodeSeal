"""Punto de entrada por terminal de CodeSeal.

Ejecuta este archivo desde la carpeta raíz del proyecto:
    python main.py

La interfaz utiliza la lógica de core/code_seal.py y deja las operaciones
criptográficas y SQL en sus módulos correspondientes.
"""

from __future__ import annotations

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
from database.database import DEFAULT_DB_PATH, init_db


def _pause() -> None:
    input("\nPulsa Enter para continuar...")


def _ask_non_empty(prompt: str) -> str:
    """Pide un texto obligatorio."""
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("Este campo no puede estar vacío.")


def _show_title(title: str) -> None:
    print("\n" + "=" * 64)
    print(f" {title}")
    print("=" * 64)


def _show_release_list(releases: list[dict[str, Any]]) -> None:
    """Muestra las publicaciones disponibles."""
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
        if latest == 1:
            status = "Última"
        elif latest == 0:
            status = "Anterior"
        else:
            status = "No disponible"

        print(
            f"{release.get('id', '?'):<6} "
            f"{program:<22} "
            f"{version:<12} "
            f"{author:<18} "
            f"{status}"
        )


def register_flow() -> None:
    _show_title("REGISTRO DE USUARIO")
    username = _ask_non_empty("Nombre de usuario: ")
    password = getpass("Contraseña: ")
    confirmation = getpass("Repite la contraseña: ")

    try:
        user_id = register_user(username, password, confirmation)
    except (AuthenticationError, TypeError, ValueError) as error:
        print(f"\nNo se ha podido completar el registro: {error}")
        return
    except Exception as error:
        print(f"\nHa ocurrido un error durante el registro: {error}")
        return

    print(f"\nUsuario registrado correctamente. Tu identificador es {user_id}.")
    print("Ya puedes iniciar sesión para publicar programas.")


def login_flow() -> dict[str, Any] | None:
    _show_title("INICIAR SESIÓN")
    username = _ask_non_empty("Nombre de usuario: ")
    password = getpass("Contraseña: ")

    try:
        user = login_user(username, password)
    except AuthenticationError:
        print("\nUsuario o contraseña incorrectos.")
        return None
    except (TypeError, ValueError) as error:
        print(f"\nNo se ha podido iniciar sesión: {error}")
        return None
    except Exception as error:
        print(f"\nHa ocurrido un error durante el inicio de sesión: {error}")
        return None

    print(f"\nSesión iniciada. Bienvenido/a, {user['username']}.")
    return user


def publish_flow(user: dict[str, Any]) -> None:
    _show_title("PUBLICAR UN PROGRAMA")
    file_path = _ask_non_empty("Ruta del archivo que quieres publicar: ")
    path = Path(file_path).expanduser()

    if not path.exists():
        print("\nNo existe el archivo indicado.")
        return
    if not path.is_file():
        print("\nLa ruta indicada no corresponde a un archivo.")
        return

    program_name = _ask_non_empty("Nombre del programa: ")
    version = _ask_non_empty("Versión (por ejemplo, 1.0.0): ")

    # Se vuelve a pedir la contraseña para desbloquear la clave privada.
    # La contraseña y la clave privada no se guardan en la sesión.
    password = getpass("Contraseña para desbloquear tu clave de firma: ")

    try:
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
        print(f"\nHa ocurrido un error durante la publicación: {error}")
        return
    finally:
        # No mantenemos referencias a la clave en la interfaz más tiempo del
        # necesario. Esto no equivale a un borrado seguro de memoria.
        if "private_key" in locals():
            del private_key
        password = ""

    print("\n¡Programa publicado correctamente!")
    print(f"Identificador de publicación: {publication['release_id']}")
    print(f"Programa: {publication['program_name']}")
    print(f"Versión: {publication['version']}")
    print(f"Archivo: {publication['filename']}")
    print(f"SHA-256: {publication['sha256']}")
    print(f"Tamaño: {publication['file_size_bytes']} bytes")
    print(f"Última versión: {'Sí' if publication['ultima_version'] else 'No'}")


def search_flow() -> list[dict[str, Any]]:
    _show_title("BUSCAR PROGRAMAS PUBLICADOS")
    program_name = input(
        "Nombre del programa (deja vacío para mostrar todos): "
    ).strip()
    version = input("Versión concreta (opcional): ").strip()

    try:
        releases = find_published_programs(
            program_name=program_name or None,
            version=version or None,
        )
    except Exception as error:
        print(f"\nNo se ha podido realizar la búsqueda: {error}")
        return []

    _show_release_list(releases)
    return releases


def verify_flow() -> None:
    _show_title("VERIFICAR UN PROGRAMA DESCARGADO")
    program_name = input(
        "Nombre del programa que quieres buscar "
        "(deja vacío para mostrar todos): "
    ).strip()

    try:
        releases = find_published_programs(program_name=program_name or None)
    except Exception as error:
        print(f"\nNo se ha podido consultar el catálogo: {error}")
        return

    if not releases:
        print("\nNo hay publicaciones que puedas seleccionar.")
        return

    _show_release_list(releases)

    try:
        release_id = int(input("\nID de la publicación que quieres comprobar: ").strip())
    except ValueError:
        print("\nDebes introducir un ID numérico.")
        return

    selected_release = next(
        (release for release in releases if release.get("id") == release_id),
        None,
    )
    if selected_release is None:
        print("\nEse ID no aparece en los resultados de búsqueda.")
        return

    file_path = _ask_non_empty("\nRuta del archivo descargado: ")

    try:
        result = verify_program(file_path=file_path, release_id=release_id)
    except (TypeError, ValueError, OSError) as error:
        print(f"\nNo se ha podido completar la verificación: {error}")
        return
    except Exception as error:
        print(f"\nHa ocurrido un error durante la verificación: {error}")
        return

    print("\nResultado de la verificación")
    print("-" * 64)
    print(result.get("message", "La verificación ha terminado."))
    print(f"Estado: {result.get('status', 'desconocido')}")

    if result.get("status") == "verified":
        print("\n[CORRECTO] La firma, el manifiesto y el archivo coinciden.")
        print(f"Programa: {result.get('program_name')}")
        print(f"Versión verificada: {result.get('version')}")
        print(f"Autor: {result.get('username')}")
        print(f"SHA-256: {result.get('sha256')}")

        # ultima_version se calcula en SQLite para cada publicación
        # (autor + nombre del programa); no forma parte de la firma.
        if selected_release.get("ultima_version") == 0:
            
            print("[AVISO DE VERSIÓN ANTIGUA]")
            print(
                "El archivo se ha verificado correctamente, pero esta no es "
                "la última versión publicada por este autor para este programa."
            )
            print(
                "Las versiones antiguas pueden contener vulnerabilidades que "
                "se hayan corregido en versiones posteriores."
            )
            print(
                "Se recomienda consultar las actualizaciones a la versión más reciente desde una fuente oficial"
                ". Este aviso no significa, por sí solo, que se "
                "haya confirmado una vulnerabilidad en esta versión."
            )
            
        elif selected_release.get("ultima_version") == 1:
            print(
                "\n[INFORMACIÓN] Es la última versión publicada por este autor "
                "para este programa, según el catálogo local de CodeSeal."
            )

    elif result.get("status") == "hash_mismatch":
        print(
            "\n[ALERTA] El archivo no coincide con el publicado. "
            "No debe considerarse verificado."
        )
        expected_hash = result.get("expected_sha256")
        actual_hash = result.get("actual_sha256")
        if expected_hash:
            print(f"SHA-256 esperado:  {expected_hash}")
        if actual_hash:
            print(f"SHA-256 calculado: {actual_hash}")

    else:
        print(
            "\n[NO VERIFICADO] No se ha podido confirmar la autenticidad e "
            "integridad del archivo. No lo ejecutes basándote en esta comprobación."
        )


def _show_menu(user: dict[str, Any] | None) -> None:
    print("\n" + "=" * 64)
    print("                         CODESEAL")
    print("       Verificación de integridad y autenticidad")
    print("=" * 64)
    if user is None:
        print("Sesión: no iniciada")
    else:
        print(f"Sesión: {user['username']}")
    print("-" * 64)
    print("1. Registrarse")
    print("2. Iniciar sesión")
    print("3. Publicar un programa (requiere iniciar sesión)")
    print("4. Buscar programas publicados")
    print("5. Verificar un programa descargado")
    print("6. Cerrar sesión")
    print("0. Salir")
    print("-" * 64)


def main() -> None:
    """Inicializa SQLite y ejecuta el menú principal."""
    try:
        init_db()
    except Exception as error:
        print(f"No se ha podido inicializar la base de datos: {error}")
        print(f"Ruta de base de datos prevista: {DEFAULT_DB_PATH}")
        return

    current_user: dict[str, Any] | None = None

    while True:
        _show_menu(current_user)
        option = input("Selecciona una opción: ").strip()

        if option == "1":
            register_flow()
            _pause()

        elif option == "2":
            if current_user is not None:
                print(f"\nYa has iniciado sesión como {current_user['username']}.")
            else:
                current_user = login_flow()
            _pause()

        elif option == "3":
            if current_user is None:
                print("\nPara publicar un programa primero debes iniciar sesión.")
            else:
                publish_flow(current_user)
            _pause()

        elif option == "4":
            search_flow()
            _pause()

        elif option == "5":
            verify_flow()
            _pause()

        elif option == "6":
            if current_user is None:
                print("\nNo hay ninguna sesión iniciada.")
            else:
                print(f"\nSesión de {current_user['username']} cerrada.")
                current_user = None
            _pause()

        elif option == "0":
            print("\nGracias por utilizar CodeSeal.")
            break

        else:
            print("\nOpción no válida. Selecciona una de las opciones del menú.")
            _pause()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nEjecución interrumpida. Hasta pronto.")
