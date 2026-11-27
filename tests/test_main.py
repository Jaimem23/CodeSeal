import pytest

import core.main as cli


def feed_inputs(monkeypatch, *values):
    iterator = iter(values)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(iterator))


def test_ask_non_empty_retries_empty_value(monkeypatch, capsys):
    feed_inputs(monkeypatch, "   ", "demo")

    result = cli._ask_non_empty("Nombre: ")

    assert result == "demo"
    assert "no puede estar vacío" in capsys.readouterr().out


def test_show_release_list_empty(capsys):
    cli._show_release_list([])

    assert "No se han encontrado" in capsys.readouterr().out


def test_show_release_list_displays_all_statuses(capsys):
    releases = [
        {"id": 1, "program_name": "demo", "version": "1.0",
         "author_username": "alice", "ultima_version": 1},
        {"id": 2, "program_name": "demo", "version": "0.9",
         "author_username": "alice", "ultima_version": 0},
        {"id": 3, "program_name": "otro", "version": "1.0",
         "author_username": "bob", "ultima_version": None},
    ]

    cli._show_release_list(releases)
    output = capsys.readouterr().out

    assert "Última" in output
    assert "Anterior" in output
    assert "No disponible" in output


def test_register_flow_success(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(cli, "register_user", lambda *args: 7)

    cli.register_flow()

    assert "registrado correctamente" in capsys.readouterr().out


def test_register_flow_handles_validation_error(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(
        cli, "register_user",
        lambda *args: (_ for _ in ()).throw(ValueError("datos inválidos")),
    )

    cli.register_flow()

    assert "No se ha podido completar el registro" in capsys.readouterr().out


def test_login_flow_success(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(
        cli, "login_user",
        lambda *args: {"id": 1, "username": "alice"},
    )

    user = cli.login_flow()

    assert user["username"] == "alice"
    assert "Sesión iniciada" in capsys.readouterr().out


def test_login_flow_handles_authentication_error(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "wrong")
    monkeypatch.setattr(
        cli, "login_user",
        lambda *args: (_ for _ in ()).throw(cli.AuthenticationError()),
    )

    assert cli.login_flow() is None
    assert "incorrectos" in capsys.readouterr().out


def test_publish_flow_rejects_missing_file(monkeypatch, capsys, tmp_path):
    feed_inputs(monkeypatch, str(tmp_path / "missing.bin"))

    cli.publish_flow({"id": 1, "username": "alice"})

    assert "No existe el archivo" in capsys.readouterr().out


def test_publish_flow_rejects_directory(monkeypatch, capsys, tmp_path):
    feed_inputs(monkeypatch, str(tmp_path))

    cli.publish_flow({"id": 1, "username": "alice"})

    assert "no corresponde a un archivo" in capsys.readouterr().out


def test_publish_flow_success(monkeypatch, capsys, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")

    feed_inputs(
        monkeypatch,
        str(file_path),
        "demo",
        "1.0",
    )
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(cli, "get_author_private_key", lambda *args: b"K" * 32)
    monkeypatch.setattr(
        cli,
        "publish_program",
        lambda **kwargs: {
            "release_id": 5,
            "program_name": "demo",
            "version": "1.0",
            "filename": "demo.bin",
            "sha256": "a" * 64,
            "file_size_bytes": 9,
            "ultima_version": 1,
        },
    )

    cli.publish_flow({"id": 1, "username": "alice"})

    output = capsys.readouterr().out
    assert "publicado correctamente" in output
    assert "Identificador de publicación: 5" in output


def test_search_flow_handles_exception(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "")
    monkeypatch.setattr(
        cli, "find_published_programs",
        lambda **kwargs: (_ for _ in ()).throw(RuntimeError("fallo")),
    )

    assert cli.search_flow() == []
    assert "No se ha podido realizar la búsqueda" in capsys.readouterr().out


def test_verify_flow_returns_when_no_releases(monkeypatch, capsys):
    feed_inputs(monkeypatch, "")
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: [])

    cli.verify_flow()

    assert "No hay publicaciones" in capsys.readouterr().out


def test_verify_flow_rejects_non_numeric_id(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "abc")
    monkeypatch.setattr(
        cli, "find_published_programs",
        lambda **kwargs: [{"id": 1, "ultima_version": 1}],
    )

    cli.verify_flow()

    assert "ID numérico" in capsys.readouterr().out


def test_verify_flow_rejects_unknown_id(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "99")
    monkeypatch.setattr(
        cli, "find_published_programs",
        lambda **kwargs: [{"id": 1, "ultima_version": 1}],
    )

    cli.verify_flow()

    assert "no aparece en los resultados" in capsys.readouterr().out


def test_verify_flow_handles_verification_exception(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "1", "demo.bin")
    monkeypatch.setattr(
        cli, "find_published_programs",
        lambda **kwargs: [{"id": 1, "ultima_version": 1}],
    )
    monkeypatch.setattr(cli, "_ask_non_empty", lambda prompt: "demo.bin")
    monkeypatch.setattr(
        cli, "verify_program",
        lambda **kwargs: (_ for _ in ()).throw(OSError("fallo de lectura")),
    )

    cli.verify_flow()

    assert "No se ha podido completar la verificación" in capsys.readouterr().out


def test_verify_flow_displays_old_version_warning(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "1", "demo.bin")
    monkeypatch.setattr(
        cli, "find_published_programs",
        lambda **kwargs: [{
            "id": 1,
            "ultima_version": 0,
        }],
    )
    monkeypatch.setattr(
        cli, "verify_program",
        lambda **kwargs: {
            "valid": True,
            "status": "verified",
            "message": "correcto",
            "program_name": "demo",
            "version": "1.0",
            "username": "alice",
            "sha256": "a" * 64,
        },
    )

    cli.verify_flow()

    assert "AVISO DE VERSIÓN ANTIGUA" in capsys.readouterr().out


def test_verify_flow_displays_hash_mismatch(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "1", "demo.bin")
    monkeypatch.setattr(
        cli, "find_published_programs",
        lambda **kwargs: [{"id": 1, "ultima_version": 1}],
    )
    monkeypatch.setattr(
        cli, "verify_program",
        lambda **kwargs: {
            "valid": False,
            "status": "hash_mismatch",
            "message": "no coincide",
            "expected_sha256": "a" * 64,
            "actual_sha256": "b" * 64,
        },
    )

    cli.verify_flow()

    output = capsys.readouterr().out
    assert "ALERTA" in output
    assert "SHA-256 esperado" in output
    assert "SHA-256 calculado" in output


def test_verify_flow_displays_generic_failure(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "1", "demo.bin")
    monkeypatch.setattr(
        cli, "find_published_programs",
        lambda **kwargs: [{"id": 1, "ultima_version": 1}],
    )
    monkeypatch.setattr(
        cli, "verify_program",
        lambda **kwargs: {
            "valid": False,
            "status": "invalid_signature",
            "message": "firma incorrecta",
        },
    )

    cli.verify_flow()

    assert "NO VERIFICADO" in capsys.readouterr().out


def test_main_handles_database_initialization_error(monkeypatch, capsys):
    monkeypatch.setattr(
        cli, "init_db",
        lambda: (_ for _ in ()).throw(RuntimeError("sin conexión")),
    )

    cli.main()

    output = capsys.readouterr().out
    assert "No se ha podido inicializar" in output
    assert "Ruta de base de datos prevista" in output


def test_main_exits_from_menu(monkeypatch, capsys):
    feed_inputs(monkeypatch, "0")
    monkeypatch.setattr(cli, "init_db", lambda: None)

    cli.main()

    assert "Gracias por utilizar CodeSeal" in capsys.readouterr().out


def test_main_blocks_publish_without_login(monkeypatch, capsys):
    feed_inputs(monkeypatch, "3", "", "0")
    monkeypatch.setattr(cli, "init_db", lambda: None)

    cli.main()

    assert "primero debes iniciar sesión" in capsys.readouterr().out


def test_main_reports_invalid_menu_option(monkeypatch, capsys):
    feed_inputs(monkeypatch, "opcion-invalida", "", "0")
    monkeypatch.setattr(cli, "init_db", lambda: None)

    cli.main()

    assert "Opción no válida" in capsys.readouterr().out