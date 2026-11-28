"""Pruebas de la interfaz CLI de CodeSeal.

Ejecutar desde la raíz del proyecto:
    python -m pytest tests/test_main.py -v

Las dependencias externas se sustituyen con monkeypatch: estas pruebas no
escriben en la BD real ni utilizan claves criptográficas reales.
"""
import logging

import pytest
import core.main as cli


def feed_inputs(monkeypatch, *values):
    values = iter(values)

    def fake_input(prompt=""):
        try:
            return next(values)
        except StopIteration:
            raise AssertionError(f"Faltan respuestas de prueba para: {prompt}")

    monkeypatch.setattr("builtins.input", fake_input)


# Entradas y selección -------------------------------------------------------

def test_ask_required_retries_empty_value(monkeypatch, capsys):
    feed_inputs(monkeypatch, "   ", "demo")
    assert cli._ask_required("Nombre: ") == "demo"
    assert "campo es obligatorio" in capsys.readouterr().out


def test_ask_required_q_cancels(monkeypatch):
    feed_inputs(monkeypatch, "q")
    assert cli._ask_required("Nombre: ") is None


def test_ask_with_default_accepts_default(monkeypatch):
    feed_inputs(monkeypatch, "")
    assert cli._ask_with_default("Nombre", "demo") == "demo"


def test_ask_yes_no_retries_invalid_answer(monkeypatch, capsys):
    feed_inputs(monkeypatch, "quizá", "n")
    assert cli._ask_yes_no("¿Continuar?") is False
    assert "Responde s" in capsys.readouterr().out


def test_clean_path_text_removes_quotes():
    assert cli._clean_path_text('  "demo file.bin"  ') == "demo file.bin"


def test_ask_path_retries_missing_file(monkeypatch, tmp_path, capsys):
    target = tmp_path / "demo.bin"
    target.write_bytes(b"data")
    feed_inputs(monkeypatch, str(tmp_path / "missing.bin"), f'"{target}"')
    assert cli._ask_path("Archivo: ") == target
    assert "No se encuentra el archivo" in capsys.readouterr().out


def test_ask_path_rejects_directory(monkeypatch, tmp_path, capsys):
    target = tmp_path / "demo.bin"
    target.write_bytes(b"data")
    feed_inputs(monkeypatch, str(tmp_path), str(target))
    assert cli._ask_path("Archivo: ") == target
    assert "no corresponde a un archivo" in capsys.readouterr().out


def test_choose_release_retries_invalid_id(monkeypatch, capsys):
    releases = [{"id": 1}, {"id": 2}]
    feed_inputs(monkeypatch, "99", "2")
    assert cli._choose_release(releases, "ID: ")["id"] == 2
    assert "Ese ID no aparece" in capsys.readouterr().out


def test_show_release_list_empty(capsys):
    cli._show_release_list([])
    assert "No se han encontrado publicaciones" in capsys.readouterr().out


def test_show_release_list_shows_statuses(capsys):
    cli._show_release_list([
        {"id": 1, "program_name": "demo", "version": "1.0", "author_username": "alice", "ultima_version": 1},
        {"id": 2, "program_name": "demo", "version": "0.9", "author_username": "alice", "ultima_version": 0},
        {"id": 3, "program_name": "otro", "version": "1.0", "author_username": "bob", "ultima_version": None},
    ])
    output = capsys.readouterr().out
    assert all(word in output for word in ("Última", "Anterior", "No disponible"))


# Registro e inicio de sesión -----------------------------------------------

def test_register_flow_registers_then_logs_in(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    passwords = iter(("password-segura", "password-segura"))
    monkeypatch.setattr(cli, "getpass", lambda prompt="": next(passwords))
    calls = []
    monkeypatch.setattr(cli, "register_user", lambda *a: calls.append(("register", a)) or 7)
    monkeypatch.setattr(cli, "login_user", lambda *a: calls.append(("login", a)) or {"id": 7, "username": "alice"})

    user = cli.register_flow()
    assert user == {"id": 7, "username": "alice"}
    assert calls[0] == ("register", ("alice", "password-segura", "password-segura"))
    assert calls[1] == ("login", ("alice", "password-segura"))
    assert "Cuenta creada correctamente" in capsys.readouterr().out


def test_register_flow_handles_validation_error(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    passwords = iter(("password", "password"))
    monkeypatch.setattr(cli, "getpass", lambda prompt="": next(passwords))
    monkeypatch.setattr(cli, "register_user", lambda *a: (_ for _ in ()).throw(ValueError("inválido")))
    assert cli.register_flow() is None
    assert "No se ha podido completar el registro" in capsys.readouterr().out


def test_register_flow_reports_auto_login_failure(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    passwords = iter(("password-segura", "password-segura"))
    monkeypatch.setattr(cli, "getpass", lambda prompt="": next(passwords))
    monkeypatch.setattr(cli, "register_user", lambda *a: 7)
    monkeypatch.setattr(cli, "login_user", lambda *a: (_ for _ in ()).throw(RuntimeError("fallo")))
    assert cli.register_flow() is None
    assert "iniciar sesión automáticamente" in capsys.readouterr().out


def test_login_flow_success(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(cli, "login_user", lambda *a: {"id": 1, "username": "alice"})
    assert cli.login_flow()["username"] == "alice"
    assert "Sesión iniciada" in capsys.readouterr().out


def test_login_flow_handles_authentication_error(monkeypatch, capsys):
    feed_inputs(monkeypatch, "alice")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "wrong")
    monkeypatch.setattr(cli, "login_user", lambda *a: (_ for _ in ()).throw(cli.AuthenticationError()))
    assert cli.login_flow() is None
    assert "incorrectos" in capsys.readouterr().out


# Publicación ----------------------------------------------------------------

def test_publish_flow_uses_existing_api_and_can_skip_verification(monkeypatch, tmp_path, capsys):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"contenido")
    feed_inputs(monkeypatch, str(file_path), "", "1.0.0")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: [])
    monkeypatch.setattr(cli, "get_author_private_key", lambda *args: b"K" * 32)
    captured = {}

    def publish(**kwargs):
        captured.update(kwargs)
        return {"release_id": 5, "program_name": "demo", "version": "1.0.0",
                "filename": "demo.bin", "sha256": "a" * 64,
                "file_size_bytes": 9, "ultima_version": 1}

    monkeypatch.setattr(cli, "publish_program", publish)
    monkeypatch.setattr(cli, "_ask_yes_no", lambda *a, **k: False)
    monkeypatch.setattr(cli, "_verify_file", lambda path: pytest.fail("No debía verificar"))
    cli.publish_flow({"id": 1, "username": "alice"})

    assert captured == {"file_path": file_path, "author_id": 1, "program_name": "demo",
                        "version": "1.0.0", "private_key_bytes": b"K" * 32}
    assert "ID de publicación: 5" in capsys.readouterr().out


def test_publish_flow_calls_verification_when_user_accepts(monkeypatch, tmp_path):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"data")
    feed_inputs(monkeypatch, str(file_path), "", "1.0")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: [])
    monkeypatch.setattr(cli, "get_author_private_key", lambda *args: b"K")
    monkeypatch.setattr(cli, "publish_program", lambda **kwargs: {
        "release_id": 1, "program_name": "demo", "version": "1.0",
        "filename": "demo.bin", "sha256": "a" * 64,
        "file_size_bytes": 4, "ultima_version": 1})
    monkeypatch.setattr(cli, "_ask_yes_no", lambda *a, **k: True)
    verified = []
    monkeypatch.setattr(cli, "_verify_file", lambda path: verified.append(path))
    cli.publish_flow({"id": 1, "username": "alice"})
    assert verified == [file_path]


def test_publish_flow_handles_publish_error(monkeypatch, tmp_path, capsys):
    file_path = tmp_path / "demo.bin"
    file_path.write_bytes(b"data")
    feed_inputs(monkeypatch, str(file_path), "", "1.0")
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "password")
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: [])
    monkeypatch.setattr(cli, "get_author_private_key", lambda *args: b"K")
    monkeypatch.setattr(cli, "publish_program", lambda **kwargs: (_ for _ in ()).throw(ValueError("fallo")))
    cli.publish_flow({"id": 1, "username": "alice"})
    assert "No se ha podido publicar el programa" in capsys.readouterr().out


# Búsqueda -------------------------------------------------------------------

def test_search_flow_passes_filters(monkeypatch):
    feed_inputs(monkeypatch, "demo", "2.0")
    calls = []
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: calls.append(kwargs) or [])
    monkeypatch.setattr(cli, "_show_release_list", lambda releases: None)
    assert cli.search_flow() == []
    assert calls == [{"program_name": "demo", "version": "2.0"}]


def test_search_flow_handles_error(monkeypatch, capsys):
    feed_inputs(monkeypatch, "", "")
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: (_ for _ in ()).throw(RuntimeError("fallo")))
    assert cli.search_flow() == []
    assert "No se ha podido realizar la búsqueda" in capsys.readouterr().out


# Verificación ----------------------------------------------------------------

def test_find_release_for_file_selects_unique_hash(capsys):
    release = {"id": 1, "sha256": "a" * 64}
    assert cli._find_release_for_file([release], "A" * 64) == release
    assert "Coincidencia encontrada" in capsys.readouterr().out


def test_find_release_for_file_handles_multiple_matches(monkeypatch):
    releases = [{"id": 1, "sha256": "a" * 64}, {"id": 2, "sha256": "a" * 64}]
    monkeypatch.setattr(cli, "_choose_release", lambda items, prompt: items[1])
    assert cli._find_release_for_file(releases, "a" * 64)["id"] == 2


def test_find_release_for_file_allows_manual_choice_without_hash_match(monkeypatch, capsys):
    releases = [{"id": 1, "sha256": "b" * 64}]
    monkeypatch.setattr(cli, "_choose_release", lambda items, prompt: items[0])
    assert cli._find_release_for_file(releases, "a" * 64)["id"] == 1
    assert "no coincide con ninguna publicación" in capsys.readouterr().out


def test_verify_file_stops_if_catalog_empty(monkeypatch, tmp_path, capsys):
    path = tmp_path / "download.bin"
    path.write_bytes(b"data")
    monkeypatch.setattr(cli, "calculate_sha256", lambda path: "a" * 64)
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: [])
    cli._verify_file(path)
    assert "Todavía no hay publicaciones" in capsys.readouterr().out


def test_verify_file_calls_verify_program_with_expected_arguments(monkeypatch, tmp_path, capsys):
    path = tmp_path / "download.bin"
    path.write_bytes(b"data")
    release = {"id": 8, "sha256": "a" * 64, "ultima_version": 1}
    calls = []
    monkeypatch.setattr(cli, "calculate_sha256", lambda file: "a" * 64)
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: [release])
    monkeypatch.setattr(cli, "verify_program", lambda **kwargs: calls.append(kwargs) or {
        "valid": True, "status": "verified", "message": "correcto",
        "program_name": "demo", "version": "1.0", "username": "alice",
        "sha256": "a" * 64, "ultima_version": 1})
    cli._verify_file(path)
    assert calls == [{"file_path": path, "release_id": 8}]
    assert "[VERIFICADO]" in capsys.readouterr().out


def test_verify_file_displays_hash_mismatch(monkeypatch, tmp_path, capsys):
    path = tmp_path / "download.bin"
    path.write_bytes(b"data")
    release = {"id": 8, "sha256": "b" * 64, "ultima_version": 1}
    monkeypatch.setattr(cli, "calculate_sha256", lambda file: "a" * 64)
    monkeypatch.setattr(cli, "find_published_programs", lambda **kwargs: [release])
    monkeypatch.setattr(cli, "_choose_release", lambda releases, prompt: releases[0])
    monkeypatch.setattr(cli, "verify_program", lambda **kwargs: {
        "valid": False, "status": "hash_mismatch", "message": "no coincide",
        "expected_sha256": "b" * 64, "actual_sha256": "a" * 64})
    cli._verify_file(path)
    output = capsys.readouterr().out
    assert "[NO VERIFICADO]" in output
    assert "SHA-256 esperado" in output
    assert "SHA-256 calculado" in output


def test_show_verification_result_warns_for_old_version(capsys):
    cli._show_verification_result({
        "status": "verified", "message": "correcto", "program_name": "demo",
        "version": "1.0", "username": "alice", "sha256": "a" * 64,
        "ultima_version": 0}, {"id": 1, "ultima_version": 0})
    output = capsys.readouterr().out
    assert "[VERIFICADO]" in output
    assert "AVISO" in output
    assert "no significa que se haya confirmado una vulnerabilidad" in output


def test_show_verification_result_displays_generic_failure(capsys):
    cli._show_verification_result({"status": "invalid_signature", "message": "firma incorrecta"}, {"id": 1})
    output = capsys.readouterr().out
    assert "[NO VERIFICADO]" in output
    assert "No ejecutes el archivo" in output


def test_verify_flow_cancels_on_q(monkeypatch):
    feed_inputs(monkeypatch, "q")
    monkeypatch.setattr(cli, "calculate_sha256", lambda path: pytest.fail("No debía calcular hash"))
    cli.verify_flow()


# Menú y argumentos ----------------------------------------------------------

def test_handle_option_blocks_publish_without_login(capsys):
    assert cli._handle_option("3", None) is None
    assert "primero debes iniciar sesión" in capsys.readouterr().out


def test_handle_option_preserves_session_if_login_fails(monkeypatch):
    user = {"id": 1, "username": "alice"}
    monkeypatch.setattr(cli, "login_flow", lambda: None)
    assert cli._handle_option("2", user) == user


def test_main_exits_from_menu(monkeypatch, capsys):
    feed_inputs(monkeypatch, "0")
    monkeypatch.setattr(cli, "init_db", lambda: None)
    cli.main()
    assert "Gracias por utilizar CodeSeal" in capsys.readouterr().out


def test_main_handles_database_initialization_error(monkeypatch, capsys):
    monkeypatch.setattr(cli, "init_db", lambda: (_ for _ in ()).throw(RuntimeError("sin conexión")))
    cli.main()
    output = capsys.readouterr().out
    assert "No se ha podido inicializar la base de datos" in output
    assert "Ruta de base de datos prevista" in output


def test_main_reports_invalid_menu_option(monkeypatch, capsys):
    feed_inputs(monkeypatch, "incorrecta", "0")
    monkeypatch.setattr(cli, "init_db", lambda: None)
    cli.main()
    assert "Opción no válida" in capsys.readouterr().out


def test_parse_args_supports_verbose():
    assert cli._parse_args(["--verbose"]).verbose is True
    assert cli._parse_args([]).verbose is False


def test_configure_logging_uses_expected_levels(monkeypatch):
    calls = []
    monkeypatch.setattr(cli.logging, "basicConfig", lambda **kwargs: calls.append(kwargs))
    cli._configure_logging(True)
    cli._configure_logging(False)
    assert calls[0]["level"] == logging.INFO
    assert calls[1]["level"] == logging.CRITICAL
