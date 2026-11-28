
# ==========================================
# CodeSeal - Automatización del proyecto
# ==========================================

PYTHON ?= python3
VENV_DIR = .venv
VENV_PYTHON = $(VENV_DIR)/bin/python

.PHONY: help install install-dev run test coverage clean

# Mostrar los comandos disponibles
help:
	@echo "CodeSeal - Comandos disponibles:"
	@echo "  make install      Instalar dependencias"
	@echo "  make install-dev  Instalar dependencias de desarrollo"
	@echo "  make run          Ejecutar CodeSeal"
	@echo "  make test         Ejecutar todos los tests"
	@echo "  make coverage     Ejecutar tests con cobertura"
	@echo "  make clean        Eliminar entorno virtual y archivos temporales"

# Crear el entorno virtual
$(VENV_PYTHON):
	$(PYTHON) -m venv $(VENV_DIR)
	$(VENV_PYTHON) -m pip install --upgrade pip

# Instalar dependencias del proyecto
install: $(VENV_PYTHON)
	$(VENV_PYTHON) -m pip install -r requirements.txt

# Instalar herramientas para desarrollo y pruebas
install-dev: install
	$(VENV_PYTHON) -m pip install pytest pytest-cov

# Ejecutar la aplicación
run: install
	$(VENV_PYTHON) -m core.main

# Ejecutar todos los tests
test: install-dev
	$(VENV_PYTHON) -m pytest -v

# Ejecutar tests y mostrar cobertura
coverage: install-dev
	$(VENV_PYTHON) -m pytest --cov=auth --cov=core --cov=cripto --cov=database --cov-report=term-missing

# Limpiar archivos temporales (conserva la base de datos)
clean:
	rm -rf $(VENV_DIR) .pytest_cache .coverage htmlcov
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
