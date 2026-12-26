# Portable: GNU Make on macOS/Linux and on Windows (cmd.exe / Git Bash) alike.
# GNU Make sets OS=Windows_NT on Windows, so the branch below picks the right interpreter.
# On Windows create the venv first and activate it, so `python` is the venv's:
#   python -m venv .venv && .venv\Scripts\activate
# Or name the interpreter per run: make test PY=.venv/Scripts/python.exe
ifeq ($(OS),Windows_NT)
SYS_PY ?= python
PY ?= python
else
SYS_PY ?= python3
PY ?= .venv/bin/python
endif

setup:
	$(SYS_PY) -m venv .venv
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest -q -W ignore::DeprecationWarning

lint:
	$(PY) -m ruff check src tests

fmt:
	$(PY) -m ruff format src tests

scan:
	$(PY) -m pqscan tls example.com -v

# Builds and runs tests/pqserver (needs Go and a PQ-enabled Go toolchain,
# e.g. PQGO=/path/to/pqgo go); scripts/demo.py stops the server on every OS.
scan-demo:
	$(PY) scripts/demo.py

clean:
	$(PY) -c "import pathlib,shutil;[shutil.rmtree(p,ignore_errors=True) for p in ['.venv','src/pqscan.egg-info','.pytest_cache','.ruff_cache','build','dist']];[p.unlink(missing_ok=True) for p in pathlib.Path('.').glob('*.db')]"

.PHONY: setup test lint fmt scan scan-demo clean
