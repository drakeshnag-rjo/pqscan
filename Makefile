.PHONY: setup test lint fmt scan-demo
setup:
	python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]" ruff
test:
	.venv/bin/pytest -q -W ignore::DeprecationWarning
lint:
	.venv/bin/ruff check src tests
fmt:
	.venv/bin/ruff format src tests
scan-demo:
	cd tests/pqserver && go build -o /tmp/pqsrv . && (/tmp/pqsrv -addr 127.0.0.1:9443 & sleep 1; ../../.venv/bin/pqscan tls 127.0.0.1:9443 -v; pkill pqsrv)
