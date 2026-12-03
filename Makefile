.PHONY: help test lint compile js check run cli mcp docs web web-build clean

help:
	@echo "The Big Brother VX.2"
	@echo "  make test      Run the test suite"
	@echo "  make lint      Ruff on the VX.2 core"
	@echo "  make compile   Byte-compile the package"
	@echo "  make js        Check the VX.2 console JavaScript"
	@echo "  make check     test + lint + compile + js"
	@echo "  make run       Run the FastAPI app on :8000"
	@echo "  make cli       Show the CLI help"
	@echo "  make mcp       Serve MCP over stdio"
	@echo "  make web       Run the VX.3 React console dev server"
	@echo "  make web-build Build the React console into static/v3"
	@echo "  make docs      Build the MkDocs site"

test:
	python3 -m pytest -q

lint:
	python3 -m ruff check the_big_brother/core the_big_brother/cli the_big_brother/mcp the_big_brother/api the_big_brother/tools tests/test_core.py

compile:
	python3 -m compileall -q the_big_brother

js:
	@for file in the_big_brother/gui/static/js/*.js; do \
		node --check "$$file" || exit 1; \
	done

check: test lint compile js

run:
	python3 -m uvicorn the_big_brother.gui.main:app --host 0.0.0.0 --port 8000 --reload

cli:
	python3 -m the_big_brother.cli.main --help

mcp:
	python3 -m the_big_brother.mcp.server

web:
	cd web && npm run dev

web-build:
	cd web && npm ci --no-audit --no-fund && npm run typecheck && npm run build
	rm -rf the_big_brother/gui/static/v3
	cp -R web/dist the_big_brother/gui/static/v3

docs:
	python3 -m mkdocs serve

clean:
	rm -rf .pytest_cache .ruff_cache .mypy_cache htmlcov .coverage site
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
