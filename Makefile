.PHONY: setup demo test lint clean

PY ?= python3
ARTIFACTS_DIR ?= artifacts
export PYTHONPATH := src

setup:
	@$(PY) -c "import sys; assert sys.version_info >= (3, 11), sys.version"
	@mkdir -p "$(ARTIFACTS_DIR)"

demo: setup
	@$(PY) -m portfolio_proof report --examples examples/good --out "$(ARTIFACTS_DIR)/report.md" --json-out "$(ARTIFACTS_DIR)/validation.json"
	@printf '\nGenerated: %s\n' "$(ARTIFACTS_DIR)/report.md"

test: setup
	@$(PY) -m unittest discover -s tests -p 'test_*.py' -v

lint: setup
	@$(PY) -m compileall -q src
	@$(PY) -m portfolio_proof scan-secrets --paths .
	@$(PY) -m portfolio_proof validate --examples examples/good --quiet

clean:
	@rm -rf "$(ARTIFACTS_DIR)"
