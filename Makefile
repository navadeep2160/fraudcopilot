PYTHON ?= python3
VENV ?= .venv
PY = $(VENV)/bin/python
export PYTHONPATH := src
export OPENBLAS_NUM_THREADS := 1
export OMP_NUM_THREADS := 1
.PHONY: setup test reproduce clean quality status
setup:
	$(PYTHON) -m venv $(VENV)
	$(PY) -m pip install -r requirements.txt
test:
	$(PY) -m pytest -q --junitxml=results/test.xml
reproduce:
	$(PY) scripts/verify_inputs.py
	$(PY) scripts/reproduce.py
clean:
	$(PYTHON) -c "import shutil; shutil.rmtree('.pytest_cache', ignore_errors=True); shutil.rmtree('results/generated', ignore_errors=True)"
quality:
	$(VENV)/bin/ruff check src scripts tests --select E9,F63,F7,F82
	$(VENV)/bin/mypy --ignore-missing-imports --follow-imports=silent --check-untyped-defs src/fraudcopilot/eval src/fraudcopilot/features src/fraudcopilot/metadata src/fraudcopilot/dyn src/fraudcopilot/cases src/fraudcopilot/llm src/fraudcopilot/routing.py
status:
	$(PY) scripts/build_status.py
