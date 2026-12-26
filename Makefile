PYTHON ?= python3
VENV ?= .venv
PY = $(VENV)/bin/python
export PYTHONPATH := src
export OPENBLAS_NUM_THREADS := 1
export OMP_NUM_THREADS := 1
.PHONY: setup test reproduce clean
setup:
	$(PYTHON) -m venv $(VENV)
	$(PY) -m pip install -r requirements.txt
test:
	$(PY) -m pytest -q
reproduce:
	$(PY) scripts/verify_inputs.py
	$(PY) scripts/reproduce.py
clean:
	$(PYTHON) -c "import shutil; shutil.rmtree('.pytest_cache', ignore_errors=True); shutil.rmtree('results/generated', ignore_errors=True)"
