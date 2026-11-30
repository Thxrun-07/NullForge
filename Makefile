PYTHON ?= python

.PHONY: demo test doctor benchmark verify install

install:
	pip install -r requirements.txt
	pip install --no-build-isolation --no-deps -e .

demo:
	$(PYTHON) -m nullforge demo --fixture vuln_sqli --offline

doctor:
	$(PYTHON) -m nullforge doctor

test:
	$(PYTHON) -m pytest -q -rs

benchmark:
	$(PYTHON) scripts/run_benchmarks.py

verify:
	$(PYTHON) -m nullforge verify trace.jsonl
