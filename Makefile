.PHONY: test bench demo scan lint clean

test:
	python3 -m pytest tests -q

bench:
	python3 benchmark/run.py

demo:
	bash scripts/demo.sh

scan:
	python3 -m mcp_tripwire.cli scan -- python3 examples/vulnerable_server.py

clean:
	rm -rf .pytest_cache __pycache__ */__pycache__ tripwire.lock.json tripwire-audit.jsonl
