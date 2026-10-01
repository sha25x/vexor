test:
	python3 -m pytest tests/ -q --ignore=tests/test_pilot_juiceshop.py

bench:
	python3 benchmarks/offline_bench.py

tsc:
	cd vexor-tui && npx tsc --noEmit

verify: test bench tsc
