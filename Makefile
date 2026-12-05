test:
	python3 -m pytest tests/ -q --ignore=tests/test_pilot_juiceshop.py

verify: test
