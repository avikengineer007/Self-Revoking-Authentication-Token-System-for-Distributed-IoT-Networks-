.PHONY: test lint typecheck demo bench up down

test:
	pytest -v

lint:
	ruff check .

typecheck:
	mypy shared services agent simulator dashboard

demo:
	python -m scripts.demo

bench:
	python -m scripts.benchmark

up:
	docker compose up -d --build

down:
	docker compose down -v
