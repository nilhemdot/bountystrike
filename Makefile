# BountyStrike v7 — developer tasks

.PHONY: all build test conformance bench clean

all: build test

build:
	go build ./...
	go build -o bountyctl ./cmd/bountyctl

test:
	go test ./...
	cd workers && python -m pytest -q

conformance:
	go test ./internal/authority/... -run Conformance -v

bench:
	docker compose up -d vulnapp
	python bench/run.py --manifest bench/manifests/vulnapp.yaml

clean:
	rm -f bountyctl
	rm -rf state bundles
