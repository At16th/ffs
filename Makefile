PORT       ?= 8080
DEV_CONFIG := dev/config/ffs.yaml
DEV_KEY    := dev/keys/ffs.pem
PID_FILE   := /tmp/ffs-dev.pid
URL        := http://127.0.0.1:$(PORT)

# compose runs the container as the host user so it can read the 0600 dev key
export FFS_UID  := $(shell id -u)
export FFS_GID  := $(shell id -g)
export FFS_PORT := $(PORT)

.DEFAULT_GOAL := help

.PHONY: help
help: ## list targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: build
build: ## build bin/ffs
	CGO_ENABLED=0 go build -trimpath -o bin/ffs ./cmd/ffs

.PHONY: test
test: ## run all tests
	go test ./...

.PHONY: test-race
test-race: ## run all tests with the race detector
	go test -race ./...

.PHONY: check
check: ## gofmt, go vet and tests
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt -w on the files above"; exit 1; }
	go vet ./...
	go test ./...

.PHONY: fixtures
fixtures: ## regenerate testdata/signed/fixtures.json
	go test ./internal/server -run TestFixtures -update

keys: $(DEV_KEY) ## generate the local dev signing key (not committed)

$(DEV_KEY):
	@mkdir -p $(dir $@)
	openssl genpkey -algorithm ed25519 -out $@
	chmod 600 $@

.PHONY: run
run: $(DEV_KEY) ## run ffs locally with the dummy config
	go run ./cmd/ffs serve --config $(DEV_CONFIG) --signing-key $(DEV_KEY) \
		--listen 127.0.0.1:$(PORT) --pid-file $(PID_FILE)

.PHONY: run-reload
run-reload: ## reload the config of `make run`
	go run ./cmd/ffs reload --pid-file $(PID_FILE)

.PHONY: up
up: $(DEV_KEY) ## build the image and start it with compose
	docker compose up --build --detach

.PHONY: down
down: ## stop the compose deployment
	docker compose down

.PHONY: logs
logs: ## follow the compose logs
	docker compose logs --follow ffs

.PHONY: reload
reload: ## reload the config inside the compose container
	docker compose exec ffs /ffs reload

.PHONY: try
try: ## call the running ffs (make run or make up) with sample queries
	@echo "# all flags, no subject"
	@curl -fsS '$(URL)/v0/features'; echo
	@echo "# subject and attributes"
	@curl -fsS '$(URL)/v0/features?subject=user-42&attr.country=IN&attr.app_version=4.2.0'; echo
	@echo "# signature headers"
	@curl -fsS -o /dev/null -D - '$(URL)/v0/features?id=checkout_ab&subject=user-42' | grep -iE '^(content-digest|signature)'
	@echo "# keys"
	@curl -fsS '$(URL)/.well-known/ffs-keys'; echo
	@echo "# flag metrics"
	@curl -fsS '$(URL)/metrics' | grep -E '^ffs_(feature|config)_'

.PHONY: clean
clean: ## remove build output (keeps the dev key)
	rm -rf bin
