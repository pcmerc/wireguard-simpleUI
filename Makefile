# wireguard-simpleUI developer tasks. Run `make help` for a list.

BINARY   := bin/wireguard-simpleui
PKG      := ./cmd/wireguard-simpleui
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)
DEV_DATA := ./dev-data

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_.-]+:.*## / {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: build
build: ## Build the binary into ./bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) $(PKG)

.PHONY: dev
dev: ## Run locally with simulated WireGuard (no root needed) on http://127.0.0.1:5000
	WGSUI_DATA_DIR=$(DEV_DATA) WGSUI_LISTEN=127.0.0.1:5000 WGSUI_LOG_LEVEL=debug \
	WGSUI_WG_IMPLEMENTATION=mock WGSUI_FIREWALL_BACKEND=none \
	WGSUI_ENDPOINT=vpn.example.test WGSUI_ADMIN_PASSWORD='Dev-Secret-Passw0rd!' \
	go run $(PKG)

.PHONY: test
test: ## Run unit and integration tests (SQLite)
	go test -race -count=1 -timeout 30m ./...

.PHONY: test-db
test-db: ## Run command/store/core/cluster/web tests against PostgreSQL and MySQL in Docker
	docker run -d --rm --name wgsui-test-pg -e POSTGRES_USER=wgsui -e POSTGRES_PASSWORD=wgsui -e POSTGRES_DB=wgsui -p 127.0.0.1:55432:5432 postgres:17-alpine
	docker run -d --rm --name wgsui-test-my -e MYSQL_USER=wgsui -e MYSQL_PASSWORD=wgsui -e MYSQL_DATABASE=wgsui -e MYSQL_RANDOM_ROOT_PASSWORD=yes -p 127.0.0.1:53306:3306 mysql:8.4
	@echo "waiting for databases..."; \
	until docker exec wgsui-test-pg pg_isready -U wgsui >/dev/null 2>&1 && \
	      docker exec wgsui-test-my mysqladmin ping -h 127.0.0.1 -uwgsui -pwgsui >/dev/null 2>&1; do sleep 2; done
	WGSUI_TEST_DB_DRIVER=postgres WGSUI_TEST_DB_DSN='postgres://wgsui:wgsui@127.0.0.1:55432/wgsui?sslmode=disable' \
		go test -count=1 -timeout 30m -p 1 ./cmd/... ./internal/store/... ./internal/core/... ./internal/cluster/... ./internal/web/... ; s1=$$?; \
	WGSUI_TEST_DB_DRIVER=mysql WGSUI_TEST_DB_DSN='wgsui:wgsui@tcp(127.0.0.1:53306)/wgsui' \
		go test -count=1 -timeout 30m -p 1 ./cmd/... ./internal/store/... ./internal/core/... ./internal/cluster/... ./internal/web/... ; s2=$$?; \
	docker stop wgsui-test-pg wgsui-test-my >/dev/null; exit $$((s1+s2))

.PHONY: cover
cover: ## Generate a coverage report (coverage.html)
	go test -count=1 -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

.PHONY: lint
lint: ## gofmt check and go vet
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run: gofmt -w ." && exit 1)
	go vet ./...

.PHONY: vuln
vuln: ## Scan dependencies for known vulnerabilities
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

.PHONY: docker
docker: ## Build the production image
	docker build --build-arg VERSION=$(VERSION) -t wireguard-simpleui:$(VERSION) -t wireguard-simpleui:latest .

.PHONY: docker-awg
docker-awg: ## Build the image with AmneziaWG (experimental)
	docker build --target amneziawg --build-arg VERSION=$(VERSION) -t wireguard-simpleui:$(VERSION)-awg .

.PHONY: docker-dev
docker-dev: ## Start the development stack in Docker
	docker compose -f docker-compose.dev.yml up --build

.PHONY: clean
clean: ## Remove build output and local dev data
	rm -rf bin coverage.out coverage.html $(DEV_DATA)
