GO ?= go
BIN := bin/authsvcd
export GOTOOLCHAIN ?= local

.PHONY: build run test cover vet lint fmt tidy clean

build:
	$(GO) build -trimpath -o $(BIN) ./cmd/authsvcd

run:
	$(GO) run ./cmd/authsvcd

test:
	$(GO) test ./... -race -count=1

cover:
	$(GO) test ./... -count=1 -coverpkg=./internal/... -coverprofile=cover.out
	$(GO) tool cover -func=cover.out | tail -1

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -w ./cmd ./internal

tidy:
	$(GO) mod tidy

clean:
	rm -rf bin data
