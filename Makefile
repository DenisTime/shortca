.PHONY: build test lint kind-demo

build:
	go build -o bin/shortca ./cmd/shortca

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run ./...

kind-demo:
	hack/kind-demo.sh up
	hack/kind-demo.sh chaos
