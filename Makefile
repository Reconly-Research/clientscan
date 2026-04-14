APP=clientscan

.PHONY: fmt build run samples

fmt:
	gofmt -w ./cmd ./internal

build:
	go build -o ./bin/$(APP) ./cmd/$(APP)

run:
	go run ./cmd/$(APP) help

samples:
	go run ./cmd/samplegen
