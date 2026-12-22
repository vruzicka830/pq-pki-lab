export HOST_UID := $(shell id -u)
export HOST_GID := $(shell id -g)
DC := docker compose
EXEC := $(DC) exec -T

.PHONY: help image up down clean all

# A bare `make` only lists the targets, since `all` takes about 40 minutes.
help:
	@echo "targets: up pki lifecycle-test nginx-check bench clients all down clean image"

image:
	$(DC) build

up:
	mkdir -p pki transfer captures results
	$(DC) up -d

down:
	$(DC) down

clean:
	$(DC) down -v
	docker run --rm -v "$(CURDIR)":/w pq-pki-lab:latest rm -rf /w/pki /w/transfer /w/captures

include $(wildcard mk/*.mk)

all: up pki lifecycle-test bench clients
