SHELL := /bin/bash
ROOT := $(CURDIR)
WORK := $(ROOT)/build/work
OUT := $(ROOT)/build/out
PREFIX ?= /opt/apps/wukong
JOBS ?= $(shell nproc)

export WORK OUT PREFIX JOBS

.PHONY: all sources pcre2 zlib tongsuo njs nginx certs go fixtures smoke p3-e2e p4-e2e p5-e2e p6-e2e brand-audit test clean dist

all: pcre2 zlib tongsuo njs nginx go

sources:
	@bash -c '. $(ROOT)/build/lib.sh; ensure_all_sources; echo "sources verified in $(WORK)"'

pcre2:
	bash build/build-pcre2.sh

zlib:
	bash build/build-zlib.sh

tongsuo:
	bash build/build-tongsuo.sh

njs: pcre2
	bash build/build-njs.sh

nginx: tongsuo njs
	bash build/build-nginx.sh

certs:
	bash build/gen-cert-bundle.sh

go:
	go build -buildvcs=false -trimpath -ldflags='-s -w' -o $(OUT)/wukong-setup ./cmd/wukong-setup
	go build -buildvcs=false -trimpath -ldflags='-s -w' -o $(OUT)/wukong-knock ./cmd/wukong-knock
	go build -buildvcs=false -trimpath -ldflags='-s -w' -o $(OUT)/wukong-knockd ./cmd/wukong-knockd
	go build -buildvcs=false -trimpath -ldflags='-s -w' -o $(OUT)/wukong-guard ./cmd/wukong-guard

fixtures:
	go build -o $(OUT)/mock-backend ./test/fixtures/mock-backend
	go build -o $(OUT)/ws-client ./test/fixtures/ws-client

smoke:
	bash test/integration/p1-smoke.sh

p3-e2e: go fixtures
	bash test/integration/p3-e2e.sh

p4-e2e: go fixtures
	bash test/integration/p4-e2e.sh

p5-e2e: go
	bash test/integration/p5-e2e.sh

p6-e2e: go
	bash test/integration/p6-e2e.sh

brand-audit:
	bash test/integration/brand-audit.sh

test: go
	go test ./...

clean:
	rm -rf $(WORK)/nginx-build $(OUT)

dist: go fixtures
	bash build/package.sh --version "$$(cat VERSION)" --arch amd64 --out "$(ROOT)/dist"
