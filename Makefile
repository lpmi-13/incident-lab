REGISTRY ?= ghcr.io/lpmi-13
TAG ?= dev
ROOTFS = $(REGISTRY)/incident-lab

.PHONY: prepare api images check ui

prepare:
	python3 tools/prepare.py

api:
	docker build -f services/api/Dockerfile -t registry.incident.internal/api:1.0.0 .

.build/images/api.tar: api
	mkdir -p .build/images
	docker save -o .build/images/api.tar registry.incident.internal/api:1.0.0

images: prepare .build/images/api.tar
	docker build -f rootfs/Dockerfile --target edge -t $(ROOTFS)-edge-rootfs:$(TAG) .
	docker build -f rootfs/Dockerfile --target app-server -t $(ROOTFS)-app-server-rootfs:$(TAG) .
	docker build -f rootfs/Dockerfile --target app-agent -t $(ROOTFS)-app-agent-rootfs:$(TAG) .
	docker build -f rootfs/Dockerfile --target data -t $(ROOTFS)-data-rootfs:$(TAG) .
	docker build -f rootfs/Dockerfile --target ops -t $(ROOTFS)-ops-rootfs:$(TAG) .

check:
	python3 -m py_compile lab/*.py tools/*.py
	node --check lab/static/room.js
	cd ui && npm run type-check && npm test

# The browser app for a local controller (UI_DIR=ui/dist); the ops image builds its own copy.
ui:
	cd ui && npm ci --no-audit --no-fund && npm run build
