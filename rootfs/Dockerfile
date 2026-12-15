# syntax=docker/dockerfile:1
FROM ghcr.io/iximiuz/labs/rootfs:ubuntu-26-04@sha256:9be358de5a0eee258adf110f6fd33f1dfea39acf71d17754920c954a83563145 AS base
USER root
ENV HOME=/root
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl jq less procps python3 sudo vim-tiny \
    && rm -rf /var/lib/apt/lists/*

FROM base AS edge
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:c04487523e7aa7d1493f7808174c899db93d7a9cf57531420cd76b9bd415f8f4 \
    --chmod=755 https://dl.k8s.io/release/v1.37.2/bin/linux/amd64/kubectl /usr/local/bin/kubectl
# The platform CI's runner, in host mode: jobs run on edge-01 as the ci-runner user.
ADD --checksum=sha256:47f061e07a783f9e7f324b510616ef0d8fe74a69acf60b48be1d27284a2383aa \
    https://code.forgejo.org/forgejo/runner/releases/download/v13.3.0/forgejo-runner-13.3.0-linux-amd64.xz /tmp/forgejo-runner.xz
COPY lab/__init__.py lab/diagnostics.py lab/log_forwarder.py /opt/incident-lab/lab/
COPY --chmod=755 lab/sync_daemon.py /usr/local/bin/partner-sync
COPY rootfs/edge/ /
COPY .build/edge.env /etc/incident-lab/edge.env
COPY .build/ci-runner.env /etc/incident-lab/ci-runner.env
COPY .build/kubeconfig.json /etc/incident-lab/kubeconfig
RUN set -eu; chmod 0600 /etc/incident-lab/edge.env /etc/incident-lab/ci-runner.env /etc/incident-lab/kubeconfig; \
    python3 -c 'import lzma,shutil,sys; shutil.copyfileobj(lzma.open(sys.argv[1]), open(sys.argv[2], "wb"))' \
        /tmp/forgejo-runner.xz /usr/local/bin/forgejo-runner; \
    chmod 0755 /usr/local/bin/forgejo-runner; \
    rm /tmp/forgejo-runner.xz; \
    useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin partner-sync; \
    useradd --system --home-dir /var/lib/forgejo-runner --create-home --shell /bin/bash ci-runner; \
    install -d -m 0755 /var/log/incident-lab /var/lib/incident-lab /etc/partner-sync; \
    install -D -m 0600 /etc/incident-lab/kubeconfig /root/.kube/config; \
    install -D -m 0600 -o laborant -g laborant /etc/incident-lab/kubeconfig /home/laborant/.kube/config; \
    rm -f /etc/nginx/sites-enabled/default; \
    ln -s /etc/nginx/sites-available/incident-lab /etc/nginx/sites-enabled/incident-lab; \
    systemctl enable nginx incident-diagnostics incident-log-forwarder forgejo-runner \
        partner-sync@prod partner-sync@test
USER laborant
ENV HOME=/home/laborant

FROM base AS cluster-node
ADD --checksum=sha256:265b3ee6a3198ef14033c63ef46cbb32370d83795199fb6d1b01f21575eddbda \
    --chmod=755 https://github.com/k3s-io/k3s/releases/download/v1.37.2%2Bk3s1/k3s /usr/local/bin/k3s
ADD --checksum=sha256:c04487523e7aa7d1493f7808174c899db93d7a9cf57531420cd76b9bd415f8f4 \
    --chmod=755 https://dl.k8s.io/release/v1.37.2/bin/linux/amd64/kubectl /usr/local/bin/kubectl
COPY .build/images/ /var/lib/rancher/k3s/agent/images/
COPY lab/log_forwarder.py /opt/incident-lab/lab/log_forwarder.py
COPY lab/__init__.py /opt/incident-lab/lab/__init__.py
COPY rootfs/cluster-node/ /
RUN systemctl enable incident-log-forwarder

FROM cluster-node AS app-server
COPY rootfs/app-server/ /
COPY k8s/ /opt/incident-lab/manifests/
COPY .build/api-secret.json /opt/incident-lab/api-secret.json
COPY .build/bindings/ /opt/incident-lab/bindings/
COPY .build/client-deployments.json /opt/incident-lab/client-deployments.json
COPY .build/k3s-server.json /etc/rancher/k3s/config.yaml
COPY .build/tokens.csv /etc/rancher/k3s/tokens.csv
RUN chmod 0600 /etc/rancher/k3s/config.yaml /etc/rancher/k3s/tokens.csv /opt/incident-lab/api-secret.json \
    && chmod 0755 /usr/local/libexec/incident-deploy \
    && systemctl enable k3s incident-deploy
USER laborant
ENV HOME=/home/laborant

FROM cluster-node AS app-agent
COPY rootfs/app-agent/ /
COPY .build/k3s-agent.json /etc/rancher/k3s/config.yaml
RUN chmod 0600 /etc/rancher/k3s/config.yaml && systemctl enable k3s-agent
USER laborant
ENV HOME=/home/laborant

FROM base AS data
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-18 \
    && rm -rf /var/lib/apt/lists/*
COPY rootfs/data/ /
COPY schema.sql /tmp/incident-lab/schema.sql
COPY .build/roles.sql /tmp/incident-lab/roles.sql
RUN set -eu; \
    cat /tmp/incident-lab/pg_hba.append >>/etc/postgresql/18/main/pg_hba.conf; \
    chown -R postgres:postgres /tmp/incident-lab; \
    install -d -o postgres -g postgres /run/postgresql; \
    pg_ctlcluster 18 main start; \
    runuser -u postgres -- psql -v ON_ERROR_STOP=1 -f /tmp/incident-lab/roles.sql; \
    for db in incident_lab incident_lab_test; do \
        runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d "$db" -f /tmp/incident-lab/schema.sql; \
        runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d "$db" -c 'GRANT ALL ON ALL TABLES IN SCHEMA public TO lab_app'; \
    done; \
    pg_ctlcluster 18 main stop; \
    rm -rf /tmp/incident-lab; \
    systemctl enable postgresql
USER laborant
ENV HOME=/home/laborant

# The Room and key console: a static browser app built here and served by the controller.
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

FROM base AS ops
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx \
    && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:de97e0adeca3514fb6f71e8cbdd60a81736a2352734d237c7393e160eda68111 \
    https://github.com/VictoriaMetrics/VictoriaLogs/releases/download/v1.55.0/victoria-logs-linux-amd64-v1.55.0.tar.gz /tmp/victoria-logs.tar.gz
ADD --checksum=sha256:c04487523e7aa7d1493f7808174c899db93d7a9cf57531420cd76b9bd415f8f4 \
    --chmod=755 https://dl.k8s.io/release/v1.37.2/bin/linux/amd64/kubectl /usr/local/bin/kubectl
RUN tar -xzf /tmp/victoria-logs.tar.gz -C /usr/local/bin && chmod 0755 /usr/local/bin/victoria-logs-prod \
    && rm /tmp/victoria-logs.tar.gz
# The platform CI: Forgejo with Actions, on SQLite.
ADD --checksum=sha256:ffa48304720879a7a1b104dd63807d32f657778962a0e3d312abb08043ada15b \
    https://codeberg.org/forgejo/forgejo/releases/download/v15.0.13/forgejo-15.0.13-linux-amd64.xz /tmp/forgejo.xz
RUN set -eu; \
    python3 -c 'import lzma,shutil,sys; shutil.copyfileobj(lzma.open(sys.argv[1]), open(sys.argv[2], "wb"))' \
        /tmp/forgejo.xz /usr/local/bin/forgejo; \
    chmod 0755 /usr/local/bin/forgejo; \
    rm /tmp/forgejo.xz; \
    useradd --system --home-dir /var/lib/forgejo --no-create-home --shell /usr/sbin/nologin forgejo
COPY lab /opt/incident-lab/lab
COPY --from=ui /ui/dist /opt/incident-lab/ui
COPY rootfs/ops/ /
# Baseline workloads, reapplied when the learner starts a new scenario. Neither file holds secrets.
COPY k8s/20-platform.yaml .build/client-deployments.json /opt/incident-lab/manifests/
COPY .build/ops.env /etc/incident-lab/ops.env
COPY .build/ci-runner.env /etc/incident-lab/ci.env
COPY .build/kubeconfig.json /etc/incident-lab/kubeconfig
RUN set -eu; chmod 0600 /etc/incident-lab/ops.env /etc/incident-lab/ci.env /etc/incident-lab/kubeconfig; \
    install -d -o laborant -g laborant /var/lib/incident-lab; \
    install -d /var/lib/victorialogs; \
    rm -f /etc/nginx/sites-enabled/default; \
    ln -s /etc/nginx/sites-available/incident-room /etc/nginx/sites-enabled/incident-room; \
    systemctl enable nginx victoria-logs forgejo incident-controller
USER laborant
ENV HOME=/home/laborant
