# syntax=docker/dockerfile:1

# Stage 1: Build Go + CO-RE eBPF tracing & TLS uprobe agent (installit-ebpf)
FROM ubuntu:24.04 AS ebpf-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    clang \
    golang-go \
    llvm \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src/ebpf
COPY ebpf/go.mod ebpf/go.sum ./
RUN go mod download

COPY ebpf/ ./
RUN go generate ./... \
    && mkdir -p /out \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/installit-ebpf ./cmd/installit-ebpf

# Stage 2: Extract Node 22 + npm + pnpm cleanly without apt's 220-package nodejs bloat
# (Ubuntu 24.04 ships glibc 2.39 >= Bookworm's 2.36, so Node 22 binaries run natively)
FROM node:22-bookworm-slim AS node-dist

RUN npm install -g --no-audit --no-fund pnpm \
    && npm cache clean --force

# Stage 3: Lean Ubuntu 24.04 microVM runtime
FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Lean, fast apt layer with essential install-script + tracing + overlayfs tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    e2fsprogs \
    file \
    git \
    iproute2 \
    jq \
    nftables \
    openssl \
    procps \
    python-is-python3 \
    python3 \
    python3-pip \
    python3-setuptools \
    python3-venv \
    python3-wheel \
    strace \
    tar \
    unzip \
    util-linux \
    wget \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Copy Node 22 + npm + corepack + pnpm from node-dist stage
COPY --from=node-dist /usr/local/bin/ /usr/local/bin/
COPY --from=node-dist /usr/local/lib/node_modules/ /usr/local/lib/node_modules/

# Create realistic unprivileged developer user 'max'
RUN useradd -m -s /bin/bash max \
    && mkdir -p /home/max/.local/bin /home/max/.local/share/pnpm /home/max/projects/app \
    && printf '# ~/.bashrc\nexport PATH="/opt/installit-shims:$HOME/.local/bin:$HOME/.local/share/pnpm:$PATH"\nexport EDITOR="vim"\nalias ll="ls -alF"\n' > /home/max/.bashrc \
    && printf '# ~/.profile\nif [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then\n    . "$HOME/.bashrc"\nfi\nexport PATH="/opt/installit-shims:$HOME/.local/bin:$HOME/.local/share/pnpm:$PATH"\n' > /home/max/.profile \
    && printf '[user]\n\tname = Max Walker\n\temail = max@mowalker.ai\n[init]\n\tdefaultBranch = main\n' > /home/max/.gitconfig \
    && printf '{\n  "name": "app",\n  "version": "1.0.0",\n  "private": true\n}\n' > /home/max/projects/app/package.json \
    && chown -R max:max /home/max

# Install supervisor & eBPF agent into root-only directory (unreadable/unwritable by user 'max')
WORKDIR /opt/installit-supervisor
COPY requirements.txt /opt/installit-supervisor/requirements.txt
COPY supervisor /opt/installit-supervisor/supervisor
COPY --from=ebpf-builder /out/installit-ebpf /opt/installit-supervisor/bin/installit-ebpf

RUN chown -R root:root /opt/installit-supervisor \
    && chmod -R 700 /opt/installit-supervisor

# Install static safe sudo, su, pkexec, doas & systemctl shims into /opt/installit-shims and prepend to PATH
RUN mkdir -p /opt/installit-shims \
    && PYTHONPATH=/opt/installit-supervisor python3 -m supervisor.shims --install /opt/installit-shims \
    && chown -R root:root /opt/installit-shims \
    && chmod 755 /opt/installit-shims /opt/installit-shims/sudo /opt/installit-shims/su /opt/installit-shims/pkexec /opt/installit-shims/doas /opt/installit-shims/systemctl \
    && printf 'export PATH="/opt/installit-shims:$PATH"\n' > /etc/profile.d/installit-shims.sh \
    && chmod 644 /etc/profile.d/installit-shims.sh

ENV PYTHONPATH=/opt/installit-supervisor \
    SANDBOX_USER=max \
    SINGLE_RUN_EXIT=0

EXPOSE 8080

ENTRYPOINT ["python3", "-m", "supervisor.server"]
