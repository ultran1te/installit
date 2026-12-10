# syntax=docker/dockerfile:1
# Use node:22-bookworm-slim so Node 22 + npm + corepack are already preinstalled
# (avoids Ubuntu's 220-package `apt-get install nodejs npm` bottleneck on cold builds).
FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Lean, fast apt layer with essential install-script + tracing tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    file \
    git \
    iproute2 \
    jq \
    nftables \
    openssl \
    procps \
    python3 \
    strace \
    tar \
    unzip \
    util-linux \
    wget \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Fast global pnpm install (skips audit/fund network chatter)
RUN npm install -g --no-audit --no-fund pnpm \
    && npm cache clean --force

# Create realistic unprivileged developer user 'max'
RUN useradd -m -s /bin/bash max \
    && mkdir -p /home/max/.local/bin /home/max/projects/app \
    && printf '# ~/.bashrc\nexport PATH="/opt/installit-shims:$HOME/.local/bin:$PATH"\nexport EDITOR="vim"\nalias ll="ls -alF"\n' > /home/max/.bashrc \
    && printf '# ~/.profile\nif [ -n "$BASH_VERSION" ] && [ -f "$HOME/.bashrc" ]; then\n    . "$HOME/.bashrc"\nfi\nexport PATH="/opt/installit-shims:$HOME/.local/bin:$PATH"\n' > /home/max/.profile \
    && printf '[user]\n\tname = Max Walker\n\temail = max@mowalker.ai\n[init]\n\tdefaultBranch = main\n' > /home/max/.gitconfig \
    && printf '{\n  "name": "app",\n  "version": "1.0.0",\n  "private": true\n}\n' > /home/max/projects/app/package.json \
    && chown -R max:max /home/max

# Install supervisor into root-only directory (unreadable/unwritable by user 'max')
WORKDIR /opt/installit-supervisor
COPY requirements.txt /opt/installit-supervisor/requirements.txt
COPY supervisor /opt/installit-supervisor/supervisor

RUN chown -R root:root /opt/installit-supervisor \
    && chmod -R 700 /opt/installit-supervisor

# Install static safe sudo & systemctl shims into /opt/installit-shims and prepend to PATH
RUN mkdir -p /opt/installit-shims \
    && PYTHONPATH=/opt/installit-supervisor python3 -m supervisor.shims --install /opt/installit-shims \
    && chown -R root:root /opt/installit-shims \
    && chmod 755 /opt/installit-shims /opt/installit-shims/sudo /opt/installit-shims/systemctl \
    && printf 'export PATH="/opt/installit-shims:$PATH"\n' > /etc/profile.d/installit-shims.sh \
    && chmod 644 /etc/profile.d/installit-shims.sh

ENV PYTHONPATH=/opt/installit-supervisor \
    SANDBOX_USER=max \
    SINGLE_RUN_EXIT=0

EXPOSE 8080

ENTRYPOINT ["python3", "-m", "supervisor.server"]
