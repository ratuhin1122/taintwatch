# Disposable Linux host for `make e2e` (Taintwatch does not support native Windows).
# Dependencies are fetched at image build time so test runs can use --network none.
FROM golang:1.27
RUN apt-get update && apt-get install -y --no-install-recommends shellcheck python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /deps
COPY go.mod go.sum ./
RUN go mod download
# Unprivileged: root ignores the 0500/0000 modes that the fail-mode tests rely on.
RUN useradd --create-home --uid 1000 tester && mkdir /work && chown tester /work
USER tester
WORKDIR /work
