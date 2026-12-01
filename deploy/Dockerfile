# Multi-stage Linux build for Aegis eBPF Runtime Security Shield
FROM golang:1.22-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang llvm libbpf-dev libelf-dev zlib1g-dev make bpftool ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod ./
RUN go mod download || true
COPY . .

RUN go mod tidy && go build -trimpath -o /out/aegis-shield ./cmd/aegis-shield

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang llvm libbpf-dev bpftool ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /out/aegis-shield /usr/local/bin/aegis-shield
COPY bpf/ /app/bpf/
COPY configs/policy.yaml /etc/aegis-shield/policy.yaml

# Note: At runtime on Linux, mount /sys/kernel/btf and /sys/kernel/security with --privileged --pid=host
ENTRYPOINT ["/usr/local/bin/aegis-shield"]
CMD ["--config", "/etc/aegis-shield/policy.yaml"]
