FROM golang:1.25-bookworm

COPY go/proc_listeners.go /tmp/proc_listeners.go

RUN mkdir -p /opt/agentguard \
    && CGO_ENABLED=0 go build -trimpath \
        -o /opt/agentguard/proc-listeners /tmp/proc_listeners.go \
    && rm -f /tmp/proc_listeners.go \
    && groupadd --system --gid 10001 agentguard \
    && useradd --system --uid 10001 --gid agentguard \
        --home-dir /home/agentguard --create-home agentguard

ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local

USER 10001:10001
WORKDIR /workspace
