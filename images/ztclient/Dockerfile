# Container công cụ cho phía client: curl + ssh + nc + DNS tools.
# Không chạy tunneler; nó dùng chung network namespace với container tunneler (network_mode: service:...).
ARG ALPINE_VERSION=3.20
FROM alpine:${ALPINE_VERSION}
RUN apk add --no-cache curl openssh-client bind-tools busybox-extras ca-certificates
CMD ["sleep", "infinity"]
