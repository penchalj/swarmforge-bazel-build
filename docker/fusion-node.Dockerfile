# Runtime image: only the fusion_node binary on a pinned Ubuntu base.
# No compiler, no build tools. The binary is built and tested by Bazel.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

LABEL org.opencontainers.image.source="https://github.com/penchalj/swarmforge" \
      org.opencontainers.image.description="SwarmForge fusion-node" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --chmod=0755 fusion_node /usr/local/bin/fusion_node

# Non-root: the "ubuntu" user (UID 1000) already exists in this base image.
USER ubuntu
ENTRYPOINT ["/usr/local/bin/fusion_node"]
