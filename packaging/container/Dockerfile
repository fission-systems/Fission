# fission_cli on Debian 13 slim, built from the release archives: no RUN
# step, so both platforms build on one runner without emulation.
#
#   scripts/release/container_context.sh dist ctx     # stages ctx/<arch>/
#   docker buildx build --platform linux/amd64,linux/arm64 -f packaging/container/Dockerfile ctx
#
# The binary (which carries its resources, ADR 0022) lands in
# /usr/local/bin and its licences in /usr/local/share/doc/fission-cli. It runs
# as an unprivileged user with HOME=/tmp (Fission's cache dir, where the
# SLEIGH specs are compiled on first use) and /work as the working directory,
# so `docker run -v "$PWD:/work" ... decomp ./a.out --all` reads the caller's
# files.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG TARGETARCH
COPY ${TARGETARCH}/ /usr/local/

ENV HOME=/tmp
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/fission_cli"]
CMD ["--help"]

LABEL org.opencontainers.image.source="https://github.com/fission-systems/Fission" \
      org.opencontainers.image.description="Agent-first binary analysis and decompilation CLI" \
      org.opencontainers.image.licenses="Apache-2.0"
