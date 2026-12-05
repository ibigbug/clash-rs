FROM --platform=$BUILDPLATFORM alpine:3 AS prepare
ARG BINARY_DIR=./docker-bins
ARG SERVER_BINARY_AMD64=bin-amd64
ARG SERVER_BINARY_ARM64=bin-arm64
ARG TARGETARCH

RUN --mount=type=bind,source=${BINARY_DIR},target=/binaries \
    case "$TARGETARCH" in \
      amd64) binary="$SERVER_BINARY_AMD64" ;; \
      arm64) binary="$SERVER_BINARY_ARM64" ;; \
      *) echo "Unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac && \
    mkdir -p /out/config && cp "/binaries/$binary" /out/clash && chmod 0755 /out/clash

FROM docker.io/mikefarah/yq:4.54.3 AS yq
FROM gcr.io/distroless/cc-debian13
COPY --from=prepare /out/clash /usr/bin/clash
COPY --from=prepare /out/config/ /root/.config/clash/
COPY --from=yq /usr/bin/yq /usr/bin/yq
WORKDIR /root
ENTRYPOINT [ "/usr/bin/clash" ]
CMD [ "-d", "/root/.config/clash/" ]
