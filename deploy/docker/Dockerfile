# Builds a fully static quantumkit binary and ships it in an empty image.
FROM rust:1.100.0-alpine AS build
RUN apk add --no-cache build-base cmake perl linux-headers
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p quantumkit

FROM scratch
COPY --from=build /src/target/release/quantumkit /quantumkit
# An unprivileged user: nothing in this image needs root.
USER 65532:65532
# Client connections and, when exposed with --admin-listen 0.0.0.0:9090, health and metrics.
EXPOSE 8443 9090
# Meaningful for `proxy`: asks the admin port on loopback inside the container.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --start-interval=1s \
    CMD ["/quantumkit", "healthcheck"]
ENTRYPOINT ["/quantumkit"]
