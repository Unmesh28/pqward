# Builds a fully static quantumkit binary and ships it in an empty image.
FROM rust:1.100-alpine AS build
RUN apk add --no-cache build-base cmake perl linux-headers
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p quantumkit

FROM scratch
COPY --from=build /src/target/release/quantumkit /quantumkit
ENTRYPOINT ["/quantumkit"]
