# Go 1.27.4
FROM golang@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -o /peer main.go

FROM scratch
COPY --from=build /peer /peer
ENTRYPOINT ["/peer"]
