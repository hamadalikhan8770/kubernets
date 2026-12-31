# KubeService Report collector — multi-stage build (KUB-7 groundwork)
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY vendor ./vendor
COPY services/ ./services/
RUN CGO_ENABLED=0 go build -trimpath -o /out/collector ./services/collector/cmd/collector

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/collector /collector
ENTRYPOINT ["/collector"]
