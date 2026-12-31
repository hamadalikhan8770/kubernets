# KubeService Report API — multi-stage build (KUB-7 groundwork)
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY vendor ./vendor
COPY services/ ./services/
RUN CGO_ENABLED=0 go build -trimpath -o /out/server ./services/api/cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/server /server
EXPOSE 8080
ENTRYPOINT ["/server"]
