# KubeService Report API — multi-stage build (KUB-7 groundwork)
FROM golang:1.22-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY services/ ./services/
RUN CGO_ENABLED=0 go build -trimpath -o /out/server ./services/api/cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/server /server
EXPOSE 8080
ENTRYPOINT ["/server"]
