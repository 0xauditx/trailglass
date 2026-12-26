FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/
COPY rules/ rules/
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
RUN CGO_ENABLED=0 GOPROXY=off go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildTime=${BUILD_TIME}" \
    -o /out/trailglass ./cmd/trailglass

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/trailglass /trailglass
USER nonroot:nonroot
ENTRYPOINT ["/trailglass"]
CMD ["--help"]
