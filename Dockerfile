FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/
COPY rules/ rules/
RUN CGO_ENABLED=0 GOPROXY=off go build -trimpath -ldflags="-s -w" -o /out/trailglass ./cmd/trailglass

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/trailglass /trailglass
USER nonroot:nonroot
ENTRYPOINT ["/trailglass"]
CMD ["serve"]
