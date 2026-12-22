# Static binary on an empty image: nothing but the program and the CA certificates.
FROM golang:1.27.5-alpine AS build
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/nis2-pulse ./cmd/nis2-pulse

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/nis2-pulse /nis2-pulse
USER 65532:65532
ENTRYPOINT ["/nis2-pulse"]
CMD ["serve", "--config", "/config/instance.json"]
