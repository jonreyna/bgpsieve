# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/bgpsieved \
    ./cmd/bgpsieved

FROM gcr.io/distroless/static-debian12:nonroot

ENV GOMEMLIMIT=400MiB

COPY --from=builder /out/bgpsieved /usr/local/bin/bgpsieved

EXPOSE 8080

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/bgpsieved"]
