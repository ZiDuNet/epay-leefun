FROM golang:1.24-alpine AS build

WORKDIR /src
ENV CGO_ENABLED=0

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/epay .

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 10001 epay \
    && adduser -S -u 10001 -G epay epay \
    && mkdir -p /data \
    && chown -R epay:epay /data

WORKDIR /app
COPY --from=build /out/epay /usr/local/bin/epay

USER epay
ENV LISTEN_ADDR=0.0.0.0:9220 \
    DATA_DIR=/data \
    TZ=Asia/Shanghai

EXPOSE 9220
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/epay"]
