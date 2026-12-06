FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o /out/mock-target ./main.go

FROM alpine:3.21
RUN adduser -D -u 10001 app
USER app
WORKDIR /
COPY --from=builder /out/mock-target /mock-target
EXPOSE 18080
ENTRYPOINT ["/mock-target"]
