FROM golang:1.24-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o cron-cleanup .

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
WORKDIR /app
COPY --from=builder /app/cron-cleanup .
COPY crontab /etc/crontabs/root

# Run cleanup every 6 hours using Alpine's built-in crond (foreground, log level 2)
CMD ["crond", "-f", "-l", "2"]
