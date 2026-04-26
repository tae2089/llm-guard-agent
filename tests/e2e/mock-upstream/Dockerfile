FROM golang:1.24-alpine as builder
WORKDIR /app
COPY main.go ./
RUN go build -o mock-upstream main.go

FROM alpine:latest
WORKDIR /app
COPY --from=builder /app/mock-upstream .
ENTRYPOINT ["./mock-upstream"]
