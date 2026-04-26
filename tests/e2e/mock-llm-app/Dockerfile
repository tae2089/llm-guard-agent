FROM golang:alpine as builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY tests/e2e/mock-llm-app/main.go .
RUN CGO_ENABLED=0 go build -o mock-llm main.go

FROM alpine:3.21
# Need these for the simulation
RUN apk add --no-cache curl wget coreutils
WORKDIR /app
COPY --from=builder /app/mock-llm .
ENTRYPOINT ["./mock-llm"]
