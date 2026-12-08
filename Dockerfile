FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /shortca ./cmd/shortca

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /shortca /shortca
USER nonroot:nonroot
ENTRYPOINT ["/shortca"]
