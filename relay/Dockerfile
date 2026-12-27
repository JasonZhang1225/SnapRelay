FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ws.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/snaprelay-relay .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/snaprelay-relay /snaprelay-relay
EXPOSE 18770
# Requires SNAPRELAY_RELAY_AUTH (min 16 chars) or -auth-file at runtime; refuses unauthenticated startup.
ENTRYPOINT ["/snaprelay-relay"]
CMD ["-listen", "0.0.0.0:18770"]
