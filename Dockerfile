# Runtime image. The BPF object is embedded in the static Go binary by bpf2go.
FROM golang:1.25-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN cd internal/sensor && go generate ./... \
 && cd /src && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /nightjar ./cmd/nightjar

FROM gcr.io/distroless/static-debian12
COPY --from=build /nightjar /nightjar
ENTRYPOINT ["/nightjar"]
