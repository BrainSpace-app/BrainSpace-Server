# BrainSpace's sync server. Build from the repository's server/ folder: docker build -t brainspace-sync server
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/BrainSpace-app/BrainSpace/server/internal/server.Version=${VERSION}" -o /out/brainspace-sync ./cmd/brainspace-sync
# the licenses of everything in the binary travel with it; a dependency with a license outside the list fails the build
RUN go install github.com/google/go-licenses/v2@v2.0.1 \
 && go-licenses check ./... --ignore github.com/BrainSpace-app/BrainSpace/server --allowed_licenses=MIT,BSD-2-Clause,BSD-3-Clause,ISC,Apache-2.0,MPL-2.0 \
 && go-licenses save ./... --ignore github.com/BrainSpace-app/BrainSpace/server --save_path=/out/licenses
RUN mkdir -p /out/data /out/config

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/brainspace-sync /usr/local/bin/brainspace-sync
COPY --from=build /out/licenses /licenses/third-party
COPY LICENSE /licenses/LICENSE
# owned by the user the server runs as, so a new volume is too
COPY --from=build --chown=nonroot:nonroot /out/data /data
COPY --from=build --chown=nonroot:nonroot /out/config /config
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s CMD ["/usr/local/bin/brainspace-sync", "health"]
ENTRYPOINT ["/usr/local/bin/brainspace-sync"]
