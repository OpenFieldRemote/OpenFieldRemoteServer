FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/openfieldremote-server ./cmd/server \
 && sh scripts/notices.sh > /out/THIRD_PARTY_NOTICES.txt \
 && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/openfieldremote-server /openfieldremote-server
COPY --from=build /out/THIRD_PARTY_NOTICES.txt /src/LICENSE /licenses/
COPY --from=build --chown=nonroot:nonroot --chmod=700 /out/data /var/lib/openfieldremote
ENV OPENFIELD_ADDR=:8787 OPENFIELD_DATA_DIR=/var/lib/openfieldremote
VOLUME /var/lib/openfieldremote
EXPOSE 8787/tcp 3478/udp
ENTRYPOINT ["/openfieldremote-server"]
