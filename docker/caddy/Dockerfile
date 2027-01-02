# syntax=docker/dockerfile:1.6@sha256:ac85f380a63b13dfcefa89046420e1781752bab202122f8f50032edf31be0021

# Always run the builder on the host arch (BUILDPLATFORM) and let xcaddy
# cross-compile Caddy for the target arch via GOOS/GOARCH. This avoids QEMU
# emulation when producing the linux/arm64 image on an x86 GitHub runner —
# native cross-compilation is several times faster.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /build
COPY docker/caddy/go.mod docker/caddy/go.sum docker/caddy/build.sh docker/caddy/update-compatibility-pins.sh ./
COPY docker/caddy/wafaudit ./wafaudit

# Every module version comes from go.mod. Dependabot updates that file weekly;
# the compatibility updater derives cel-go from the pinned Caddy release, and
# go.sum authenticates the module metadata used to resolve the build.
RUN sh ./update-compatibility-pins.sh
RUN XCADDY_VERSION="$(go list -m -f '{{.Version}}' github.com/caddyserver/xcaddy)" && \
    go install github.com/caddyserver/xcaddy/cmd/xcaddy@"${XCADDY_VERSION}"
RUN sh ./build.sh

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

# Accept build args for user/group IDs to support rootless operation
# Using 10000 as default to avoid conflicts with system users
ARG PUID=10000
ARG PGID=10000

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Copy caddy binary from builder
COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Create caddy user and directories with configurable IDs for rootless operation
# Remove any existing users/groups with the same UID/GID to avoid conflicts
RUN (getent group ${PGID} && groupdel $(getent group ${PGID} | cut -d: -f1) || true) && \
    (getent passwd ${PUID} && userdel $(getent passwd ${PUID} | cut -d: -f1) || true) && \
    groupadd -g ${PGID} caddy && \
    useradd -r -u ${PUID} -g caddy -m -d /home/caddy caddy && \
    mkdir -p /data /config /logs /acme-ca /run/caddy-admin && \
    chown -R caddy:caddy /data /config /logs /home/caddy /run/caddy-admin && \
    chmod 0755 /run/caddy-admin && \
    chmod 0777 /acme-ca

COPY --chown=caddy:caddy docker/caddy/Caddyfile /etc/caddy/Caddyfile
COPY --chown=root:root docker/caddy/crs-plugins /etc/caddy/crs-plugins
RUN rm -f /etc/caddy/crs-plugins/README.md && chmod -R a-w /etc/caddy/crs-plugins
COPY --chmod=0755 docker/caddy/entrypoint.sh /usr/local/bin/caddy-entrypoint.sh

EXPOSE 80 443 2019

# Set environment variables to use /data and /config like official Caddy image
ENV XDG_CONFIG_HOME=/config
ENV XDG_DATA_HOME=/data

# Run as non-root user (fully rootless)
USER caddy

# Makes CADDY_ADMIN_LISTEN count on every start, not only the first (see the script).
ENTRYPOINT ["/usr/local/bin/caddy-entrypoint.sh"]
CMD ["caddy", "run", "--resume", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
