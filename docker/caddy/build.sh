#!/bin/sh
set -eu

module_version() {
  version="$(go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' "$1")"
  if [ -z "$version" ]; then
    echo "No pinned version found for $1" >&2
    exit 1
  fi
  printf '%s' "$version"
}

caddy_version="$(module_version github.com/caddyserver/caddy/v2)"
set -- "$caddy_version"

while IFS= read -r module; do
  version="$(module_version "$module")"
  set -- "$@" --with "$module@$version"
done <<'MODULES'
github.com/caddy-dns/cloudflare
github.com/caddy-dns/route53
github.com/caddy-dns/digitalocean
github.com/caddy-dns/duckdns
github.com/caddy-dns/hetzner/v2
github.com/caddy-dns/vultr
github.com/caddy-dns/porkbun
github.com/caddy-dns/powerdns
github.com/caddy-dns/godaddy
github.com/caddy-dns/namecheap
github.com/caddy-dns/ovh
github.com/caddy-dns/ionos
github.com/caddy-dns/linode
github.com/caddy-dns/njalla
github.com/caddy-dns/netcup
github.com/caddy-dns/spaceship
github.com/caddy-dns/desec
github.com/caddy-dns/bunny
github.com/caddy-dns/dynu
github.com/caddy-dns/acmedns
github.com/caddy-dns/infomaniak
github.com/caddy-dns/inwx
github.com/caddy-dns/cloudns
github.com/caddy-dns/rfc2136
github.com/mholt/caddy-l4
github.com/mholt/caddy-ratelimit
github.com/fuomag9/caddy-blocker-plugin
github.com/corazawaf/coraza-caddy/v2
github.com/pberkel/caddy-storage-redis
MODULES

# Set by update-compatibility-pins.sh only while Caddy imports github.com/google/cel-go.
cel_go_version="$(go list -m -f '{{if .Replace}}{{.Replace.Version}}{{end}}' github.com/google/cel-go 2>/dev/null || true)"
if [ -n "$cel_go_version" ]; then
  set -- "$@" --replace "github.com/google/cel-go=github.com/google/cel-go@$cel_go_version"
fi

# xcaddy resolves plugins in a new module, so transitive security pins in this
# go.mod must also be passed to its generated build, not only downloaded here
# (verified: without this, the built binary still embeds the old version).
compress_version="$(module_version github.com/klauspost/compress)"
set -- "$@" --replace "github.com/klauspost/compress=github.com/klauspost/compress@$compress_version"
# go-jose v3 (smallstep's step-ca code under Caddy's PKI and acme_server) is
# pinned to the v3 branch's RSA JWK DoS fix (GHSA-mgcc-cww5-fp2q) until a
# release after v3.0.5 ships it.
jose_v3_version="$(module_version github.com/go-jose/go-jose/v3)"
set -- "$@" --replace "github.com/go-jose/go-jose/v3=github.com/go-jose/go-jose/v3@$jose_v3_version"

# OpenTelemetry-Go OTLP exporters pinned past CVE-2026-162186 / CVE-2026-162188 /
# CVE-2026-162195 until Caddy upgrades its upstream OTel dependency.
for otel_mod in \
  go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc \
  go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp \
  go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc \
  go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp \
  go.opentelemetry.io/otel/exporters/otlp/otlptrace \
  go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc \
  go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp
do
  otel_version="$(module_version "$otel_mod")"
  set -- "$@" --replace "$otel_mod=$otel_mod@$otel_version"
done

# Local Coraza audit log redaction plugin (docker/caddy/wafaudit).
set -- "$@" --with "github.com/ingres-si/ingressi/docker/caddy/wafaudit"
set -- "$@" --replace "github.com/ingres-si/ingressi/docker/caddy=$(pwd)"

GOOS="$TARGETOS" GOARCH="$TARGETARCH" xcaddy build "$@" --output /usr/bin/caddy
