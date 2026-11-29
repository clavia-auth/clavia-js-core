#!/usr/bin/env bash
# The OpenID Foundation relying-party plans against the core, compared with the baseline:
#
#   conformance/run.sh     # exits 1 when an outcome differs from conformance/baseline.json
#   conformance/down.sh    # afterwards: stop the suite and forget its data
#
# The suite is the OP (its RP plans issue tokens good and bad, and check what the relying party does with them);
# the relying party is `createClavia`, driven by conformance/harness.mjs. Steps: the suite built at the release
# conformance/README.md names, a certificate for the two names (suite.clavia.test, rp.clavia.test), the suite
# started (conformance/compose.yaml), the package built, the harness run. Needs Docker, OpenSSL, Node.js 22,
# Git, and Maven with Java 17 (or Docker builds the suite with them). Nothing in /etc/hosts: the harness calls
# the suite's name on 127.0.0.1. What a run leaves is in conformance/.work/report.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/.." && pwd)"
work="${here}/.work"
version="${CLAVIA_CONFORMANCE_VERSION:-5.1.36}"
export CLAVIA_CONFORMANCE_PORT="${CLAVIA_CONFORMANCE_PORT:-18443}"
export CLAVIA_CONFORMANCE_RP_PORT="${CLAVIA_CONFORMANCE_RP_PORT:-18444}"
suite="https://suite.clavia.test:${CLAVIA_CONFORMANCE_PORT}"

mkdir -p "${work}/report" "${work}/certs"

# 1. The suite, built once at its release; the jar is kept between runs.
if [[ ! -f "${work}/suite/target/fapi-test-suite.jar" ]]; then
  rm -rf "${work}/suite"
  git clone --quiet --depth 1 --branch "release-v${version}" \
    https://gitlab.com/openid/conformance-suite.git "${work}/suite"
  if command -v mvn >/dev/null; then
    (cd "${work}/suite" && mvn -B -q -DskipTests clean package)
  else
    mkdir -p "${HOME}/.m2"
    docker run --rm -v "${work}/suite:/suite" -v "${HOME}/.m2:/root/.m2" -w /suite \
      maven:3.9-eclipse-temurin-17 mvn -B -q -DskipTests clean package
  fi
fi

# 2. A certificate for the suite's name and the relying party's, made for this run and trusted by the harness
# alone. The suite trusts any certificate when it calls the relying party back.
if [[ ! -f "${work}/certs/clavia.test.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=clavia.test" \
    -addext "subjectAltName=DNS:suite.clavia.test,DNS:rp.clavia.test" \
    -keyout "${work}/certs/clavia.test-key.pem" -out "${work}/certs/clavia.test.pem" 2>/dev/null
  # Caddy runs as root in its image; the key only needs to be readable there.
  chmod 644 "${work}/certs/clavia.test-key.pem"
fi
cat >"${work}/Caddyfile" <<CADDY
${suite} {
	tls /certs/clavia.test.pem /certs/clavia.test-key.pem
	reverse_proxy oidf-server:8080
}
CADDY

# 3. The suite.
docker compose -f "${here}/compose.yaml" up -d
echo "Waiting for the suite at ${suite}..."
for _ in $(seq 1 120); do
  curl --silent --fail --resolve "suite.clavia.test:${CLAVIA_CONFORMANCE_PORT}:127.0.0.1" \
    --cacert "${work}/certs/clavia.test.pem" --output /dev/null "${suite}/api/runner/available" && break
  sleep 2
done
curl --silent --fail --resolve "suite.clavia.test:${CLAVIA_CONFORMANCE_PORT}:127.0.0.1" \
  --cacert "${work}/certs/clavia.test.pem" --output /dev/null "${suite}/api/runner/available" \
  || { echo "The suite did not answer at ${suite}." >&2; docker compose -f "${here}/compose.yaml" logs --tail 50 oidf-server >&2; exit 1; }

# 4. The package as it is published, and the harness driving it through every plan.
(cd "${root}" && npm run build >/dev/null)
CLAVIA_CONFORMANCE_SUITE="${suite}" CLAVIA_CONFORMANCE_CA="${work}/certs/clavia.test.pem" \
  CLAVIA_CONFORMANCE_KEY="${work}/certs/clavia.test-key.pem" \
  node "${here}/harness.mjs" --baseline "${here}/baseline.json" --out "${work}/report" "$@"
