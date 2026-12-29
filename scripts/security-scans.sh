#!/usr/bin/env bash
# Analyses de sécurité de task-api : mêmes outils, versions et options qu'en CI.
#
# Usage : scripts/security-scans.sh <secrets|sast|sca|container|all>
#   secrets   Gitleaks sur tout l'historique Git             -> reports/gitleaks.json
#   sast      Semgrep (règlesets publics + règles du projet)  -> reports/semgrep.json/.sarif
#   sca       SBOM CycloneDX du JAR (Syft) + Trivy SBOM/npm   -> reports/sbom-jar.cdx.json, trivy-sca-*.json
#             (prérequis : target/task-api.jar, ex. ./mvnw verify)
#   container Trivy config du Dockerfile, build, Trivy image (paquets OS), SBOM de l'image
#   all       toutes les analyses puis tous les Security Gates (scripts/security_gate.py)
#
# Prérequis : Docker, Python 3. Les images d'outils sont figées par version et digest.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash (Windows) : pas de conversion des chemins /src, /cache…

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402}"
GITLEAKS_IMAGE="${GITLEAKS_IMAGE:-ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f}"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}"
SYFT_IMAGE="${SYFT_IMAGE:-anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03}"
IMAGE_TAG="${IMAGE_TAG:-task-api:scan}"

# Python 3 (sous Windows, « python3 » peut être un raccourci vide du Microsoft Store)
PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
  for candidate in python3 python; do
    if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then PYTHON="$candidate"; break; fi
  done
fi

CACHE_DIR="${TRIVY_CACHE_DIR:-${RUNNER_TEMP:-$ROOT/target}/trivy-cache}"
mkdir -p reports "$CACHE_DIR"

# Conteneur d'outil : utilisateur non-root, dépôt monté en /src, pas de socket Docker.
tool() {
  docker run --rm --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,exec,mode=1777 -e HOME=/tmp \
    -e GIT_CONFIG_PARAMETERS="'safe.directory=*'" \
    -v "$(host_path "$ROOT"):/src" -w /src "$@"
}
trivy() { tool -v "$(host_path "$CACHE_DIR"):/cache" "$TRIVY_IMAGE" --cache-dir /cache --quiet "$@"; }
syft() { tool "$SYFT_IMAGE" "$@"; }

scan_secrets() {
  echo "==> Gitleaks : historique complet de la branche analysée (HEAD)"
  # --log-opts=HEAD : sans cette option, Gitleaks lit « git log --all » et un secret
  # présent sur une AUTRE branche ferait échouer le gate de toutes les branches.
  # La surveillance de l'ensemble du dépôt relève du secret scanning de GitHub.
  tool "$GITLEAKS_IMAGE" git --log-opts=HEAD --config .gitleaks.toml --redact --no-banner --exit-code 0 \
    --report-format json --report-path reports/gitleaks.json .
}

scan_sast() {
  echo "==> Semgrep : SAST"
  tool -e SEMGREP_SEND_METRICS=off "$SEMGREP_IMAGE" semgrep scan --metrics=off --quiet \
    --config p/java --config p/javascript --config p/react --config p/dockerfile \
    --config p/owasp-top-ten --config p/github-actions \
    --config .semgrep/task-api-rules.yml \
    --json-output=reports/semgrep.json --sarif-output=reports/semgrep.sarif
}

scan_sca() {
  [ -f target/task-api.jar ] || { echo "target/task-api.jar absent : lancer ./mvnw verify" >&2; exit 2; }
  echo "==> Syft : SBOM CycloneDX du JAR"
  syft scan file:target/task-api.jar -q \
    -o cyclonedx-json=reports/sbom-jar.cdx.json -o table=reports/sbom-jar.txt
  echo "==> Trivy : vulnérabilités du SBOM (dépendances Java) et du lockfile npm"
  trivy sbom --ignorefile .trivyignore.yaml --format json --output reports/trivy-sca-jar.json reports/sbom-jar.cdx.json
  trivy fs --scanners vuln --ignorefile .trivyignore.yaml --format json --output reports/trivy-sca-npm.json frontend/package-lock.json
  trivy convert --format table --output reports/trivy-sca-jar.txt reports/trivy-sca-jar.json
  trivy convert --format table --output reports/trivy-sca-npm.txt reports/trivy-sca-npm.json
}

scan_container() {
  echo "==> Trivy : configuration du Dockerfile"
  trivy config --ignorefile .trivyignore.yaml --format json --output reports/trivy-dockerfile.json Dockerfile
  echo "==> Docker : construction de l'image $IMAGE_TAG"
  docker build -q -t "$IMAGE_TAG" . >/dev/null
  mkdir -p target
  docker save -o target/image.tar "$IMAGE_TAG"
  echo "==> Trivy : paquets système de l'image"
  trivy image --input target/image.tar --pkg-types os --ignorefile .trivyignore.yaml \
    --format json --output reports/trivy-image.json
  trivy convert --format table --output reports/trivy-image.txt reports/trivy-image.json
  echo "==> Syft : SBOM CycloneDX de l'image"
  syft scan docker-archive:target/image.tar -q -o cyclonedx-json=reports/sbom-image.cdx.json
}

run_gates() {
  local status=0
  "$PYTHON" scripts/security_gate.py gitleaks reports/gitleaks.json || status=1
  "$PYTHON" scripts/security_gate.py semgrep reports/semgrep.json --fail-on ERROR || status=1
  "$PYTHON" scripts/security_gate.py trivy reports/trivy-sca-jar.json reports/trivy-sca-npm.json \
    --gate "G4 Dépendances" --fail-on CRITICAL --fixable-only || status=1
  "$PYTHON" scripts/security_gate.py trivy reports/trivy-dockerfile.json \
    --gate "G5 Configuration Docker" --fail-on HIGH,CRITICAL || status=1
  "$PYTHON" scripts/security_gate.py trivy reports/trivy-image.json \
    --gate "G5 Image Docker" --fail-on CRITICAL --fixable-only || status=1
  return $status
}

case "${1:-all}" in
  secrets) scan_secrets ;;
  sast) scan_sast ;;
  sca) scan_sca ;;
  container) scan_container ;;
  gates) run_gates ;;
  all) scan_secrets; scan_sast; scan_sca; scan_container; run_gates ;;
  *) echo "Usage : $0 <secrets|sast|sca|container|gates|all>" >&2; exit 2 ;;
esac
