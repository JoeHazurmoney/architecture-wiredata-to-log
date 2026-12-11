# Pinned CI tool images. Never built: packaging/ci/tool runs a stage by name, and Dependabot
# (.github/dependabot.yml) proposes new digests. Re-pin by hand with:
#   packaging/ci/pin-images.sh packaging/ci/tools.Containerfile
FROM registry.access.redhat.com/hi/cosign:3@sha256:b093a3ec46fab423d25333ca1a9466ccf21799c94008eaf1b9fdbd23e7ee25a2 AS cosign
FROM registry.access.redhat.com/hi/grype:0.122@sha256:0fc1e0fc94d38fa75894c2f103f52146f560aab7eb304386fe25fa2c52b6d215 AS grype
FROM registry.access.redhat.com/hi/oras:1.4@sha256:de4ff632d791a25c949f562d2ec02f777e218b4d56054e2934e4e5cf49db49af AS oras
FROM docker.io/anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a AS syft
FROM docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM docker.io/hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d AS hadolint
# The changelog in every release (cliff.toml, docs/decisions/0008-release-manifest.md).
FROM docker.io/orhunp/git-cliff:2.14.2@sha256:1e696a381a1b0366bb6ccbb6bd4e50e73473fda88eab3a757b95e0d0d66c9531 AS git-cliff
FROM registry.access.redhat.com/ubi9/ubi:latest@sha256:b53a088876cc7b894a4facb45f9e9833bd13f33c017208932ad24d263314c7b9 AS ubi9
FROM registry.access.redhat.com/ubi10/ubi:latest@sha256:1e9193f051ac70582821c8a941325c5053488c54c75cd0c31b577d871ac29dba AS ubi10
# A real chronyd for packaging/ci/chrony-smoke.sh (UBI has no chrony): EL10's, as the hosts run.
# Not Fedora: quay.io deletes each fedora:44 digest when the daily rebuild re-tags it (#97).
FROM docker.io/library/almalinux:10@sha256:5a4b41a427c9717be8f4ac2a32aa22efbae5f9124fbcb79a6765394f312acfe8 AS alma10
