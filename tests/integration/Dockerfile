# Disposable AlmaLinux 9 box with real sudo, used only by the integration tests.
FROM docker.io/library/almalinux:9
RUN dnf -y -q install php-cli php-process sudo procps-ng >/dev/null && dnf clean all >/dev/null
