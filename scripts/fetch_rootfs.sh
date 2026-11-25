#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOTFS_DIR="${1:-${REPO_ROOT}/.rootfs/busybox}"

ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64)
        BUSYBOX_URL="https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox"
        BUSYBOX_SHA256="6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348"
        ;;
    *)
        echo "Ошибка: архитектура '${ARCH}' не поддерживается скриптом (поддерживается x86_64)." >&2
        echo "Подготовьте rootfs для вашей архитектуры вручную и укажите путь через --rootfs." >&2
        exit 1
        ;;
esac

echo "Подготовка корневой файловой системы (rootfs) в ${ROOTFS_DIR}..."

mkdir -p "${ROOTFS_DIR}/bin" \
         "${ROOTFS_DIR}/dev" \
         "${ROOTFS_DIR}/proc" \
         "${ROOTFS_DIR}/sys" \
         "${ROOTFS_DIR}/etc" \
         "${ROOTFS_DIR}/root" \
         "${ROOTFS_DIR}/tmp"
chmod 1777 "${ROOTFS_DIR}/tmp"

cat <<'EOF' > "${ROOTFS_DIR}/etc/passwd"
root:x:0:0:root:/root:/bin/sh
EOF

cat <<'EOF' > "${ROOTFS_DIR}/etc/group"
root:x:0:
EOF

TMP_BIN="$(mktemp)"
trap 'rm -f "${TMP_BIN}"' EXIT

echo "Скачивание статически скомпилированного busybox (${ARCH})..."
curl -fsSL "${BUSYBOX_URL}" -o "${TMP_BIN}"

echo "Проверка контрольной суммы SHA-256..."
echo "${BUSYBOX_SHA256}  ${TMP_BIN}" | sha256sum -c -

rm -f "${ROOTFS_DIR}/bin/busybox"
mv "${TMP_BIN}" "${ROOTFS_DIR}/bin/busybox"
chmod +x "${ROOTFS_DIR}/bin/busybox"

echo "Создание символических ссылок для всех утилит BusyBox..."
(
    cd "${ROOTFS_DIR}/bin"
    for cmd in $(./busybox --list); do
        ln -sf busybox "${cmd}"
    done
)

echo "Rootfs успешно подготовлен в ${ROOTFS_DIR}!"
