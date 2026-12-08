#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOTFS_DIR="${1:-${REPO_ROOT}/.rootfs/busybox}"

is_static_binary() {
    local bin_path="$1"
    if [ ! -x "${bin_path}" ]; then
        return 1
    fi

    if command -v readelf >/dev/null 2>&1; then
        local phdrs
        phdrs="$(readelf -l "${bin_path}" 2>/dev/null)" || return 1
        case "${phdrs}" in
            *INTERP*)
                return 1
                ;;
            *)
                return 0
                ;;
        esac
    fi

    if command -v ldd >/dev/null 2>&1; then
        local ldd_out
        ldd_out="$(ldd "${bin_path}" 2>&1)" || true
        case "${ldd_out}" in
            *"not a dynamic executable"*|*"statically linked"*)
                return 0
                ;;
            *)
                return 1
                ;;
        esac
    fi

    return 1
}

echo "fetch_rootfs: подготовка rootfs в ${ROOTFS_DIR}"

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

CANDIDATES=()
if [ -n "${BUSYBOX_BIN:-}" ]; then
    CANDIDATES+=("${BUSYBOX_BIN}")
fi
CANDIDATES+=("/bin/busybox" "/usr/bin/busybox")

FOUND_LOCAL=""
for candidate in "${CANDIDATES[@]}"; do
    if [ -n "${candidate}" ] && is_static_binary "${candidate}" && "${candidate}" --list >/dev/null 2>&1; then
        FOUND_LOCAL="${candidate}"
        break
    fi
done

rm -f "${ROOTFS_DIR}/bin/busybox"

if [ -n "${FOUND_LOCAL}" ]; then
    echo "fetch_rootfs: используется локальный статический BusyBox: ${FOUND_LOCAL}"
    cp -f "${FOUND_LOCAL}" "${ROOTFS_DIR}/bin/busybox"
    chmod +x "${ROOTFS_DIR}/bin/busybox"
else
    ARCH="$(uname -m)"
    case "${ARCH}" in
        x86_64)
            BUSYBOX_URL="https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox"
            BUSYBOX_SHA256="6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348"
            ;;
        *)
            echo "fetch_rootfs: архитектура '${ARCH}' не поддерживается без пакета busybox-static" >&2
            echo "fetch_rootfs: установите busybox-static или укажите BUSYBOX_BIN / --rootfs <PATH>" >&2
            exit 1
            ;;
    esac

    TMP_BIN="$(mktemp)"
    trap 'rm -f "${TMP_BIN}"' EXIT

    echo "fetch_rootfs: загрузка статического бинарника BusyBox (${ARCH})"
    if ! curl -fsSL --connect-timeout 15 --max-time 60 --retry 3 --retry-delay 2 "${BUSYBOX_URL}" -o "${TMP_BIN}"; then
        echo "fetch_rootfs: не удалось скачать BusyBox с ${BUSYBOX_URL}; установите пакет busybox-static или укажите BUSYBOX_BIN" >&2
        exit 1
    fi

    echo "fetch_rootfs: проверка контрольной суммы SHA-256"
    echo "${BUSYBOX_SHA256}  ${TMP_BIN}" | sha256sum -c -

    mv "${TMP_BIN}" "${ROOTFS_DIR}/bin/busybox"
    chmod +x "${ROOTFS_DIR}/bin/busybox"
fi

echo "fetch_rootfs: создание символических ссылок апплетов BusyBox"
(
    cd "${ROOTFS_DIR}/bin"
    while IFS= read -r cmd; do
        if [ -z "${cmd}" ] || [ "${cmd}" = "busybox" ]; then
            continue
        fi
        ln -sf busybox "${cmd}"
    done < <(./busybox --list)
)

echo "fetch_rootfs: rootfs готов: ${ROOTFS_DIR}"
