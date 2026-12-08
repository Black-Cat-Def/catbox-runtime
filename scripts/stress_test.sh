#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CATBOX_BIN=""
ROOTFS_SRC="${REPO_ROOT}/.rootfs/busybox"
PARALLEL_COUNT=16
SEQ_COUNT=30
REPORT_FILE=""

print_usage() {
    cat <<'EOF'
Использование:
  sudo ./scripts/stress_test.sh [OPTIONS]

Опции:
  --catbox <PATH>, --catbox=<PATH>       Путь к бинарнику catbox (по умолчанию: ./build/catbox или ./build-release/catbox)
  --rootfs <PATH>, --rootfs=<PATH>       Путь к подготовленному rootfs (по умолчанию: ./.rootfs/busybox)
  --parallel <N>, --parallel=<N>         Число параллельно запускаемых контейнеров (по умолчанию: 16)
  --seq <N>, --seq=<N>                   Число последовательных запусков для профилирования (по умолчанию: 30)
  --report <FILE>, --report=<FILE>       Сохранить сводный JSON-отчёт стресс-тестирования в файл
  --help, -h                             Показать эту справку и выйти
EOF
}

is_positive_int() {
    case "$1" in
        ""|*[!0-9]*)
            return 1
            ;;
        0)
            return 1
            ;;
        *)
            return 0
            ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h)
            print_usage
            exit 0
            ;;
        --catbox)
            [ "$#" -ge 2 ] || { echo "stress_test: флаг --catbox требует аргумент" >&2; exit 1; }
            CATBOX_BIN="$2"
            shift 2
            ;;
        --catbox=*)
            CATBOX_BIN="${1#*=}"
            shift
            ;;
        --rootfs)
            [ "$#" -ge 2 ] || { echo "stress_test: флаг --rootfs требует аргумент" >&2; exit 1; }
            ROOTFS_SRC="$2"
            shift 2
            ;;
        --rootfs=*)
            ROOTFS_SRC="${1#*=}"
            shift
            ;;
        --parallel)
            [ "$#" -ge 2 ] || { echo "stress_test: флаг --parallel требует аргумент" >&2; exit 1; }
            PARALLEL_COUNT="$2"
            shift 2
            ;;
        --parallel=*)
            PARALLEL_COUNT="${1#*=}"
            shift
            ;;
        --seq)
            [ "$#" -ge 2 ] || { echo "stress_test: флаг --seq требует аргумент" >&2; exit 1; }
            SEQ_COUNT="$2"
            shift 2
            ;;
        --seq=*)
            SEQ_COUNT="${1#*=}"
            shift
            ;;
        --report)
            [ "$#" -ge 2 ] || { echo "stress_test: флаг --report требует аргумент" >&2; exit 1; }
            REPORT_FILE="$2"
            shift 2
            ;;
        --report=*)
            REPORT_FILE="${1#*=}"
            shift
            ;;
        *)
            echo "stress_test: неизвестный параметр '$1' (см. '--help')" >&2
            exit 1
            ;;
    esac
done

if [ -z "${CATBOX_BIN}" ]; then
    if [ -x "${REPO_ROOT}/build/catbox" ]; then
        CATBOX_BIN="${REPO_ROOT}/build/catbox"
    elif [ -x "${REPO_ROOT}/build-release/catbox" ]; then
        CATBOX_BIN="${REPO_ROOT}/build-release/catbox"
    else
        CATBOX_BIN="${REPO_ROOT}/build/catbox"
    fi
fi

if ! is_positive_int "${PARALLEL_COUNT}"; then
    echo "stress_test: недопустимое значение --parallel '${PARALLEL_COUNT}' (ожидается целое число >= 1)" >&2
    exit 1
fi

if ! is_positive_int "${SEQ_COUNT}"; then
    echo "stress_test: недопустимое значение --seq '${SEQ_COUNT}' (ожидается целое число >= 1)" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "stress_test: недостаточные привилегии — для запуска контейнеров требуются права суперпользователя (EUID 0 / sudo)" >&2
    exit 1
fi

if [ ! -x "${CATBOX_BIN}" ]; then
    echo "stress_test: бинарник catbox не найден или не исполняемый: ${CATBOX_BIN}" >&2
    exit 1
fi

if [ ! -d "${ROOTFS_SRC}" ]; then
    echo "stress_test: каталог rootfs не найден: ${ROOTFS_SRC}" >&2
    exit 1
fi

CC_BIN="${CC:-gcc}"
if ! command -v "${CC_BIN}" >/dev/null 2>&1; then
    echo "stress_test: компилятор '${CC_BIN}' не найден в PATH" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "stress_test: утилита python3 не найдена в PATH" >&2
    exit 1
fi

WORKER_SRC="${REPO_ROOT}/tests/stress_worker.c"
if [ ! -f "${WORKER_SRC}" ]; then
    echo "stress_test: не найден исходник стресс-воркера: ${WORKER_SRC}" >&2
    exit 1
fi

SHM_HOST_KEY="$((0x43410000 + ($$ & 0x7FFF) * 2))"
SHM_CONT_KEY="$((SHM_HOST_KEY + 1))"
BG_PIDS=()

register_bg_pid() {
    BG_PIDS+=("$1")
}

reap_bg_pids() {
    if [ "${#BG_PIDS[@]}" -eq 0 ]; then
        return 0
    fi
    local pid
    for pid in "${BG_PIDS[@]}"; do
        if kill -0 "${pid}" 2>/dev/null; then
            kill -TERM "${pid}" 2>/dev/null || true
        fi
    done
    sleep 0.1
    for pid in "${BG_PIDS[@]}"; do
        if kill -0 "${pid}" 2>/dev/null; then
            kill -KILL "${pid}" 2>/dev/null || true
        fi
        wait "${pid}" 2>/dev/null || true
    done
    BG_PIDS=()
}

wait_for_ready_file() {
    local ready_file="$1"
    local pid="$2"
    local label="$3"
    local _
    for _ in $(seq 1 100); do
        if [ -f "${ready_file}" ] && grep -Eq '^READY( [0-9]+)?$' "${ready_file}" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "${pid}" 2>/dev/null; then
            echo "stress_test: процесс '${label}' завершился до сигнала READY" >&2
            return 1
        fi
        sleep 0.05
    done
    echo "stress_test: таймаут ожидания READY для '${label}'" >&2
    return 1
}

WORK_DIR="$(mktemp -d /tmp/catbox-stress-XXXXXX)"
cleanup() {
    reap_bg_pids
    if [ -x "${WORK_DIR}/host_stress_worker" ]; then
        "${WORK_DIR}/host_stress_worker" ipc-host-verify-clean "${SHM_HOST_KEY}" "${SHM_CONT_KEY}" >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

pass() {
    echo "[PASS] $1"
}

echo "=== Среда стресс-тестирования catbox ==="
uname -a
echo "CPU на хосте: $(nproc)"
echo "catbox: ${CATBOX_BIN}"
echo "rootfs: ${ROOTFS_SRC}"

echo "=== [1/21] Подготовка временного rootfs и статического stress_worker ==="
ROOTFS="${WORK_DIR}/rootfs"
mkdir -p "${ROOTFS}"
cp -a "${ROOTFS_SRC}/." "${ROOTFS}/"
"${CC_BIN}" -O2 -static -pthread -Wall -Wextra -Werror "${WORKER_SRC}" -o "${ROOTFS}/bin/stress_worker"
cp "${ROOTFS}/bin/stress_worker" "${WORK_DIR}/host_stress_worker"
chmod +x "${ROOTFS}/bin/stress_worker" "${WORK_DIR}/host_stress_worker"
pass "1. Временный rootfs и статический C-воркер готовы"

echo "=== [2/21] Изоляция PID namespace и уборка дочерних процессов ==="
HOST_PID1_COMM="$(cat /proc/1/comm)"
ORPHAN_TAG="catbox-orphan-$$"
PID_OUT="$("${CATBOX_BIN}" run --id stress-pid --rootfs "${ROOTFS}" /bin/sh -c 'echo "MYPID=$$"; ls /proc | grep -E "^[0-9]+$" | wc -l; /bin/sh -c "sleep 30" "$1" >/dev/null 2>&1 &' _ "${ORPHAN_TAG}")"
printf '%s\n' "${PID_OUT}"
printf '%s\n' "${PID_OUT}" | grep -qx 'MYPID=1'
PROC_CNT="$(printf '%s\n' "${PID_OUT}" | sed -n '2p' | tr -d ' ')"
test "${PROC_CNT}" -le 4
sleep 0.1
if pgrep -f "${ORPHAN_TAG}" >/dev/null 2>&1; then
    echo "stress_test: процесс-сирота ${ORPHAN_TAG} выжил после завершения контейнера" >&2
    exit 1
fi
test ! -d /sys/fs/cgroup/catbox/stress-pid
pass "2. PID namespace изолирован (${HOST_PID1_COMM} скрыт, процессов=${PROC_CNT}, сирота убран)"

echo "=== [3/21] Изоляция UTS namespace (hostname) ==="
HOST_NAME_BEFORE="$(hostname)"
CONT_HOST="$("${CATBOX_BIN}" run --id stress-uts --rootfs "${ROOTFS}" --hostname stress-uts-box /bin/hostname)"
HOST_NAME_AFTER="$(hostname)"
test "${CONT_HOST}" = "stress-uts-box"
test "${HOST_NAME_BEFORE}" = "${HOST_NAME_AFTER}"
test ! -d /sys/fs/cgroup/catbox/stress-uts
pass "3. UTS hostname изолирован (контейнер=${CONT_HOST}, хост=${HOST_NAME_AFTER})"

echo "=== [4/21] Изоляция Mount namespace, pivot_root и MS_PRIVATE ==="
SENTINEL="${WORK_DIR}/host_sentinel"
echo "secret_host_file" > "${SENTINEL}"
"${CATBOX_BIN}" run --id stress-mnt --cap-add SYS_ADMIN --no-seccomp --rootfs "${ROOTFS}" /bin/sh -c '
set -eu
test ! -e "$1"
test ! -e /.pivot_old
mkdir -p /tmp/inner_mnt_test
mount -t tmpfs tmpfs /tmp/inner_mnt_test
echo inside_only > /tmp/inner_mnt_test/flag
grep -q "/tmp/inner_mnt_test" /proc/mounts
' _ "${SENTINEL}"
if grep -q 'inner_mnt_test' /proc/mounts; then
    echo "stress_test: внутреннее монтирование /tmp/inner_mnt_test утекло в /proc/mounts хоста" >&2
    exit 1
fi
test ! -d /sys/fs/cgroup/catbox/stress-mnt
pass "4. Mount namespace (MS_PRIVATE) и pivot_root подтверждены"

echo "=== [5/21] Изоляция IPC namespace (SysV SHM) ==="
"${WORK_DIR}/host_stress_worker" ipc-host-create "${SHM_HOST_KEY}"
IPC_OUT="$("${CATBOX_BIN}" run --id stress-ipc --rootfs "${ROOTFS}" /bin/stress_worker ipc-check "${SHM_HOST_KEY}" "${SHM_CONT_KEY}")"
echo "${IPC_OUT}"
printf '%s\n' "${IPC_OUT}" | grep -q 'IPC_ISOLATED_OK'
"${WORK_DIR}/host_stress_worker" ipc-host-verify-clean "${SHM_HOST_KEY}" "${SHM_CONT_KEY}"
test ! -d /sys/fs/cgroup/catbox/stress-ipc
pass "5. SysV SHM изолирован в CLONE_NEWIPC"

echo "=== [6/21] Гигиена переменных окружения и файловых дескрипторов ==="
LEAK_FILE="${WORK_DIR}/secret_fd.txt"
echo "TOP_SECRET_DATA" > "${LEAK_FILE}"
HYGIENE_OUT="$(bash -c '
exec 7<"$1"
export CATBOX_SECRET=leak_value
exec "$2" run --id stress-hygiene --rootfs "$3" /bin/sh -c "if env | grep -q CATBOX_SECRET; then exit 2; fi; /bin/stress_worker fd-check"
' _ "${LEAK_FILE}" "${CATBOX_BIN}" "${ROOTFS}")"
echo "${HYGIENE_OUT}"
printf '%s\n' "${HYGIENE_OUT}" | grep -qx 'EXTRA_FDS=0'
test ! -d /sys/fs/cgroup/catbox/stress-hygiene
pass "6. Окружение очищено, унаследованный fd 7 закрыт (${HYGIENE_OUT})"

echo "=== [7/21] Проброс SIGTERM и эскалация двойного SIGTERM в SIGKILL ==="
TERM_READY="${WORK_DIR}/term.ready"
"${CATBOX_BIN}" run --id stress-sig-term --rootfs "${ROOTFS}" /bin/stress_worker catch-term >"${TERM_READY}" &
CB_PID=$!
register_bg_pid "${CB_PID}"
wait_for_ready_file "${TERM_READY}" "${CB_PID}" "stress-sig-term"
kill -TERM "${CB_PID}"
set +e
wait "${CB_PID}"
EC_TERM=$?
set -e
BG_PIDS=()
echo "Single SIGTERM exit=${EC_TERM}"
test "${EC_TERM}" -eq 42
test ! -d /sys/fs/cgroup/catbox/stress-sig-term

ESC_READY="${WORK_DIR}/esc.ready"
ESC_JSON="${WORK_DIR}/esc.json"
"${CATBOX_BIN}" run --stats-json --id stress-sig-esc --rootfs "${ROOTFS}" /bin/stress_worker ignore-term >"${ESC_READY}" 2>"${ESC_JSON}" &
CB_PID=$!
register_bg_pid "${CB_PID}"
wait_for_ready_file "${ESC_READY}" "${CB_PID}" "stress-sig-esc"
kill -TERM "${CB_PID}"
sleep 0.15
kill -0 "${CB_PID}"
kill -TERM "${CB_PID}"
set +e
wait "${CB_PID}"
EC_ESC=$?
set -e
BG_PIDS=()
echo "Double SIGTERM escalation exit=${EC_ESC}"
test "${EC_ESC}" -eq 137
python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["exitCode"] == 137 and d["termSignal"] == 9, d
' "${ESC_JSON}"
test ! -d /sys/fs/cgroup/catbox/stress-sig-esc
pass "7. Одиночный SIGTERM (42) и эскалация в SIGKILL (137, signal 9) подтверждены"

echo "=== [8/21] Аллокация памяти в пределах лимита (16 MiB при --memory 32M) ==="
MEM_OK_JSON="${WORK_DIR}/mem_ok.json"
MEM_OK_OUT="$("${CATBOX_BIN}" run --stats-json --id stress-mem-ok --memory 32M --rootfs "${ROOTFS}" /bin/stress_worker mem-alloc 16 2>"${MEM_OK_JSON}")"
echo "${MEM_OK_OUT}"
echo "${MEM_OK_OUT}" | grep -q '^ALLOC_OK=16 '
python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["exitCode"] == 0 and d["termSignal"] is None, d
assert d["limits"]["memoryBytes"] == 32 * 1024 * 1024, d
assert 16 * 1024 * 1024 <= d["memory"]["peakBytes"] < 32 * 1024 * 1024, d
print("MEM_OK peakBytes=" + str(d["memory"]["peakBytes"]) + " limit=" + str(d["limits"]["memoryBytes"]))
' "${MEM_OK_JSON}"
test ! -d /sys/fs/cgroup/catbox/stress-mem-ok
pass "8. Аллокация 16 MiB при лимите 32 MiB завершена успешно"

echo "=== [9/21] Срабатывание OOM-killer (48 MiB при --memory 16M) ==="
MEM_OOM_JSON="${WORK_DIR}/mem_oom.json"
set +e
"${CATBOX_BIN}" run --stats-json --id stress-mem-oom --memory 16M --rootfs "${ROOTFS}" /bin/stress_worker mem-alloc 48 2>"${MEM_OOM_JSON}"
EC_OOM=$?
set -e
echo "OOM exit=${EC_OOM}"
cat "${MEM_OOM_JSON}"
test "${EC_OOM}" -eq 137
python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["exitCode"] == 137 and d["termSignal"] == 9, d
assert d["limits"]["memoryBytes"] == 16 * 1024 * 1024, d
assert d["memory"]["peakBytes"] >= 14 * 1024 * 1024, d
print("OOM_KILLED peakBytes=" + str(d["memory"]["peakBytes"]) + " wallTimeUsec=" + str(d["wallTimeUsec"]))
' "${MEM_OOM_JSON}"
test ! -d /sys/fs/cgroup/catbox/stress-mem-oom
pass "9. OOM-killer остановил превышение memory.max=16M (exit 137, signal 9)"

echo "=== [10/21] Однопоточный CPU throttling (--cpu 0.25 за 1200 мс) ==="
CPU_1_JSON="${WORK_DIR}/cpu_1.json"
CPU_1_OUT="$("${CATBOX_BIN}" run --stats-json --id stress-cpu-1 --cpu 0.25 --rootfs "${ROOTFS}" /bin/stress_worker cpu-burn 1200 2>"${CPU_1_JSON}")"
echo "${CPU_1_OUT}"
python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["exitCode"] == 0, d
assert d["wallTimeUsec"] >= 1000000, d
assert d["cpu"]["nrPeriods"] >= 6, d
assert d["cpu"]["nrThrottled"] >= 3, d
assert d["cpu"]["throttledUsec"] > 300000, d
assert d["cpu"]["usageUsec"] <= 600000, d
print("CPU_1T wall=" + str(d["wallTimeUsec"]) + "us usage=" + str(d["cpu"]["usageUsec"]) + "us periods=" + str(d["cpu"]["nrPeriods"]) + " throttled=" + str(d["cpu"]["nrThrottled"]) + " throttled_us=" + str(d["cpu"]["throttledUsec"]))
' "${CPU_1_JSON}"
test ! -d /sys/fs/cgroup/catbox/stress-cpu-1
pass "10. Однопоточное ограничение cpu.max=0.25 подтверждено"

echo "=== [11/21] Многопоточный CPU throttling (4 потока при --cpu 0.5 за 1200 мс) ==="
CPU_MT_JSON="${WORK_DIR}/cpu_mt.json"
CPU_MT_OUT="$("${CATBOX_BIN}" run --stats-json --id stress-cpu-mt --cpu 0.5 --rootfs "${ROOTFS}" /bin/stress_worker cpu-burn-mt 4 1200 2>"${CPU_MT_JSON}")"
echo "${CPU_MT_OUT}"
python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["exitCode"] == 0, d
assert d["wallTimeUsec"] >= 1000000, d
assert d["cpu"]["nrThrottled"] >= 3, d
assert d["cpu"]["usageUsec"] <= 1050000, d
print("CPU_4T wall=" + str(d["wallTimeUsec"]) + "us aggregate_usage=" + str(d["cpu"]["usageUsec"]) + "us periods=" + str(d["cpu"]["nrPeriods"]) + " throttled=" + str(d["cpu"]["nrThrottled"]))
' "${CPU_MT_JSON}"
test ! -d /sys/fs/cgroup/catbox/stress-cpu-mt
pass "11. Совокупное ограничение cpu.max=0.50 для 4 потоков подтверждено"

echo "=== [12/21] Защита от fork-бомбы (--pids 16, 100 попыток fork) ==="
FORK_JSON="${WORK_DIR}/fork.json"
FORK_OUT="$("${CATBOX_BIN}" run --stats-json --id stress-fork --pids 16 --memory 64M --rootfs "${ROOTFS}" /bin/stress_worker fork-bomb 100 350 2>"${FORK_JSON}")"
echo "${FORK_OUT}"
SPAWNED="$(printf '%s\n' "${FORK_OUT}" | sed -n 's/^SPAWNED=\([0-9]*\) FAILED_EAGAIN=\([0-9]*\)$/\1/p')"
FAILED_EA="$(printf '%s\n' "${FORK_OUT}" | sed -n 's/^SPAWNED=\([0-9]*\) FAILED_EAGAIN=\([0-9]*\)$/\2/p')"
test -n "${SPAWNED}" && test "${SPAWNED}" -le 15
test -n "${FAILED_EA}" && test "${FAILED_EA}" -ge 80
python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["exitCode"] == 0, d
assert d["pids"]["peak"] <= 16, d
print("FORK_BOMB pids_peak=" + str(d["pids"]["peak"]) + " pids_current=" + str(d["pids"]["current"]))
' "${FORK_JSON}"
test ! -d /sys/fs/cgroup/catbox/stress-fork
pass "12. Fork-бомба сдержана (spawned=${SPAWNED}, blocked_EAGAIN=${FAILED_EA})"

echo "=== [13/21] Полный жизненный цикл OCI bundle и переопределения CLI ==="
BUNDLE_DIR="${WORK_DIR}/oci-bundle"
mkdir -p "${BUNDLE_DIR}"
"${CATBOX_BIN}" spec --bundle "${BUNDLE_DIR}" --rootfs "${ROOTFS}" --hostname oci-default >/dev/null
cat > "${BUNDLE_DIR}/config.json" <<EOF
{
  "ociVersion": "1.0.2",
  "hostname": "oci-stress-host",
  "root": {
    "path": "${ROOTFS}",
    "readonly": true
  },
  "process": {
    "user": { "uid": 1000, "gid": 2000 },
    "args": ["/bin/sh", "-c", "pwd && echo \$OCI_STRESS && hostname && id -u && id -g && test -c /dev/null"],
    "cwd": "/tmp",
    "env": ["PATH=/bin:/usr/bin", "OCI_STRESS=bundle_ok"],
    "noNewPrivileges": true
  },
  "linux": {
    "cgroupsPath": "/catbox/stress-oci-cg",
    "resources": {
      "memory": { "limit": 67108864 },
      "cpu": { "quota": 50000, "period": 100000 },
      "pids": { "limit": 32 }
    }
  }
}
EOF
OCI_JSON="${WORK_DIR}/oci.json"
OCI_OUT="$("${CATBOX_BIN}" run --bundle "${BUNDLE_DIR}" --stats-json 2>"${OCI_JSON}")"
printf '%s\n' "${OCI_OUT}" | grep -qx '/tmp'
printf '%s\n' "${OCI_OUT}" | grep -qx 'bundle_ok'
printf '%s\n' "${OCI_OUT}" | grep -qx 'oci-stress-host'
printf '%s\n' "${OCI_OUT}" | grep -qx '1000'
printf '%s\n' "${OCI_OUT}" | grep -qx '2000'
python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["containerId"] == "stress-oci-cg", d
assert d["exitCode"] == 0, d
assert d["limits"]["memoryBytes"] == 67108864, d
' "${OCI_JSON}"
if "${CATBOX_BIN}" run --bundle "${BUNDLE_DIR}" /bin/touch /ro_probe 2>/dev/null; then
    echo "stress_test: запись в read-only rootfs OCI bundle неожиданно завершилась успешно" >&2
    exit 1
fi
OVR_OUT="$("${CATBOX_BIN}" run --bundle "${BUNDLE_DIR}" --hostname cli-override-host --user 0:0 /bin/sh -c 'hostname && id -u && id -g')"
printf '%s\n' "${OVR_OUT}" | grep -qx 'cli-override-host'
printf '%s\n' "${OVR_OUT}" | grep -qx '0'
test ! -d /sys/fs/cgroup/catbox/stress-oci-cg
pass "13. OCI bundle, readonly rootfs, user 1000:2000, лимиты и CLI-переопределения подтверждены"

echo "=== [14/21] Capabilities, PR_SET_NO_NEW_PRIVS, --user и /dev ==="
SEC_OUT="$("${CATBOX_BIN}" run --id stress-sec --rootfs "${ROOTFS}" /bin/stress_worker sec-check)"
echo "${SEC_OUT}"
printf '%s\n' "${SEC_OUT}" | grep -qx 'SEC_OK'

DROP_ALL_STATUS="$("${CATBOX_BIN}" run --id stress-cap0 --rootfs "${ROOTFS}" --cap-drop ALL /bin/grep -E '^Cap(Inh|Prm|Eff|Bnd|Amb):' /proc/1/status)"
printf '%s\n' "${DROP_ALL_STATUS}"
for key in CapInh CapPrm CapEff CapBnd CapAmb; do
    printf '%s\n' "${DROP_ALL_STATUS}" | grep -Eq "^${key}:[[:space:]]*0000000000000000$"
done

ALLOW_NNP="$("${CATBOX_BIN}" run --id stress-nnp0 --allow-new-privileges --rootfs "${ROOTFS}" /bin/grep '^NoNewPrivs:' /proc/1/status)"
printf '%s\n' "${ALLOW_NNP}" | grep -Eq '^NoNewPrivs:[[:space:]]*0$'

ROOT_GROUPS="$("${CATBOX_BIN}" run --id stress-groups0 --rootfs "${ROOTFS}" /bin/grep '^Groups:' /proc/1/status)"
printf '%s\n' "${ROOT_GROUPS}" | grep -Eq '^Groups:[[:space:]]*$'

USER_OUT="$("${CATBOX_BIN}" run --id stress-user0 --user 1000:2000 --rootfs "${ROOTFS}" /bin/id)"
echo "${USER_OUT}"
printf '%s\n' "${USER_OUT}" | grep -q 'uid=1000'
printf '%s\n' "${USER_OUT}" | grep -q 'gid=2000'
if printf '%s\n' "${USER_OUT}" | grep -q 'groups=0'; then
    echo "stress_test: обнаружена утечка дополнительной группы 0(root) при --user 1000:2000" >&2
    exit 1
fi
test ! -d /sys/fs/cgroup/catbox/stress-sec
test ! -d /sys/fs/cgroup/catbox/stress-cap0
test ! -d /sys/fs/cgroup/catbox/stress-nnp0
test ! -d /sys/fs/cgroup/catbox/stress-groups0
test ! -d /sys/fs/cgroup/catbox/stress-user0
pass "14. Capabilities, PR_SET_NO_NEW_PRIVS, --user 1000:2000 и /dev подтверждены"

echo "=== [15/21] Защита от подмены /dev и /proc символическими ссылками ==="
for target_dir in dev proc; do
    BAD_ROOT="${WORK_DIR}/bad_root_${target_dir}"
    cp -a "${ROOTFS}" "${BAD_ROOT}"
    rm -rf "${BAD_ROOT:?}/${target_dir}"
    ln -s /tmp "${BAD_ROOT}/${target_dir}"
    SYM_ERR="${WORK_DIR}/sym_${target_dir}.err"
    if "${CATBOX_BIN}" run --id "stress-sym-${target_dir}" --rootfs "${BAD_ROOT}" /bin/true 2>"${SYM_ERR}"; then
        echo "stress_test: символическая ссылка /${target_dir} не была отклонена" >&2
        exit 1
    fi
    cat "${SYM_ERR}"
    grep -q 'символической ссылкой' "${SYM_ERR}"
    test ! -d "/sys/fs/cgroup/catbox/stress-sym-${target_dir}"
done
pass "15. Атака симлинками на /dev и /proc отклонена без утечек cgroup"

echo "=== [16/21] Маскирование и защита путей ядра (maskedPaths и readonlyPaths) ==="
mkdir -p "${ROOTFS}/etc/secret_dir"
echo "top_secret" > "${ROOTFS}/etc/secret_dir/token"
echo "secret_file_body" > "${ROOTFS}/etc/secret_file"
"${CATBOX_BIN}" run --id stress-paths --cap-add SYS_ADMIN --no-seccomp \
    --mask-path /etc/secret_dir --mask-path /etc/secret_file \
    --readonly-path /etc \
    --rootfs "${ROOTFS}" /bin/sh -c '
set -eu
if [ -e /proc/kcore ]; then
    test "$(wc -c < /proc/kcore)" = "0"
fi
if [ -e /proc/sysrq-trigger ]; then
    if echo h > /proc/sysrq-trigger 2>/dev/null; then
        exit 11
    fi
fi
if [ -d /proc/sys ]; then
    if touch /proc/sys/catbox_ro_probe 2>/dev/null; then
        exit 12
    fi
fi
test "$(wc -c < /etc/secret_file)" = "0"
test -z "$(ls -A /etc/secret_dir)"
test "$(stat -c "%a" /etc/secret_dir)" = "755"
if touch /etc/secret_dir/x 2>/dev/null; then
    exit 13
fi
if touch /etc/ro_etc_probe 2>/dev/null; then
    exit 14
fi
'
rm -rf "${ROOTFS}/etc/secret_dir" "${ROOTFS}/etc/secret_file"

SYM_MASK_ROOT="${WORK_DIR}/bad_root_mask_sym"
cp -a "${ROOTFS}" "${SYM_MASK_ROOT}"
ln -s /tmp "${SYM_MASK_ROOT}/etc/mask_symlink"
SYM_MASK_ERR="${WORK_DIR}/sym_mask.err"
if "${CATBOX_BIN}" run --id stress-sym-mask --mask-path /etc/mask_symlink --rootfs "${SYM_MASK_ROOT}" /bin/true 2>"${SYM_MASK_ERR}"; then
    echo "stress_test: символическая ссылка в --mask-path не была отклонена" >&2
    exit 1
fi
grep -q 'символическую ссылку' "${SYM_MASK_ERR}"
test ! -d /sys/fs/cgroup/catbox/stress-paths
test ! -d /sys/fs/cgroup/catbox/stress-sym-mask
pass "16. maskedPaths, readonlyPaths и защита от симлинков подтверждены"

echo "=== [17/21] Фильтрация системных вызовов seccomp, --seccomp и --no-seccomp ==="
SECCOMP_STATUS="$("${CATBOX_BIN}" run --id stress-seccomp-on --rootfs "${ROOTFS}" /bin/grep '^Seccomp:' /proc/1/status)"
printf '%s\n' "${SECCOMP_STATUS}" | grep -Eq '^Seccomp:[[:space:]]*2$'

SECCOMP_CHECK_OUT="$("${CATBOX_BIN}" run --id stress-seccomp-cap --cap-add ALL --rootfs "${ROOTFS}" /bin/stress_worker seccomp-check)"
echo "${SECCOMP_CHECK_OUT}"
printf '%s\n' "${SECCOMP_CHECK_OUT}" | grep -qx 'SECCOMP_OK'

CUSTOM_SECCOMP="${WORK_DIR}/custom_seccomp.json"
cat > "${CUSTOM_SECCOMP}" <<'EOF'
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "names": ["getpriority"],
      "action": "SCMP_ACT_ERRNO",
      "errnoRet": 13
    }
  ]
}
EOF
CUSTOM_SEC_OUT="$("${CATBOX_BIN}" run --id stress-seccomp-custom --seccomp "${CUSTOM_SECCOMP}" --rootfs "${ROOTFS}" /bin/stress_worker prio-check)"
printf '%s\n' "${CUSTOM_SEC_OUT}" | grep -qx 'PRIO_EACCES'

SECCOMP_OFF="$("${CATBOX_BIN}" run --id stress-seccomp-off --no-seccomp --rootfs "${ROOTFS}" /bin/grep '^Seccomp:' /proc/1/status)"
printf '%s\n' "${SECCOMP_OFF}" | grep -Eq '^Seccomp:[[:space:]]*0$'
test ! -d /sys/fs/cgroup/catbox/stress-seccomp-on
test ! -d /sys/fs/cgroup/catbox/stress-seccomp-cap
test ! -d /sys/fs/cgroup/catbox/stress-seccomp-custom
test ! -d /sys/fs/cgroup/catbox/stress-seccomp-off
pass "17. Фильтр seccomp (Seccomp=2, блокировка с CAP_ALL, кастомный JSON и --no-seccomp) подтверждён"

echo "=== [18/21] Изолированный /dev/shm (tmpfs, --shm-size) и лимиты rlimits ==="
"${CATBOX_BIN}" run --id stress-shm --shm-size 4M --user 1000:2000 --rootfs "${ROOTFS}" /bin/sh -c '
set -eu
grep -q "shm /dev/shm tmpfs" /proc/mounts
grep " /dev/shm " /proc/mounts | grep -q "nosuid"
grep " /dev/shm " /proc/mounts | grep -q "nodev"
grep " /dev/shm " /proc/mounts | grep -q "noexec"
test "$(stat -c "%a" /dev/shm)" = "1777"
dd if=/dev/zero of=/dev/shm/ok.bin bs=1048576 count=2 2>/dev/null
rm -f /dev/shm/ok.bin
if dd if=/dev/zero of=/dev/shm/too_big.bin bs=1048576 count=8 2>/dev/null; then
    exit 21
fi
rm -f /dev/shm/too_big.bin
cp /bin/true /dev/shm/try_exec
chmod 755 /dev/shm/try_exec
if /dev/shm/try_exec 2>/dev/null; then
    exit 22
fi
'
RLIMIT_OUT="$("${CATBOX_BIN}" run --id stress-rlimit --rlimit nofile=32:64 --rlimit core=0 --rootfs "${ROOTFS}" /bin/stress_worker rlimit-check 32)"
echo "${RLIMIT_OUT}"
printf '%s\n' "${RLIMIT_OUT}" | grep -q '^RLIMIT_OK '
test ! -d /sys/fs/cgroup/catbox/stress-shm
test ! -d /sys/fs/cgroup/catbox/stress-rlimit
pass "18. Изолированный /dev/shm (1777, noexec, 4M ENOSPC) и rlimits (nofile=32, core=0) подтверждены"

echo "=== [19/21] Сетевая изоляция CLONE_NEWNET (--net none|host и loopback lo) ==="
NET_LO_OUT="$("${CATBOX_BIN}" run --id stress-net-lo --net none --rootfs "${ROOTFS}" /bin/sh -c '
set -eu
IFACES="$(awk -F: "NR>2 {gsub(/ /,\"\",\$1); print \$1}" /proc/net/dev)"
test "${IFACES}" = "lo"
/bin/stress_worker net-loopback
')"
echo "${NET_LO_OUT}"
printf '%s\n' "${NET_LO_OUT}" | grep -q '^NET_LOOPBACK_OK '

NET_READY="${WORK_DIR}/net_host.ready"
"${WORK_DIR}/host_stress_worker" net-listen 0 "${NET_READY}" &
HOST_NET_PID=$!
register_bg_pid "${HOST_NET_PID}"
wait_for_ready_file "${NET_READY}" "${HOST_NET_PID}" "host-net-listen"
TEST_PORT="$(awk 'NR==1 {print $2}' "${NET_READY}")"
is_positive_int "${TEST_PORT}"

NONE_BIND_OUT="$("${CATBOX_BIN}" run --id stress-net-none-bind --net none --rootfs "${ROOTFS}" /bin/stress_worker net-try-bind "${TEST_PORT}")"
printf '%s\n' "${NONE_BIND_OUT}" | grep -qx 'BIND_OK'

set +e
HOST_BIND_OUT="$("${CATBOX_BIN}" run --id stress-net-host-bind --net host --rootfs "${ROOTFS}" /bin/stress_worker net-try-bind "${TEST_PORT}")"
HOST_BIND_EC=$?
set -e
test "${HOST_BIND_EC}" -eq 4
printf '%s\n' "${HOST_BIND_OUT}" | grep -qx 'BIND_EADDRINUSE'

kill -TERM "${HOST_NET_PID}" 2>/dev/null || true
wait "${HOST_NET_PID}" 2>/dev/null || true
BG_PIDS=()
test ! -d /sys/fs/cgroup/catbox/stress-net-lo
test ! -d /sys/fs/cgroup/catbox/stress-net-none-bind
test ! -d /sys/fs/cgroup/catbox/stress-net-host-bind
pass "19. CLONE_NEWNET (--net none + lo TCP, изоляция порта ${TEST_PORT} vs --net host) подтверждён"

echo "=== [20/21] Параллельный запуск (${PARALLEL_COUNT}) и защита от коллизии --id ==="
PAR_DIR="${WORK_DIR}/parallel"
mkdir -p "${PAR_DIR}"
PAR_PIDS=()
for idx in $(seq 1 "${PARALLEL_COUNT}"); do
    (
        OUT_FILE="${PAR_DIR}/${idx}.out"
        JSON_FILE="${PAR_DIR}/${idx}.json"
        "${CATBOX_BIN}" run \
            --stats-json \
            --id "stress-par-${idx}" \
            --hostname "par-box-${idx}" \
            --memory 32M \
            --cpu 0.25 \
            --pids 16 \
            --rootfs "${ROOTFS}" \
            /bin/sh -c 'echo "$(hostname):$$"; /bin/stress_worker mem-alloc 4 >/dev/null; /bin/stress_worker cpu-burn 40 >/dev/null' \
            >"${OUT_FILE}" 2>"${JSON_FILE}"
    ) &
    PAR_PIDS+=($!)
done
BG_PIDS=("${PAR_PIDS[@]}")
PAR_FAIL=0
for pid in "${PAR_PIDS[@]}"; do
    if ! wait "${pid}"; then
        PAR_FAIL=1
    fi
done
BG_PIDS=()
test "${PAR_FAIL}" -eq 0
for idx in $(seq 1 "${PARALLEL_COUNT}"); do
    test "$(cat "${PAR_DIR}/${idx}.out")" = "par-box-${idx}:1"
    python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["containerId"] == sys.argv[2], d
assert d["exitCode"] == 0, d
assert d["memory"]["peakBytes"] >= 4 * 1024 * 1024, d
' "${PAR_DIR}/${idx}.json" "stress-par-${idx}"
    test ! -d "/sys/fs/cgroup/catbox/stress-par-${idx}"
done

"${CATBOX_BIN}" run --id stress-dup --rootfs "${ROOTFS}" /bin/sleep 2 &
DUP_A=$!
register_bg_pid "${DUP_A}"
FOUND_DUP=0
for _ in $(seq 1 40); do
    if [ -d /sys/fs/cgroup/catbox/stress-dup ]; then
        FOUND_DUP=1
        break
    fi
    sleep 0.05
done
test "${FOUND_DUP}" -eq 1
DUP_ERR="${WORK_DIR}/dup.err"
if "${CATBOX_BIN}" run --id stress-dup --rootfs "${ROOTFS}" /bin/true 2>"${DUP_ERR}"; then
    echo "stress_test: дублирующийся --id не был отклонён" >&2
    wait "${DUP_A}" || true
    BG_PIDS=()
    exit 1
fi
cat "${DUP_ERR}"
wait "${DUP_A}"
BG_PIDS=()
test ! -d /sys/fs/cgroup/catbox/stress-dup
pass "20. Параллельные запуски (${PARALLEL_COUNT}) и защита коллизии --id пройдены"

echo "=== [21/21] Серийные запуски (${SEQ_COUNT}) и аудит утечек cgroup/процессов ==="
SEQ_FILE="${WORK_DIR}/seq_stats.jsonl"
: > "${SEQ_FILE}"
for idx in $(seq 1 "${SEQ_COUNT}"); do
    ONE_JSON="${WORK_DIR}/seq_${idx}.json"
    "${CATBOX_BIN}" run --stats-json --id "stress-seq-${idx}" --rootfs "${ROOTFS}" /bin/true 2>"${ONE_JSON}"
    tr '\n' ' ' < "${ONE_JSON}" >> "${SEQ_FILE}"
    printf '\n' >> "${SEQ_FILE}"
    rm -f "${ONE_JSON}"
done

python3 -c '
import json, math, os, platform, statistics, sys

with open(sys.argv[1], encoding="utf-8") as f:
    oom = json.load(f)
with open(sys.argv[2], encoding="utf-8") as f:
    cpu1 = json.load(f)
with open(sys.argv[3], encoding="utf-8") as f:
    cpu4 = json.load(f)
with open(sys.argv[4], encoding="utf-8") as f:
    fork_d = json.load(f)

walls, cpus = [], []
with open(sys.argv[5], encoding="utf-8") as f:
    for line in f:
        d = json.loads(line)
        assert d["exitCode"] == 0, d
        walls.append(d["wallTimeUsec"])
        cpus.append(d["cpu"]["usageUsec"])

walls_s = sorted(walls)
cpus_s = sorted(cpus)
p95_idx = max(0, math.ceil(0.95 * len(walls_s)) - 1)

print(f"SEQ_{len(walls)} wallTimeUsec: min={walls_s[0]} median={int(statistics.median(walls_s))} p95={walls_s[p95_idx]} max={walls_s[-1]}")
print(f"SEQ_{len(cpus)} cpuUsageUsec: min={cpus_s[0]} median={int(statistics.median(cpus_s))} p95={cpus_s[p95_idx]} max={cpus_s[-1]}")

report_path = sys.argv[6]
if report_path:
    report = {
        "kernel": platform.release(),
        "hostCpus": os.cpu_count(),
        "parallelCount": int(sys.argv[7]),
        "sequentialCount": len(walls),
        "oom": {
            "limitBytes": oom["limits"]["memoryBytes"],
            "peakBytes": oom["memory"]["peakBytes"],
            "exitCode": oom["exitCode"],
            "termSignal": oom["termSignal"],
        },
        "cpu1t": {
            "wallTimeUsec": cpu1["wallTimeUsec"],
            "usageUsec": cpu1["cpu"]["usageUsec"],
            "nrPeriods": cpu1["cpu"]["nrPeriods"],
            "nrThrottled": cpu1["cpu"]["nrThrottled"],
            "throttledUsec": cpu1["cpu"]["throttledUsec"],
        },
        "cpu4t": {
            "wallTimeUsec": cpu4["wallTimeUsec"],
            "usageUsec": cpu4["cpu"]["usageUsec"],
            "nrPeriods": cpu4["cpu"]["nrPeriods"],
            "nrThrottled": cpu4["cpu"]["nrThrottled"],
        },
        "forkBomb": {
            "spawned": int(sys.argv[8]),
            "blockedEagain": int(sys.argv[9]),
            "pidsPeak": fork_d["pids"]["peak"],
        },
        "sequential": {
            "wallTimeUsec": {
                "min": walls_s[0],
                "median": int(statistics.median(walls_s)),
                "p95": walls_s[p95_idx],
                "max": walls_s[-1],
            },
            "cpuUsageUsec": {
                "min": cpus_s[0],
                "median": int(statistics.median(cpus_s)),
                "p95": cpus_s[p95_idx],
                "max": cpus_s[-1],
            },
        },
    }
    report_dir = os.path.dirname(os.path.abspath(report_path))
    if report_dir:
        os.makedirs(report_dir, exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=2, ensure_ascii=False)
        out.write("\n")
    print("Сохранён JSON-отчёт стресс-тестирования: " + report_path)
' "${MEM_OOM_JSON}" "${CPU_1_JSON}" "${CPU_MT_JSON}" "${FORK_JSON}" "${SEQ_FILE}" "${REPORT_FILE}" "${PARALLEL_COUNT}" "${SPAWNED}" "${FAILED_EA}"

if [ -d /sys/fs/cgroup/catbox ]; then
    LEFTOVER_CG="$(find /sys/fs/cgroup/catbox -mindepth 1 -maxdepth 1 -type d)"
    if [ -n "${LEFTOVER_CG}" ]; then
        echo "stress_test: обнаружены неудалённые контрольные группы:" >&2
        printf '%s\n' "${LEFTOVER_CG}" >&2
        exit 1
    fi
fi
if pgrep -x stress_worker >/dev/null 2>&1; then
    echo "stress_test: обнаружены незавершённые процессы stress_worker" >&2
    exit 1
fi
pass "21. Профилирование ${SEQ_COUNT} запусков и аудит утечек завершены чисто"

echo "ALL_STRESS_TESTS_PASSED"
