#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CATBOX_BIN=""
RUNC_BIN="runc"
CRUN_BIN="auto"
ROOTFS_SRC="${REPO_ROOT}/.rootfs/busybox"
RUNS_COUNT=50
WARMUP_COUNT=5
PARALLEL_COUNT=16
JSON_REPORT=""
MD_REPORT=""

print_usage() {
    cat <<'EOF'
Использование:
  sudo ./scripts/benchmark_runc.sh [OPTIONS]

Опции:
  --catbox <PATH>, --catbox=<PATH>       Путь к бинарнику catbox (по умолчанию: ./build/catbox или ./build-release/catbox)
  --runc <PATH>, --runc=<PATH>           Путь к бинарнику runc (по умолчанию: runc из PATH)
  --crun <PATH|none>, --crun=<PATH|none> Путь к бинарнику crun (по умолчанию: auto — поиск crun в PATH; none отключает)
  --rootfs <PATH>, --rootfs=<PATH>       Путь к подготовленному rootfs (по умолчанию: ./.rootfs/busybox)
  --runs <N>, --runs=<N>                 Число измеряемых прогонов на сценарий (по умолчанию: 50)
  --warmup <N>, --warmup=<N>             Число прогревочных прогонов (по умолчанию: 5)
  --parallel <N>, --parallel=<N>         Число одновременных контейнеров в параллельном всплеске (по умолчанию: 16)
  --json <FILE>, --json=<FILE>           Сохранить полный JSON-отчёт бенчмарка в файл
  --markdown <FILE>, --markdown=<FILE>   Сохранить Markdown-отчёт с таблицами в файл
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

is_non_negative_int() {
    case "$1" in
        ""|*[!0-9]*)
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
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --catbox требует аргумент" >&2; exit 1; }
            CATBOX_BIN="$2"
            shift 2
            ;;
        --catbox=*)
            CATBOX_BIN="${1#*=}"
            shift
            ;;
        --runc)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --runc требует аргумент" >&2; exit 1; }
            RUNC_BIN="$2"
            shift 2
            ;;
        --runc=*)
            RUNC_BIN="${1#*=}"
            shift
            ;;
        --crun)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --crun требует аргумент" >&2; exit 1; }
            CRUN_BIN="$2"
            shift 2
            ;;
        --crun=*)
            CRUN_BIN="${1#*=}"
            shift
            ;;
        --rootfs)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --rootfs требует аргумент" >&2; exit 1; }
            ROOTFS_SRC="$2"
            shift 2
            ;;
        --rootfs=*)
            ROOTFS_SRC="${1#*=}"
            shift
            ;;
        --runs)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --runs требует аргумент" >&2; exit 1; }
            RUNS_COUNT="$2"
            shift 2
            ;;
        --runs=*)
            RUNS_COUNT="${1#*=}"
            shift
            ;;
        --warmup)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --warmup требует аргумент" >&2; exit 1; }
            WARMUP_COUNT="$2"
            shift 2
            ;;
        --warmup=*)
            WARMUP_COUNT="${1#*=}"
            shift
            ;;
        --parallel)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --parallel требует аргумент" >&2; exit 1; }
            PARALLEL_COUNT="$2"
            shift 2
            ;;
        --parallel=*)
            PARALLEL_COUNT="${1#*=}"
            shift
            ;;
        --json)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --json требует аргумент" >&2; exit 1; }
            JSON_REPORT="$2"
            shift 2
            ;;
        --json=*)
            JSON_REPORT="${1#*=}"
            shift
            ;;
        --markdown)
            [ "$#" -ge 2 ] || { echo "benchmark_runc: флаг --markdown требует аргумент" >&2; exit 1; }
            MD_REPORT="$2"
            shift 2
            ;;
        --markdown=*)
            MD_REPORT="${1#*=}"
            shift
            ;;
        *)
            echo "benchmark_runc: неизвестный параметр '$1' (см. '--help')" >&2
            exit 1
            ;;
    esac
done

if ! is_positive_int "${RUNS_COUNT}"; then
    echo "benchmark_runc: недопустимое значение --runs '${RUNS_COUNT}' (ожидается целое число >= 1)" >&2
    exit 1
fi

if ! is_non_negative_int "${WARMUP_COUNT}"; then
    echo "benchmark_runc: недопустимое значение --warmup '${WARMUP_COUNT}' (ожидается целое число >= 0)" >&2
    exit 1
fi

if ! is_positive_int "${PARALLEL_COUNT}"; then
    echo "benchmark_runc: недопустимое значение --parallel '${PARALLEL_COUNT}' (ожидается целое число >= 1)" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "benchmark_runc: недостаточные привилегии — для запуска контейнеров требуются права суперпользователя (EUID 0 / sudo)" >&2
    exit 1
fi

if [ -z "${CATBOX_BIN}" ]; then
    if [ -x "${REPO_ROOT}/build/catbox" ]; then
        CATBOX_BIN="${REPO_ROOT}/build/catbox"
    elif [ -x "${REPO_ROOT}/build-release/catbox" ]; then
        CATBOX_BIN="${REPO_ROOT}/build-release/catbox"
    else
        CATBOX_BIN="${REPO_ROOT}/build/catbox"
    fi
fi

if [ ! -x "${CATBOX_BIN}" ]; then
    echo "benchmark_runc: бинарник catbox не найден или не исполняемый: ${CATBOX_BIN}" >&2
    exit 1
fi

RUNC_RESOLVED="$(command -v "${RUNC_BIN}" || true)"
if [ -z "${RUNC_RESOLVED}" ] || [ ! -x "${RUNC_RESOLVED}" ]; then
    echo "benchmark_runc: бинарник runc не найден или не исполняемый: ${RUNC_BIN}" >&2
    exit 1
fi
RUNC_BIN="${RUNC_RESOLVED}"

if [ "${CRUN_BIN}" = "none" ]; then
    CRUN_BIN=""
elif [ "${CRUN_BIN}" = "auto" ]; then
    CRUN_RESOLVED="$(command -v crun || true)"
    if [ -n "${CRUN_RESOLVED}" ] && [ -x "${CRUN_RESOLVED}" ]; then
        CRUN_BIN="${CRUN_RESOLVED}"
    else
        CRUN_BIN=""
    fi
else
    CRUN_RESOLVED="$(command -v "${CRUN_BIN}" || true)"
    if [ -z "${CRUN_RESOLVED}" ] || [ ! -x "${CRUN_RESOLVED}" ]; then
        echo "benchmark_runc: бинарник crun не найден или не исполняемый: ${CRUN_BIN}" >&2
        exit 1
    fi
    CRUN_BIN="${CRUN_RESOLVED}"
fi

if [ ! -d "${ROOTFS_SRC}" ]; then
    echo "benchmark_runc: каталог rootfs не найден: ${ROOTFS_SRC}" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "benchmark_runc: утилита python3 не найдена в PATH" >&2
    exit 1
fi

CGROUP_FS_TYPE="$(stat -fc %T /sys/fs/cgroup 2>/dev/null || true)"
if [ "${CGROUP_FS_TYPE}" != "cgroup2fs" ]; then
    echo "benchmark_runc: в /sys/fs/cgroup ожидается cgroup2fs, получено '${CGROUP_FS_TYPE}'" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d /tmp/catbox-bench-XXXXXX)"
RUNC_ROOT="${WORK_DIR}/runc-state"
CRUN_ROOT="${WORK_DIR}/crun-state"
mkdir -p "${RUNC_ROOT}" "${CRUN_ROOT}"
chmod 700 "${RUNC_ROOT}" "${CRUN_ROOT}"

cleanup() {
    if [ -d "${RUNC_ROOT}" ] && [ -x "${RUNC_BIN}" ]; then
        local leftover
        leftover="$("${RUNC_BIN}" --root "${RUNC_ROOT}" list -q 2>/dev/null || true)"
        if [ -n "${leftover}" ]; then
            local cid
            for cid in ${leftover}; do
                "${RUNC_BIN}" --root "${RUNC_ROOT}" delete -f "${cid}" >/dev/null 2>&1 || true
            done
        fi
    fi
    if [ -n "${CRUN_BIN}" ] && [ -d "${CRUN_ROOT}" ] && [ -x "${CRUN_BIN}" ]; then
        local leftover_cr
        leftover_cr="$("${CRUN_BIN}" --root "${CRUN_ROOT}" list -q 2>/dev/null || true)"
        if [ -n "${leftover_cr}" ]; then
            local cid
            for cid in ${leftover_cr}; do
                "${CRUN_BIN}" --root "${CRUN_ROOT}" delete -f "${cid}" >/dev/null 2>&1 || true
            done
        fi
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

BUNDLE_MIN="${WORK_DIR}/bundle-minimal"
BUNDLE_LIM="${WORK_DIR}/bundle-limits"
BUNDLE_RUNC_DEF="${WORK_DIR}/bundle-runc-default"
BUNDLE_CRUN_DEF="${WORK_DIR}/bundle-crun-default"
ROOTFS_PLAIN="${WORK_DIR}/rootfs-plain"

mkdir -p "${ROOTFS_PLAIN}" "${BUNDLE_MIN}/rootfs" "${BUNDLE_LIM}/rootfs" "${BUNDLE_RUNC_DEF}/rootfs"
cp -a "${ROOTFS_SRC}/." "${ROOTFS_PLAIN}/"
cp -a "${ROOTFS_SRC}/." "${BUNDLE_MIN}/rootfs/"
cp -a "${ROOTFS_SRC}/." "${BUNDLE_LIM}/rootfs/"
cp -a "${ROOTFS_SRC}/." "${BUNDLE_RUNC_DEF}/rootfs/"

"${RUNC_BIN}" spec --bundle "${BUNDLE_RUNC_DEF}"

if [ -n "${CRUN_BIN}" ]; then
    mkdir -p "${BUNDLE_CRUN_DEF}/rootfs"
    cp -a "${ROOTFS_SRC}/." "${BUNDLE_CRUN_DEF}/rootfs/"
    (cd "${BUNDLE_CRUN_DEF}" && "${CRUN_BIN}" spec)
else
    BUNDLE_CRUN_DEF=""
fi

python3 -c '
import json, os, sys

bundle_min = sys.argv[1]
bundle_lim = sys.argv[2]
bundle_def = sys.argv[3]
bundle_crun_def = sys.argv[4]

base_spec = {
    "ociVersion": "1.0.2",
    "hostname": "bench-box",
    "root": {
        "path": "rootfs",
        "readonly": True,
    },
    "process": {
        "terminal": False,
        "user": {"uid": 0, "gid": 0},
        "args": ["/bin/true"],
        "env": [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "TERM=xterm",
            "HOME=/root",
        ],
        "cwd": "/",
        "noNewPrivileges": True,
        "capabilities": {
            "bounding": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
            "effective": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
            "inheritable": [],
            "permitted": ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE"],
            "ambient": [],
        },
    },
    "mounts": [
        {
            "destination": "/proc",
            "type": "proc",
            "source": "proc",
            "options": ["nosuid", "noexec", "nodev"],
        },
        {
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"],
        },
    ],
    "linux": {
        "namespaces": [
            {"type": "pid"},
            {"type": "mount"},
            {"type": "uts"},
            {"type": "ipc"},
        ]
    },
}

with open(os.path.join(bundle_min, "config.json"), "w", encoding="utf-8") as f:
    json.dump(base_spec, f, indent=2)
    f.write("\n")

lim_spec = json.loads(json.dumps(base_spec))
lim_spec["linux"]["resources"] = {
    "memory": {"limit": 67108864},
    "cpu": {"quota": 50000, "period": 100000},
    "pids": {"limit": 64},
}
with open(os.path.join(bundle_lim, "config.json"), "w", encoding="utf-8") as f:
    json.dump(lim_spec, f, indent=2)
    f.write("\n")

for cfg_dir in (bundle_def, bundle_crun_def):
    if not cfg_dir:
        continue
    def_cfg = os.path.join(cfg_dir, "config.json")
    with open(def_cfg, "r", encoding="utf-8") as f:
        def_spec = json.load(f)
    def_spec["hostname"] = "bench-box"
    def_spec["root"]["path"] = "rootfs"
    def_spec["root"]["readonly"] = True
    def_spec["process"]["terminal"] = False
    def_spec["process"]["args"] = ["/bin/true"]
    with open(def_cfg, "w", encoding="utf-8") as f:
        json.dump(def_spec, f, indent=2)
        f.write("\n")
' "${BUNDLE_MIN}" "${BUNDLE_LIM}" "${BUNDLE_RUNC_DEF}" "${BUNDLE_CRUN_DEF}"

echo "=== Среда бенчмарка catbox vs crun / runc ==="
uname -a
"${CATBOX_BIN}" --version
"${RUNC_BIN}" --version | head -n 2
if [ -n "${CRUN_BIN}" ]; then
    "${CRUN_BIN}" --version | head -n 2
else
    echo "crun: отключён или не найден"
fi
echo "Параметры: warmup=${WARMUP_COUNT}, runs=${RUNS_COUNT}, parallel=${PARALLEL_COUNT}"

python3 -c '
import json, math, os, platform, signal, statistics, subprocess, sys, time

catbox_bin = sys.argv[1]
runc_bin = sys.argv[2]
runc_root = sys.argv[3]
rootfs_plain = sys.argv[4]
bundle_min = sys.argv[5]
bundle_lim = sys.argv[6]
bundle_def = sys.argv[7]
runs_count = int(sys.argv[8])
warmup_count = int(sys.argv[9])
parallel_count = int(sys.argv[10])
json_report_path = sys.argv[11]
md_report_path = sys.argv[12]
crun_bin = sys.argv[13]
crun_root = sys.argv[14]
bundle_crun_def = sys.argv[15]
has_crun = bool(crun_bin)

def read_cmd_output(cmd):
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True)
    return res.stdout.strip()

def read_cpu_model():
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        return parts[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"

def run_measured(cmd):
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    err_bytes = b""
    try:
        t0 = time.perf_counter_ns()
        _, status, ru = os.wait4(proc.pid, 0)
        t1 = time.perf_counter_ns()
        rc = os.waitstatus_to_exitcode(status)
        proc.returncode = rc
        if proc.stderr is not None:
            err_bytes = proc.stderr.read()
    finally:
        if proc.stderr is not None:
            proc.stderr.close()

    if rc != 0:
        err_text = err_bytes.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Команда завершилась с кодом {rc}: {cmd}\n{err_text}")

    return {
        "wallMs": (t1 - t0) / 1e6,
        "cpuMs": (ru.ru_utime + ru.ru_stime) * 1e3,
    }

def percentile(sorted_vals, q):
    idx = max(0, math.ceil(q * len(sorted_vals)) - 1)
    return sorted_vals[idx]

def summarize(samples):
    walls = sorted(s["wallMs"] for s in samples)
    cpus = sorted(s["cpuMs"] for s in samples)
    stdev = statistics.stdev(walls) if len(walls) >= 2 else 0.0
    return {
        "n": len(walls),
        "minMs": round(walls[0], 3),
        "medianMs": round(statistics.median(walls), 3),
        "meanMs": round(statistics.mean(walls), 3),
        "stdevMs": round(stdev, 3),
        "p95Ms": round(percentile(walls, 0.95), 3),
        "p99Ms": round(percentile(walls, 0.99), 3),
        "maxMs": round(walls[-1], 3),
        "medianCpuMs": round(statistics.median(cpus), 3),
    }

def run_burst(cmd_builder, count):
    procs = []
    waited = set()
    failures = []
    t0 = time.perf_counter_ns()
    try:
        for i in range(count):
            proc = subprocess.Popen(
                cmd_builder(i),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            procs.append(proc)

        for proc in procs:
            _, status = os.waitpid(proc.pid, 0)
            waited.add(proc.pid)
            rc = os.waitstatus_to_exitcode(status)
            proc.returncode = rc
            err_bytes = b""
            if proc.stderr is not None:
                err_bytes = proc.stderr.read()
                proc.stderr.close()
            if rc != 0:
                failures.append((rc, err_bytes.decode("utf-8", errors="replace").strip()))
        t1 = time.perf_counter_ns()
    finally:
        for proc in procs:
            if proc.pid not in waited:
                try:
                    os.kill(proc.pid, signal.SIGTERM)
                except OSError:
                    pass
        for proc in procs:
            if proc.pid not in waited:
                try:
                    _, st = os.waitpid(proc.pid, os.WNOHANG)
                    if st == 0:
                        time.sleep(0.05)
                        os.kill(proc.pid, signal.SIGKILL)
                        os.waitpid(proc.pid, 0)
                except OSError:
                    pass
                waited.add(proc.pid)
            if proc.stderr is not None and not proc.stderr.closed:
                proc.stderr.close()
    if failures:
        raise RuntimeError(f"Сбой параллельного запуска ({len(failures)}/{count}): {failures[0]}")
    return (t1 - t0) / 1e6

series_min = {"catbox_rootfs": [], "catbox_bundle": [], "runc_bundle": []}
if has_crun:
    series_min["crun_bundle"] = []
for round_idx in range(-warmup_count, runs_count):
    tag = f"w{round_idx + warmup_count}" if round_idx < 0 else f"r{round_idx}"
    r_cb_rf = run_measured([
        catbox_bin, "run",
        "--id", f"bench-cb-rf-{tag}",
        "--hostname", "bench-box",
        "--rootfs", rootfs_plain,
        "/bin/true",
    ])
    r_cb_b = run_measured([
        catbox_bin, "run",
        "--id", f"bench-cb-min-{tag}",
        "--bundle", bundle_min,
    ])
    r_cr_b = run_measured([
        crun_bin, "--cgroup-manager=cgroupfs",
        "--root", crun_root,
        "run", "--bundle", bundle_min,
        f"bench-cr-min-{tag}",
    ]) if has_crun else None
    r_rc_b = run_measured([
        runc_bin, "--root", runc_root,
        "run", "--bundle", bundle_min,
        f"bench-rc-min-{tag}",
    ])
    if round_idx >= 0:
        series_min["catbox_rootfs"].append(r_cb_rf)
        series_min["catbox_bundle"].append(r_cb_b)
        if has_crun:
            series_min["crun_bundle"].append(r_cr_b)
        series_min["runc_bundle"].append(r_rc_b)

series_lim = {"catbox_rootfs_limits": [], "catbox_bundle_limits": [], "runc_bundle_limits": []}
if has_crun:
    series_lim["crun_bundle_limits"] = []
for round_idx in range(-warmup_count, runs_count):
    tag = f"w{round_idx + warmup_count}" if round_idx < 0 else f"r{round_idx}"
    r_cb_rfl = run_measured([
        catbox_bin, "run",
        "--id", f"bench-cb-rfl-{tag}",
        "--hostname", "bench-box",
        "--memory", "64M",
        "--cpu", "0.5",
        "--pids", "64",
        "--rootfs", rootfs_plain,
        "/bin/true",
    ])
    r_cb_bl = run_measured([
        catbox_bin, "run",
        "--id", f"bench-cb-lim-{tag}",
        "--bundle", bundle_lim,
    ])
    r_cr_bl = run_measured([
        crun_bin, "--cgroup-manager=cgroupfs",
        "--root", crun_root,
        "run", "--bundle", bundle_lim,
        f"bench-cr-lim-{tag}",
    ]) if has_crun else None
    r_rc_bl = run_measured([
        runc_bin, "--root", runc_root,
        "run", "--bundle", bundle_lim,
        f"bench-rc-lim-{tag}",
    ])
    if round_idx >= 0:
        series_lim["catbox_rootfs_limits"].append(r_cb_rfl)
        series_lim["catbox_bundle_limits"].append(r_cb_bl)
        if has_crun:
            series_lim["crun_bundle_limits"].append(r_cr_bl)
        series_lim["runc_bundle_limits"].append(r_rc_bl)

runc_def_samples = []
crun_def_samples = []
for round_idx in range(-warmup_count, runs_count):
    tag = f"w{round_idx + warmup_count}" if round_idx < 0 else f"r{round_idx}"
    r_cr_def = run_measured([
        crun_bin, "--cgroup-manager=cgroupfs",
        "--root", crun_root,
        "run", "--bundle", bundle_crun_def,
        f"bench-cr-def-{tag}",
    ]) if has_crun else None
    r_def = run_measured([
        runc_bin, "--root", runc_root,
        "run", "--bundle", bundle_def,
        f"bench-rc-def-{tag}",
    ])
    if round_idx >= 0:
        if has_crun:
            crun_def_samples.append(r_cr_def)
        runc_def_samples.append(r_def)

burst_rounds = 3 if runs_count >= 3 else runs_count
catbox_bursts = []
crun_bursts = []
runc_bursts = []
for b_idx in range(-1 if warmup_count > 0 else 0, burst_rounds):
    tag = f"w{b_idx + 1}" if b_idx < 0 else f"r{b_idx}"
    cb_wall = run_burst(
        lambda i, t=tag: [catbox_bin, "run", "--id", f"bench-par-cb-{t}-{i}", "--bundle", bundle_min],
        parallel_count,
    )
    cr_wall = run_burst(
        lambda i, t=tag: [crun_bin, "--cgroup-manager=cgroupfs", "--root", crun_root, "run", "--bundle", bundle_min, f"bench-par-cr-{t}-{i}"],
        parallel_count,
    ) if has_crun else None
    rc_wall = run_burst(
        lambda i, t=tag: [runc_bin, "--root", runc_root, "run", "--bundle", bundle_min, f"bench-par-rc-{t}-{i}"],
        parallel_count,
    )
    if b_idx >= 0:
        catbox_bursts.append(cb_wall)
        if has_crun:
            crun_bursts.append(cr_wall)
        runc_bursts.append(rc_wall)

leftover_cb = []
if os.path.isdir("/sys/fs/cgroup/catbox"):
    leftover_cb = [e for e in os.listdir("/sys/fs/cgroup/catbox") if e.startswith("bench-")]
if leftover_cb:
    raise RuntimeError(f"Обнаружены неудалённые cgroups catbox: {leftover_cb}")

leftover_root_cg = [e for e in os.listdir("/sys/fs/cgroup") if e.startswith("bench-")]
if leftover_root_cg:
    raise RuntimeError(f"Обнаружены неудалённые корневые cgroups: {leftover_root_cg}")

leftover_runc = read_cmd_output([runc_bin, "--root", runc_root, "list", "-q"])
if leftover_runc:
    raise RuntimeError(f"Обнаружены неудалённые состояния runc: {leftover_runc}")

if has_crun:
    leftover_crun = read_cmd_output([crun_bin, "--root", crun_root, "list", "-q"])
    if leftover_crun:
        raise RuntimeError(f"Обнаружены неудалённые состояния crun: {leftover_crun}")

summary_min = {k: summarize(v) for k, v in series_min.items()}
summary_lim = {k: summarize(v) for k, v in series_lim.items()}
summary_def = summarize(runc_def_samples)
summary_crun_def = summarize(crun_def_samples) if has_crun else None

cb_burst_med = statistics.median(catbox_bursts)
rc_burst_med = statistics.median(runc_bursts)
parallel_summary = {
    "parallelCount": parallel_count,
    "rounds": burst_rounds,
    "catbox": {
        "burstsMs": [round(x, 3) for x in catbox_bursts],
        "medianWallMs": round(cb_burst_med, 3),
        "containersPerSec": round(parallel_count / (cb_burst_med / 1000.0), 2),
    },
    "runc": {
        "burstsMs": [round(x, 3) for x in runc_bursts],
        "medianWallMs": round(rc_burst_med, 3),
        "containersPerSec": round(parallel_count / (rc_burst_med / 1000.0), 2),
    },
}
if has_crun:
    cr_burst_med = statistics.median(crun_bursts)
    parallel_summary["crun"] = {
        "burstsMs": [round(x, 3) for x in crun_bursts],
        "medianWallMs": round(cr_burst_med, 3),
        "containersPerSec": round(parallel_count / (cr_burst_med / 1000.0), 2),
    }

catbox_real = os.path.realpath(catbox_bin)
runc_real = os.path.realpath(runc_bin)
catbox_bytes = os.path.getsize(catbox_real)
runc_bytes = os.path.getsize(runc_real)

comparison = {
    "minimalBundleRatio": round(summary_min["runc_bundle"]["medianMs"] / summary_min["catbox_bundle"]["medianMs"], 2),
    "limitsBundleRatio": round(summary_lim["runc_bundle_limits"]["medianMs"] / summary_lim["catbox_bundle_limits"]["medianMs"], 2),
    "runcDefaultVsCatboxBundleRatio": round(summary_def["medianMs"] / summary_min["catbox_bundle"]["medianMs"], 2),
    "parallelBurstRatio": round(rc_burst_med / cb_burst_med, 2),
    "cpuTimeRatio": round(summary_min["runc_bundle"]["medianCpuMs"] / summary_min["catbox_bundle"]["medianCpuMs"], 2),
    "binarySizeRatio": round(runc_bytes / catbox_bytes, 2),
}

env_info = {
    "kernel": platform.release(),
    "architecture": platform.machine(),
    "cpuModel": read_cpu_model(),
    "hostCpus": os.cpu_count(),
    "catboxVersion": read_cmd_output([catbox_bin, "--version"]),
    "runcVersion": read_cmd_output([runc_bin, "--version"]).splitlines()[0],
    "catboxBinaryBytes": catbox_bytes,
    "runcBinaryBytes": runc_bytes,
}

if has_crun:
    crun_real = os.path.realpath(crun_bin)
    crun_bytes = os.path.getsize(crun_real)
    env_info["crunVersion"] = read_cmd_output([crun_bin, "--version"]).splitlines()[0]
    env_info["crunBinaryBytes"] = crun_bytes
    comparison["crunMinimalBundleRatio"] = round(summary_min["crun_bundle"]["medianMs"] / summary_min["catbox_bundle"]["medianMs"], 2)
    comparison["crunLimitsBundleRatio"] = round(summary_lim["crun_bundle_limits"]["medianMs"] / summary_lim["catbox_bundle_limits"]["medianMs"], 2)
    comparison["crunDefaultVsCatboxBundleRatio"] = round(summary_crun_def["medianMs"] / summary_min["catbox_bundle"]["medianMs"], 2)
    comparison["crunParallelBurstRatio"] = round(cr_burst_med / cb_burst_med, 2)
    comparison["crunCpuTimeRatio"] = round(summary_min["crun_bundle"]["medianCpuMs"] / summary_min["catbox_bundle"]["medianCpuMs"], 2)
    comparison["crunBinarySizeRatio"] = round(crun_bytes / catbox_bytes, 2)

report = {
    "environment": env_info,
    "config": {
        "warmup": warmup_count,
        "runs": runs_count,
        "parallelCount": parallel_count,
    },
    "minimal": summary_min,
    "limits": summary_lim,
    "runcDefault": summary_def,
    "parallel": parallel_summary,
    "comparison": comparison,
}
if has_crun:
    report["crunDefault"] = summary_crun_def

def fmt_mb(n_bytes):
    return f"{n_bytes / (1024 * 1024):.2f} MiB ({n_bytes} B)"

rows = [
    ("catbox --rootfs (minimal)", summary_min["catbox_rootfs"]),
    ("catbox --bundle (minimal OCI)", summary_min["catbox_bundle"]),
]
if has_crun:
    rows.append(("crun run --bundle (minimal OCI)", summary_min["crun_bundle"]))
rows.extend([
    ("runc run --bundle (minimal OCI)", summary_min["runc_bundle"]),
    ("catbox --rootfs + cgroups limits", summary_lim["catbox_rootfs_limits"]),
    ("catbox --bundle + cgroups limits", summary_lim["catbox_bundle_limits"]),
])
if has_crun:
    rows.append(("crun run + cgroups limits", summary_lim["crun_bundle_limits"]))
rows.append(("runc run + cgroups limits", summary_lim["runc_bundle_limits"]))
if has_crun:
    rows.append(("crun spec default (reference)", summary_crun_def))
rows.append(("runc spec default (reference)", summary_def))

title_suffix = "crun и runc" if has_crun else "runc"
md_lines = [
    f"# Сравнительный бенчмарк времени старта: catbox vs {title_suffix}",
    "",
    "- **Ядро Linux:** `" + env_info["kernel"] + "` (`" + env_info["architecture"] + "`)",
    "- **Процессор:** `" + env_info["cpuModel"] + "` (vCPU: `" + str(env_info["hostCpus"]) + "`)",
    "- **Версия catbox:** `" + env_info["catboxVersion"] + "` — размер `" + fmt_mb(catbox_bytes) + "`",
]
if has_crun:
    md_lines.append("- **Версия crun:** `" + env_info["crunVersion"] + "` — размер `" + fmt_mb(crun_bytes) + "`")
md_lines.extend([
    "- **Версия runc:** `" + env_info["runcVersion"] + "` — размер `" + fmt_mb(runc_bytes) + "`",
    "- **Параметры прогона:** `warmup=" + str(warmup_count) + "`, `runs=" + str(runs_count) + "`, `parallel=" + str(parallel_count) + "`",
    "",
    "## Последовательный старт и завершение (`/bin/true`)",
    "",
    "| Сценарий | N | min (мс) | median (мс) | mean ± stdev (мс) | p95 (мс) | p99 (мс) | max (мс) | CPU median (мс) |",
    "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
])
for label, st in rows:
    md_lines.append(
        "| {label} | {n} | {minMs:.2f} | {medianMs:.2f} | {meanMs:.2f} ± {stdevMs:.2f} | "
        "{p95Ms:.2f} | {p99Ms:.2f} | {maxMs:.2f} | {medianCpuMs:.2f} |".format(
            label=label,
            **st,
        )
    )

par_cb = parallel_summary["catbox"]
par_rc = parallel_summary["runc"]
md_lines.extend([
    "",
    f"## Параллельный всплеск ({parallel_count} контейнеров одновременно, minimal OCI bundle)",
    "",
    "| Рантайм | Прогонов | Медиана залпа (мс) | Пропускная способность (конт./с) |",
    "|---|---:|---:|---:|",
    "| catbox | {r} | {w:.2f} | {cps:.2f} |".format(
        r=burst_rounds, w=par_cb["medianWallMs"], cps=par_cb["containersPerSec"]
    ),
])
if has_crun:
    par_cr = parallel_summary["crun"]
    md_lines.append(
        "| crun | {r} | {w:.2f} | {cps:.2f} |".format(
            r=burst_rounds, w=par_cr["medianWallMs"], cps=par_cr["containersPerSec"]
        )
    )
md_lines.extend([
    "| runc | {r} | {w:.2f} | {cps:.2f} |".format(
        r=burst_rounds, w=par_rc["medianWallMs"], cps=par_rc["containersPerSec"]
    ),
    "",
    "## Сводные коэффициенты",
    "",
    "- **Эквивалентный minimal OCI bundle (`runc / catbox` по медиане):** `{minimalBundleRatio}x`".format(**comparison),
    "- **Эквивалентный OCI bundle + cgroups v2 (`memory=64M, cpu=0.5, pids=64`):** `{limitsBundleRatio}x`".format(**comparison),
    "- **Штатный профиль `runc spec` vs `catbox --bundle`:** `{runcDefaultVsCatboxBundleRatio}x`".format(**comparison),
    "- **Параллельный всплеск (`{p}` контейнеров, `runc / catbox`):** `{r}x`".format(p=parallel_count, r=comparison["parallelBurstRatio"]),
    "- **Процессорное время (CPU median `runc / catbox`):** `{cpuTimeRatio}x`".format(**comparison),
    "- **Размер бинарника (`runc / catbox`):** `{binarySizeRatio}x`".format(**comparison),
])
if has_crun:
    md_lines.extend([
        "- **Эквивалентный minimal OCI bundle (`crun / catbox` по медиане):** `{crunMinimalBundleRatio}x`".format(**comparison),
        "- **Параллельный всплеск (`{p}` контейнеров, `crun / catbox`):** `{r}x`".format(p=parallel_count, r=comparison["crunParallelBurstRatio"]),
        "- **Процессорное время (CPU median `crun / catbox`):** `{crunCpuTimeRatio}x`".format(**comparison),
        "- **Размер бинарника (`crun / catbox`):** `{crunBinarySizeRatio}x`".format(**comparison),
    ])
md_text = "\n".join(md_lines) + "\n"

print(f"\n=== Итоги бенчмарка catbox vs {title_suffix} ===")
bin_line = f"Размер бинарников: catbox={fmt_mb(catbox_bytes)}"
if has_crun:
    bin_line += f" | crun={fmt_mb(crun_bytes)}"
bin_line += f" | runc={fmt_mb(runc_bytes)} (runc/catbox=" + str(comparison["binarySizeRatio"]) + "x)"
print(bin_line)
print("{:>34} | {:>10} | {:>7} | {:>7} | {:>9}".format("Сценарий", "median(мс)", "p95(мс)", "p99(мс)", "CPU(мс)"))
for label, st in rows:
    print("{label:>34} | {medianMs:10.2f} | {p95Ms:7.2f} | {p99Ms:7.2f} | {medianCpuMs:9.2f}".format(label=label, **st))
par_msg = "Параллельный запуск ({p}x): catbox={cb_w:.2f} мс ({cb_c:.1f} конт./с)".format(
    p=parallel_count, cb_w=par_cb["medianWallMs"], cb_c=par_cb["containersPerSec"]
)
if has_crun:
    par_cr = parallel_summary["crun"]
    par_msg += " | crun={cr_w:.2f} мс ({cr_c:.1f} конт./с)".format(
        cr_w=par_cr["medianWallMs"], cr_c=par_cr["containersPerSec"]
    )
par_msg += " | runc={rc_w:.2f} мс ({rc_c:.1f} конт./с) | vs runc={sp}x".format(
    rc_w=par_rc["medianWallMs"], rc_c=par_rc["containersPerSec"], sp=comparison["parallelBurstRatio"]
)
print(par_msg)
print(
    "Против runc: minimal OCI={minimalBundleRatio}x, "
    "OCI+limits={limitsBundleRatio}x, vs runc default={runcDefaultVsCatboxBundleRatio}x, "
    "CPU time ratio={cpuTimeRatio}x".format(**comparison)
)
if has_crun:
    print(
        "Против crun: minimal OCI={crunMinimalBundleRatio}x, "
        "parallel burst={crunParallelBurstRatio}x, CPU time ratio={crunCpuTimeRatio}x".format(**comparison)
    )

if json_report_path:
    parent = os.path.dirname(os.path.abspath(json_report_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(json_report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print("Сохранён JSON-отчёт бенчмарка: " + json_report_path)

if md_report_path:
    parent = os.path.dirname(os.path.abspath(md_report_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(md_report_path, "w", encoding="utf-8") as f:
        f.write(md_text)
    print("Сохранён Markdown-отчёт бенчмарка: " + md_report_path)
' \
    "${CATBOX_BIN}" \
    "${RUNC_BIN}" \
    "${RUNC_ROOT}" \
    "${ROOTFS_PLAIN}" \
    "${BUNDLE_MIN}" \
    "${BUNDLE_LIM}" \
    "${BUNDLE_RUNC_DEF}" \
    "${RUNS_COUNT}" \
    "${WARMUP_COUNT}" \
    "${PARALLEL_COUNT}" \
    "${JSON_REPORT}" \
    "${MD_REPORT}" \
    "${CRUN_BIN}" \
    "${CRUN_ROOT}" \
    "${BUNDLE_CRUN_DEF}"

echo "BENCHMARK_COMPLETE"
