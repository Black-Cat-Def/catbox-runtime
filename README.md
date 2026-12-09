# catbox

Контейнерный рантайм для Linux на C++17 без фонового демона (версия `0.2.0`). Изолирует процессы, файловую систему и сеть через системные вызовы ядра (namespaces `PID`/`Mount`/`UTS`/`IPC`/`Network`, `pivot_root`, `/dev` и `/dev/shm` на `tmpfs`, `maskedPaths`, `readonlyPaths`), ограничивает ресурсы через `cgroups v2` (`memory.*`, `cpu.*`, `pids.*`) и `setrlimit`, фильтрует системные вызовы через нативный cBPF `seccomp`, поддерживает профиль OCI Runtime Spec (`config.json`, `catbox spec`, `--bundle`) и вывод телеметрии (`--stats`, `--stats-json`).

Полный справочник по флагам CLI, полям OCI `config.json`, модели безопасности и телеметрии находится в [docs/MANUAL.md](docs/MANUAL.md).

## Архитектура и схема работы

Запуск построен по двухпроцессной схеме: родительский супервайзер на хосте и дочерний процесс, который становится `PID 1` внутри контейнера. Порядок инициализации синхронизируется через анонимный канал `pipe2(O_CLOEXEC)`, чтобы целевая команда не стартовала раньше настройки `cgroups v2`.

```mermaid
sequenceDiagram
    autonumber
    actor User as Пользователь / CLI
    participant Supervisor as Родитель (Supervisor)
    participant Cgroup as cgroups v2 (/sys/fs/cgroup/catbox)
    participant Pipe as SyncPipe (pipe2)
    participant Container as Потомок (Container Init)

    User->>Supervisor: catbox run [OPTIONS] (--rootfs <PATH> | --bundle <PATH>) [--] <CMD>
    Supervisor->>Supervisor: Разбор CLI / OCI config.json, валидация путей/rlimits, проверка EUID == 0
    Supervisor->>Supervisor: realpath(rootfs), компиляция cBPF seccomp, MmapStack (256 КБ + guard page)
    Supervisor->>Pipe: pipe2(O_CLOEXEC)
    Supervisor->>Container: clone(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC [| CLONE_NEWNET] | SIGCHLD)
    activate Container
    Supervisor->>Supervisor: ScopedChildProcess + ScopedParentSignals
    Container->>Container: prctl(PR_SET_PDEATHSIG, SIGKILL)
    Container->>Pipe: wait_proceed() (блокировка до настройки cgroup)

    Supervisor->>Cgroup: statfs(CGROUP2_SUPER_MAGIC) + делегирование cgroup.subtree_control
    Supervisor->>Cgroup: mkdir /sys/fs/cgroup/catbox/<id> + проверка cgroup.controllers
    Supervisor->>Cgroup: memory.max (+ memory.swap.max=0), cpu.max, pids.max и запись PID в cgroup.procs
    Supervisor->>Pipe: notify_proceed() (байт разблокировки)

    Container->>Container: setsid() (если --new-session или stdin не TTY)
    Container->>Container: sethostname() и подъём lo (ioctl SIOCSIFFLAGS IFF_UP при --net none)
    Container->>Container: MS_PRIVATE + bind-mount rootfs + pivot_root(".", ".") + umount2(".", MNT_DETACH)
    Container->>Container: mount /proc, /dev (tmpfs), /dev/shm (tmpfs), readonlyPaths, maskedPaths, root.readonly, chdir(cwd)
    Container->>Container: close_extra_fds() (close_range) + sanitize_environment(clearenv) + setrlimit(rlimits)
    Container->>Container: PR_CAPBSET_DROP + setgroups/setresgid/setresuid + libcap + PR_CAP_AMBIENT_CLEAR_ALL
    Container->>Container: prctl(PR_SET_NO_NEW_PRIVS, 1) + seccomp(SECCOMP_SET_MODE_FILTER)
    Container->>Container: execvp(command)
    Note over Container: Целевой процесс запущен (PID 1)

    Supervisor->>Supervisor: waitpid() с обработкой EINTR и пробросом сигналов

    Container-->>Supervisor: exit(code)
    deactivate Container
    Supervisor->>Cgroup: Сбор метрик (cpu.stat, memory.current/peak, pids.current/peak)
    Supervisor->>Cgroup: RAII rmdir(/sys/fs/cgroup/catbox/<id>)
    Supervisor->>Supervisor: Вывод --stats / --stats-json в stderr, освобождение ресурсов
    Supervisor-->>User: Возврат кода завершения
```

## Структура проекта

```text
catbox/
  .gitattributes             фиксация LF для исходников, CMake, YAML и shell-скриптов
  .github/workflows/ci.yml   CI: сборка GCC/Clang (Release и Debug ASan/UBSan), GoogleTest/CTest, smoke и стресс-тесты
  CMakeLists.txt             сборка C++17 (catbox_core, catbox, GoogleTest catbox_tests, опциональный LTO)
  docs/
    MANUAL.md                справочник по флагам CLI, OCI config.json, безопасности и телеметрии
  include/
    capabilities.hpp         парсинг имён, валидация и сброс POSIX capabilities
    cgroup.hpp               валидация ID и RAII-менеджер cgroups v2
    cli.hpp                  типы результатов парсинга и интерфейс CLI
    container.hpp            структура конфигурации ContainerConfig и типы OCI
    isolation.hpp            интерфейс запуска изолированного процесса и rlimits
    oci.hpp                  модель OCI Runtime Spec и сериализация config.json
    seccomp.hpp              валидация, компилятор cBPF и установка фильтров seccomp
    sync.hpp                 RAII-обёртка над каналом синхронизации (pipe2)
    telemetry.hpp            структуры и парсеры метрик cgroupfs v2
  src/
    capabilities.cpp         применение capabilities через prctl(PR_CAPBSET_DROP) и libcap
    cgroup.cpp               работа с cgroupfs v2 (statfs, mkdir, лимиты, cgroup.procs, rmdir)
    cli.cpp                  разбор флагов CLI и валидация параметров
    isolation.cpp            супервайзер, clone, lo, pivot_root, /proc, /dev, /dev/shm, masked/ro paths, rlimits, execvp
    main.cpp                 точка входа
    oci.cpp                  шаблон по умолчанию, парсер и валидатор config.json
    seccomp_internal.hpp     внутренний интерфейс разбора JSON-объекта linux.seccomp
    seccomp.cpp              нативный компилятор cBPF (BST + 64-битные аргументы) без libseccomp
    sync.cpp                 реализация SyncPipe с обработкой EINTR
    telemetry.cpp            чтение cpu.stat, memory.* и pids.*
  tests/
    test_helpers.hpp         общие фикстуры и RAII-хелперы GoogleTest (TempDirFixture, CerrCapture)
    cli_test.cpp             модульные тесты GoogleTest (CLI, валидация флагов, параметризованные ошибки)
    cgroup_telemetry_test.cpp модульные тесты GoogleTest (cgroups v2, контроллеры, телеметрия, статистика)
    oci_test.cpp             модульные тесты GoogleTest (OCI config.json, сериализация, пути, параметризованные ошибки)
    security_isolation_test.cpp модульные тесты GoogleTest (SyncPipe, isolation, capabilities, rlimits, cBPF seccomp)
    stress_worker.c          статический C-воркер для стресс-тестов памяти, CPU, fork-бомб, IPC, seccomp, rlimits и сети
  scripts/
    benchmark_runc.sh        бенчмарк времени старта catbox, crun и runc (JSON и Markdown)
    fetch_rootfs.sh          подготовка минимального rootfs (BusyBox) с проверкой SHA-256
    stress_test.sh           набор из 21 интеграционного и стресс-теста
```

## Реализованные компоненты

### Этап 1. Базовая изоляция и запуск процессов

1. **Пространства имён (Namespaces):**
   - `CLONE_NEWPID`: отдельное дерево процессов, первый процесс в контейнере получает `PID = 1`.
   - `CLONE_NEWNS`: изолированная таблица точек монтирования.
   - `CLONE_NEWUTS`: собственное имя хоста (`hostname`), проверяется при разборе аргументов.
   - `CLONE_NEWIPC`: отдельные очереди сообщений POSIX/SysV и сегменты разделяемой памяти.

2. **Изоляция файловой системы (`pivot_root(".", ".")`):**
   - Перевод точек монтирования в приватный режим (`MS_REC | MS_PRIVATE`), чтобы монтирования внутри контейнера не попадали на хост.
   - Превращение каталога `rootfs` в точку монтирования через `MS_BIND | MS_REC`.
   - Смена корня через `chdir(rootfs)`, `pivot_root(".", ".")` и `umount2(".", MNT_DETACH)`. Временные каталоги внутри `rootfs` не создаются, поэтому схема работает и с read-only `rootfs`.
   - Монтирование `/proc` с флагами `MS_NOSUID | MS_NODEV | MS_NOEXEC`.

3. **Управление ресурсами и очистка окружения:**
   - `MmapStack`: стек размером 256 КБ через `mmap` с защитной страницей `PROT_NONE` и автоматическим освобождением.
   - `ScopedChildProcess` и `ScopedParentSignals`: проброс `SIGTERM`, `SIGHUP` (и `SIGINT`/`SIGQUIT` в неинтерактивном режиме или при `--new-session`), игнорирование `SIGPIPE` в родителе, добивание `SIGKILL` + `waitpid` при исключениях и `PR_SET_PDEATHSIG` в потомке.
   - Закрытие лишних дескрипторов через `close_range(..., CLOSE_RANGE_CLOEXEC)` с запасным обходом `/proc/self/fd`, а также `clearenv()` с установкой минимального набора (`PATH`, `HOME`, `USER`, `LOGNAME`, `TERM`).

4. **Синхронизация (`SyncPipe`):**
   - Канал `pipe2(O_CLOEXEC)` с повтором системных вызовов при `EINTR` исключает гонку между созданием контрольной группы и запуском команды в потомке.

### Этап 2. Контроль ресурсов и cgroups v2

- **Проверка unified hierarchy:** проверка `/sys/fs/cgroup` через `statfs` (`CGROUP2_SUPER_MAGIC`) и работа с контрольными файлами через `O_NOFOLLOW | O_CLOEXEC`.
- **Делегирование контроллеров (`cgroup.subtree_control`):** быстрый путь при уже делегированном `/sys/fs/cgroup/catbox` и автоматическое включение `memory`, `cpu`, `pids` по иерархии сверху вниз (`/sys/fs/cgroup` и `/sys/fs/cgroup/catbox`) с проверкой доступных контроллеров в `cgroup.controllers`.
- **Контрольная группа контейнера (`CgroupManager`):** создание `/sys/fs/cgroup/catbox/<id>` (из `--id` или автоматически `cg-<PID>`) без перезаписи существующей группы (`EEXIST`).
- **Лимит памяти (`--memory`, файл `memory.max`):** поддержка суффиксов `B`, `K`/`KB`/`KiB`, `M`/`MB`/`MiB`, `G`/`GB`/`GiB`, выравнивание вниз по размеру страницы и отключение swap (`memory.swap.max=0`, если поддерживается ядром).
- **Лимит CPU (`--cpu`, файл `cpu.max`):** квота в долях ядер (минимум `0.01`, шаг `0.00001`, период `100000` мкс), запись `<quota_us> <period_us>`.
- **Лимит процессов (`--pids`, файл `pids.max`):** ограничение числа процессов и потоков (`1..4194304`) для защиты от fork-бомб.
- **Привязка и удаление:** запись PID потомка в `cgroup.procs` выполняется до разблокировки `SyncPipe`. После `waitpid` каталог группы удаляется через `rmdir` с прогрессивным микросекундным backoff при `EBUSY`.

### Этап 3. Поддержка OCI и безопасность

- **Модель OCI (`oci.hpp` / `oci.cpp`):** системный `nlohmann-json3-dev` или автоматическая загрузка `v3.11.3` через `FetchContent` (с проверкой SHA-256). Поддерживаются генерация `default_oci_spec`, сериализация и валидация `config.json` (`ociVersion`, `hostname`, `root`, `process`, `mounts`, `linux.namespaces`, `linux.resources`, `linux.maskedPaths`, `linux.readonlyPaths`, `linux.seccomp`, проверка на нулевые байты `\0`).
- **Генерация конфига (`catbox spec`):** создание стандартного `config.json` без прав `root` с флагами `--bundle`/`-b`, `--output`/`-o`, `--rootfs`, `--hostname`, `--force`/`-f` и `--help`/`-h`.
- **Запуск из OCI Bundle (`catbox run --bundle`):** чтение `<PATH>/config.json`, разрешение относительного `root.path`, применение параметров процесса, ФС, сети, `rlimits`, `seccomp`, `maskedPaths`/`readonlyPaths` и лимитов `linux.resources` с возможностью переопределить часть параметров через CLI.
- **Пользователь и POSIX capabilities (`libcap` + `prctl`):** поддержка `process.user` и флага `--user <UID[:GID]>` / `-u` (`setgroups(0)`, `setresgid`, `setresuid` с `PR_SET_KEEPCAPS`), профиль по умолчанию из 11 capabilities (без `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE` и т. д.), сброс bounding set (`PR_CAPBSET_DROP`), очистка ambient set (`PR_CAP_AMBIENT_CLEAR_ALL`) и настройка через `process.capabilities` или `--cap-drop` / `--cap-add`.
- **Запрет повышения привилегий (`PR_SET_NO_NEW_PRIVS`):** включается через `prctl(PR_SET_NO_NEW_PRIVS, 1)` по умолчанию для `--rootfs`, управляется полем `process.noNewPrivileges` и флагами `--no-new-privileges` / `--allow-new-privileges`.
- **Изолированный `/dev` (`tmpfs`):** проверка `/proc` и `/dev` через `lstat` (защита от симлинков), монтирование `tmpfs` (`MS_NOSUID | MS_NOEXEC | MS_STRICTATIME`), создание устройств `null`, `zero`, `full`, `random`, `urandom`, `tty` (`0666`) и ссылок `fd`, `stdin`, `stdout`, `stderr` до перевода `/` в read-only и до сброса `CAP_MKNOD`.

### Этап 4. Телеметрия, стресс-тесты и бенчмарки

- **Сбор метрик (`telemetry.hpp` / `telemetry.cpp`):** чтение `cpu.stat` (`usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled`, `throttled_usec`), `memory.current`, `memory.peak`, `pids.current` и `pids.peak` с флагами `O_NOFOLLOW | O_NONBLOCK`, проверкой `S_ISREG`, защитой от переполнения `uint64_t` и лимитом размера файлов. В режиме `--verbose` сырые метрики пишутся в `stderr`.
- **Вывод статистики (`--stats` / `--stats-json`):** замер времени работы (`steady_clock`), форматирование единиц (`мкс`/`мс`/`с`, `Б`/`KiB`/`MiB`/`GiB`), расчёт утилизации памяти и троттлинга CPU. Статистика выводится в `stderr` в текстовом виде или JSON, не смешиваясь с `stdout` контейнера.
- **Стресс-тестирование (`scripts/stress_test.sh`, `tests/stress_worker.c`):** 21 сценарий на реальных контейнерах (namespaces, гигиена FD и `environ`, эскалация `SIGTERM`, OOM-killer при `memory.max`, однопоточный и многопоточный троттлинг `cpu.max`, fork-бомба при `pids.max`, OCI bundle, capabilities, `PR_SET_NO_NEW_PRIVS`, защита от симлинков, `maskedPaths`/`readonlyPaths`, `seccomp`, `/dev/shm`, `rlimits`, `CLONE_NEWNET`, параллельные и серийные запуски с выгрузкой JSON-отчёта `--report`).
- **Бенчмарк против `crun` и `runc` (`scripts/benchmark_runc.sh`):** перекрёстные замеры с прогревом (interleaved sampling) полного цикла запуска, выполнения `/bin/true` и очистки контейнера на эквивалентном минимальном OCI bundle (без лимитов и с `memory=64M, cpu=0.5, pids=64`), на штатных `catbox spec` / `crun spec` / `runc spec` и при параллельном запуске с экспортом в JSON и Markdown (`--json`, `--markdown`).

### Этап 5. Расширенная безопасность OCI и сетевая изоляция

- **Маскирование и защита путей ядра (`maskedPaths` и `readonlyPaths`):** по умолчанию для `--rootfs` и в шаблоне `catbox spec` маскируются 11 чувствительных путей ядра (`/proc/acpi`, `/proc/asound`, `/proc/kcore`, `/proc/keys`, `/proc/latency_stats`, `/proc/timer_list`, `/proc/timer_stats`, `/proc/sched_debug`, `/proc/scsi`, `/sys/firmware`, `/sys/devices/virtual/powercap` через bind-mount `/dev/null` для файлов и пустую read-only `tmpfs` `mode=755,size=0` для каталогов) и переводятся в режим только для чтения 5 путей (`/proc/bus`, `/proc/fs`, `/proc/irq`, `/proc/sys`, `/proc/sysrq-trigger`). Все пути канонизируются, корневой путь в `maskedPaths` отклоняется, а каждый сегмент проверяется через `lstat` на отсутствие символических ссылок. Поддерживаются OCI `linux.maskedPaths` / `linux.readonlyPaths` и флаги CLI `--mask-path` / `--readonly-path`.
- **Нативный cBPF `seccomp` (`seccomp.hpp` / `seccomp.cpp`):** фильтрация системных вызовов без внешней зависимости `libseccomp` через `seccomp(SECCOMP_SET_MODE_FILTER)` (с fallback на `prctl`). Компилирует правила в сбалансированное бинарное дерево поиска `O(log N)` с проверкой `seccomp_data.arch`, безусловной блокировкой x32 ABI на `x86_64` и поддержкой 64-битных сравнений аргументов (`SCMP_CMP_EQ`, `NE`, `LT`, `LE`, `GT`, `GE`, `MASKED_EQ`). Профиль по умолчанию блокирует 59 опасных сисколлов ядра (`EPERM`, включая `io_uring_*`, `name_to_handle_at`, `modify_ldt`, `vhangup`, `memfd_secret`), `clone3` (`ENOSYS` для fallback `glibc`) и `clone` с флагами `CLONE_NEW*` (`EPERM`); поддерживаются `linux.seccomp`, `--seccomp <FILE>` и `--no-seccomp`.
- **Изолированный `/dev/shm` и `process.rlimits`:** монтирование отдельной `tmpfs` в `/dev/shm` с флагами `MS_NOSUID | MS_NODEV | MS_NOEXEC`, правами `1777` и настраиваемой квотой `--shm-size <LIMIT>` (по умолчанию `64M`, в OCI через запись `/dev/shm` в `mounts`). Поддержка всех 16 процессных лимитов Linux (`RLIMIT_NOFILE`, `RLIMIT_NPROC`, `RLIMIT_CORE`, `RLIMIT_MEMLOCK` и др.) через `setrlimit` до сброса `CAP_SYS_RESOURCE`, флаг `--rlimit <TYPE=SOFT[:HARD]>` и поле OCI `process.rlimits`.
- **Управляемая сетевая изоляция (`CLONE_NEWNET`):** флаг `--net none|host` и поддержка `{"type": "network"}` в `linux.namespaces` (включён по умолчанию в `catbox spec`, по умолчанию `host` в CLI `--rootfs`). В режиме `none` создаётся отдельное сетевое пространство имён и автоматически поднимается интерфейс обратной петли `lo` через `ioctl(SIOCSIFFLAGS, IFF_UP)`.

## Системные требования

- **ОС:** Linux с ядром `>= 5.8` (unified hierarchy cgroups v2). На Windows разработка и запуск возможны через WSL2.
- **Компилятор:** GCC `>= 8` или Clang `>= 7` с поддержкой C++17.
- **Сборка:** CMake `>= 3.16`, `pkg-config`, `libcap-dev`.
- **Права:** суперпользователь (`EUID 0` / `sudo`) для `clone`, `pivot_root`, `mount` и работы с `/sys/fs/cgroup`. Команды `catbox spec` и `--help` работают без `root`.

## Сборка и запуск

Подробное описание опций CMake, флагов `run` / `spec`, параметров OCI и кодов ошибок есть в [docs/MANUAL.md](docs/MANUAL.md).

### 1. Зависимости (Ubuntu / Debian)

```bash
sudo apt update && sudo apt install -y build-essential cmake curl pkg-config libcap-dev nlohmann-json3-dev libgtest-dev busybox-static
```

### 2. Подготовка rootfs (BusyBox)

```bash
chmod +x scripts/fetch_rootfs.sh
./scripts/fetch_rootfs.sh
```

Если установлен пакет `busybox-static`, скрипт берёт локальный статический бинарник без выхода в сеть; иначе скачивает официальную сборку для `x86_64`, проверяет SHA-256 и создаёт симлинки для встроенных утилит.

### 3. Сборка, тесты и установка

```bash
# Сборка бинарника и модульных тестов
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

# Запуск модульных тестов (GoogleTest + CTest)
ctest --test-dir build --output-on-failure

# Установка в /usr/local/bin
sudo cmake --install build
```

### 4. Запуск контейнера

```bash
# Генерация стандартного OCI config.json (без прав root, включает seccomp, maskedPaths, readonlyPaths, /dev/shm, rlimits и network)
catbox spec --rootfs .rootfs/busybox --hostname mybox
catbox spec --bundle ./my-bundle --rootfs .rootfs/busybox --hostname mybox --force

# Справка по опциям (без прав root)
catbox spec --help
catbox run --help

# Интерактивный шелл с лимитами: 64 МБ RAM, 0.5 ядра CPU, 64 процесса
sudo catbox run --id mybox --memory 64M --cpu 0.5 --pids 64 --rootfs .rootfs/busybox --hostname mybox /bin/sh

# Изолированная песочница: CLONE_NEWNET (только lo), /dev/shm 16M, rlimits, непривилегированный пользователь и сброс capabilities
sudo catbox run --net none --shm-size 16M --rlimit nofile=256:512 --rlimit core=0 --user 1000:2000 --cap-drop ALL --rootfs .rootfs/busybox /bin/sh

# Вывод статистики ресурсов в stderr (текст или JSON)
sudo catbox run --stats --id mybox --memory 64M --cpu 0.5 --pids 64 --rootfs .rootfs/busybox /bin/sh -c "hostname && cat /proc/1/cgroup"
sudo catbox run --stats-json --id mybox --memory 64M --cpu 0.5 --pids 64 --rootfs .rootfs/busybox /bin/true

# Запуск из каталога OCI bundle (с возможностью переопределять сеть, seccomp, лимиты и команду)
sudo catbox run --bundle ./my-bundle
sudo catbox run --bundle ./my-bundle --net host --no-seccomp /bin/sh

# Отладочный вывод в stderr и разделитель '--' перед командой
sudo catbox run --verbose --rootfs .rootfs/busybox --hostname=mybox -- /bin/sh -c "hostname && cat /proc/1/cgroup"

# Новая терминальная сессия (setsid)
sudo catbox run --new-session --rootfs .rootfs/busybox /bin/sh
```

Проверка изоляции внутри контейнера:

```sh
/ # hostname
mybox

/ # cat /proc/1/cgroup
0::/catbox/mybox

/ # grep -E '^(NoNewPrivs|Seccomp):' /proc/1/status
NoNewPrivs:	1
Seccomp:	2

/ # ps
PID   USER     TIME  COMMAND
    1 root      0:00 /bin/sh
    2 root      0:00 ps

/ # ls -la /
drwxr-xr-x    2 root     root          4096 bin
drwxr-xr-x    3 root     root            60 dev
drwxr-xr-x    2 root     root          4096 etc
dr-xr-xr-x   11 root     root             0 proc
drwxr-xr-x    2 root     root          4096 root
drwxrwxrwt    2 root     root          4096 tmp
drwxr-xr-x    2 root     root          4096 sys
```

### 5. Стресс-тестирование изоляции и лимитов

```bash
chmod +x scripts/stress_test.sh
./scripts/stress_test.sh --help

# Полный прогон 21 сценария (OOM, CPU, fork-бомба, namespaces, maskedPaths, seccomp, /dev/shm, rlimits, CLONE_NEWNET, 16 параллельных и 30 серийных)
sudo ./scripts/stress_test.sh --catbox ./build/catbox --rootfs .rootfs/busybox --report ./build/stress_report.json
```

### 6. Сравнение времени старта с `runc` и `crun`

```bash
sudo apt-get install -y runc crun
chmod +x scripts/benchmark_runc.sh
./scripts/benchmark_runc.sh --help

# Замер: 5 прогревов, 50 прогонов, параллельный запуск 16 контейнеров
sudo ./scripts/benchmark_runc.sh --catbox ./build/catbox --rootfs .rootfs/busybox --warmup 5 --runs 50 --parallel 16 --json ./build/bench_report.json --markdown ./build/bench_report.md
```

Результаты на Ubuntu 26.04 LTS (Linux `7.0.0-38-generic` `x86_64`, AMD Ryzen 9 9900X, 4 vCPU, cgroups v2, сборка `Release` с `CATBOX_ENABLE_LTO=ON`):

| Тест / Метрика (`N = 50`, `/bin/true`) | `catbox 0.2.0` (C++17) | `crun 1.21` (C) | `runc 1.4.0` (Go) |
|---|---:|---:|---:|
| Размер бинарника | 0.59 MiB (`615 464` Б) | **0.46 MiB** (`483 392` Б) | 11.04 MiB (`11 571 600` Б) |
| Minimal OCI, median (мс) | 27.57 | **23.24** | 85.91 |
| Minimal OCI, p95 / max (мс) | 36.06 / 36.74 | **24.25 / 24.37** | 92.78 / 101.50 |
| Minimal OCI, CPU median (мс) | **15.18** | 22.36 | 134.91 |
| cgroups v2 (`64M`, `0.5`, `64`), median (мс) | 28.41 | **23.24** | 85.59 |
| cgroups v2 (`64M`, `0.5`, `64`), p95 / max (мс) | 37.59 / 38.33 | **24.57 / 25.21** | 95.12 / 100.93 |
| cgroups v2 (`64M`, `0.5`, `64`), CPU median (мс) | **15.59** | 22.52 | 133.10 |
| Штатный `spec` default, median / p95 (мс) | 30.07 / 38.48 | **28.12** / 29.38 | 96.16 / 104.09 |
| Штатный `spec` default, CPU median (мс) | **18.20** | 26.88 | 145.62 |
| Параллельный всплеск (`16x`), время залпа (мс) | **96.39** | 117.60 | 575.21 |
| Параллельный всплеск (`16x`), пропускная способность | **165.99 конт./с** | 136.05 конт./с | 27.82 конт./с |

По результатам замеров:
- **Против `runc`:** на эквивалентном OCI bundle `catbox` быстрее в **3.01-3.12 раза** (`27.57` против `85.91` мс) и расходует в **8.89 раза** меньше CPU. На штатных профилях `spec default` (с `seccomp`, `maskedPaths`, `readonlyPaths`, `/dev/shm`, `rlimits` и `CLONE_NEWNET`) `catbox` быстрее `runc` в **3.20 раза** (`30.07` против `96.16` мс) и экономичнее по CPU в **8.00 раза** (`18.20` против `145.62` мс).
- **Против `crun`:** оба нативных рантайма работают в одном классе времени старта (`23.2-30.1` мс). На штатном `spec default` разница по медиане составляет `1.95 мс` (`30.07` против `28.12` мс), при этом `catbox` потребляет на 32% меньше процессорного времени (`18.20` против `26.88` мс) благодаря нативной компиляции cBPF без `libseccomp` и отсутствию файлов OCI state.
- **Параллельный запуск 16 контейнеров (minimal OCI):** `catbox` завершает залп за **`96.39 мс` (`165.99 конт./с`)**, `crun` за `117.60 мс` (`136.05 конт./с`), `runc` за `575.21 мс` (`27.82 конт./с`).
- **Контекст сравнения:** у `catbox` и `crun` нет накладных расходов Go runtime и промежуточного re-exec, характерных для `runc`. При этом `crun` и `runc` дополнительно поддерживают `userns`, `CLONE_NEWCGROUP`, LSM (AppArmor / SELinux), сокеты консоли и полный цикл команд OCI (`create`/`start`/`kill`/`delete`).

## Дорожная карта (Roadmap)

- [x] **Этап 1. Базовая изоляция и запуск процессов**
  - [x] Конфигурация `CMakeLists.txt` (C++17, `catbox_core`, `CTest`, проверка `libcap` и `<sys/capability.h>`).
  - [x] CLI (`main.cpp`, `cli.cpp`): `--rootfs`, `--hostname`, `--verbose`, `--new-session`, `--`, справка `run --help` без прав `root`.
  - [x] Скрипт подготовки rootfs (`fetch_rootfs.sh`) с проверкой архитектуры и SHA-256.
  - [x] Канал синхронизации `SyncPipe` на `pipe2(O_CLOEXEC)` с обработкой `EINTR`.
  - [x] Порождение процесса (`clone`: PID, Mount, UTS, IPC) с RAII-стеком (guard page), контролем дочернего PID и сигналами.
  - [x] Изоляция ФС (`pivot_root(".", ".")`, отмонтирование старого корня, `/proc`), закрытие дескрипторов и `clearenv`.
  - [x] Модульные тесты на GoogleTest (`tests/*_test.cpp`) и CI в GitHub Actions.

- [x] **Этап 2. Контроль ресурсов и cgroups v2**
  - [x] Проверка unified hierarchy (`CGROUP2_SUPER_MAGIC`), создание `/sys/fs/cgroup/catbox/<id>`, запись PID в `cgroup.procs` до разблокировки `SyncPipe` и RAII-удаление контрольной группы.
  - [x] Делегирование контроллеров (`cgroup.subtree_control`: `memory`, `cpu`, `pids`) и проверка их доступности.
  - [x] Ограничение оперативной памяти (`memory.max`, `memory.swap.max=0`, флаг `--memory`).
  - [x] Ограничение процессорного времени (`cpu.max`, флаг `--cpu`).
  - [x] Ограничение числа процессов для защиты от fork-бомб (`pids.max`, флаг `--pids`).

- [x] **Этап 3. Спецификация OCI (`config.json`) и безопасность**
  - [x] Подключение `nlohmann/json` (системный пакет или `FetchContent`).
  - [x] Команда `catbox spec` для генерации шаблона `config.json`.
  - [x] Запуск из OCI Bundle (`catbox run --bundle <PATH>`).
  - [x] Поддержка `--user`/`-u` (`process.user`) и сброс опасных POSIX capabilities (`libcap` + `PR_CAPBSET_DROP`).
  - [x] Запрет повышения привилегий через `prctl(PR_SET_NO_NEW_PRIVS)`.
  - [x] Изолированный `/dev` на `tmpfs` (`null`, `zero`, `full`, `random`, `urandom`, `tty`).

- [x] **Этап 4. Телеметрия, стресс-тесты и бенчмарки**
  - [x] Сбор метрик из cgroupfs v2 (`cpu.stat`, `memory.current`, `memory.peak`, `pids.current`, `pids.peak`).
  - [x] Вывод статистики после завершения контейнера (`--stats` и `--stats-json`).
  - [x] Набор стресс- и изоляционных тестов (`scripts/stress_test.sh`).
  - [x] Сравнение времени старта с `runc` и `crun` (`scripts/benchmark_runc.sh`).

- [x] **Этап 5. Расширенная безопасность OCI и сетевая изоляция**
  - [x] Маскирование и защита путей ядра (`maskedPaths` и `readonlyPaths` в `/proc` и `/sys`, флаги `--mask-path` и `--readonly-path`).
  - [x] Фильтрация системных вызовов через нативный cBPF `seccomp` (`linux.seccomp`, профиль по умолчанию, `--seccomp` и `--no-seccomp`).
  - [x] Монтирование `/dev/shm` (`tmpfs`, `--shm-size`) и ограничение ресурсов процесса через `process.rlimits` (`--rlimit`, `setrlimit`).
  - [x] Управляемая сетевая изоляция через `CLONE_NEWNET` (флаг `--net none|host` с подъёмом `lo` и поддержка `network` в OCI).
