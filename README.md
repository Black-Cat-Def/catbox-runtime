# catbox

Легковесный контейнерный рантайм на C++17 для Linux, реализующий изоляцию процессов и файловой системы на базе механизмов ядра (Namespaces, `pivot_root`, изолированный `/dev`), управление жизненным циклом и сбор телеметрии контрольных групп cgroups v2 (`memory.*`, `cpu.*`, `pids.*`), вывод статистики выполнения (`--stats` / `--stats-json`), поддержку спецификации OCI (`config.json`, `catbox spec`, `--bundle`), сброс POSIX capabilities и `PR_SET_NO_NEW_PRIVS`, а также автоматизированное стресс-тестирование и сравнительный бенчмаркинг с промышленным `runc`.

Проект исследует и реализует низкоуровневые примитивы операционной системы Linux, лежащие в основе промышленных OCI-рантаймов (`runc`, `crun`), без использования сторонних демонов (демонических прослоек вроде `dockerd`).

> Полный справочник по всем флагам CLI, полям OCI `config.json`, модели безопасности, телеметрии и сценариям использования доступен в [docs/MANUAL.md](docs/MANUAL.md).

---

## Архитектура и принципы работы

Рантайм спроектирован по двухпроцессной модели: родительский процесс-супервайзер на хосте и изолированный дочерний процесс контейнера, синхронизируемые через IPC (анонимный канал `pipe2`):

```mermaid
sequenceDiagram
    autonumber
    actor User as Пользователь / CLI
    participant Supervisor as Родитель (Supervisor)
    participant Cgroup as cgroups v2 (/sys/fs/cgroup/catbox)
    participant Pipe as IPC Канал (SyncPipe)
    participant Container as Потомок (Container Init)
    
    User->>Supervisor: catbox run [OPTIONS] --rootfs <PATH> [--] <CMD>
    Supervisor->>Supervisor: Разбор CLI, валидация hostname/id и проверка EUID == 0
    Supervisor->>Supervisor: Выделение 256 КБ стека с guard page (MmapStack: mmap + mprotect)
    Supervisor->>Pipe: Создание канала pipe2(O_CLOEXEC)
    Supervisor->>Container: clone(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC)
    activate Container
    Supervisor->>Supervisor: ScopedChildProcess + ScopedParentSignals
    Container->>Container: prctl(PR_SET_PDEATHSIG, SIGKILL)
    Container->>Pipe: wait_proceed() (блокирующее ожидание)
    
    Supervisor->>Cgroup: statfs(CGROUP2_SUPER_MAGIC) + делегирование (cgroup.subtree_control)
    Supervisor->>Cgroup: mkdir /sys/fs/cgroup/catbox/<id> + проверка cgroup.controllers
    Supervisor->>Cgroup: Применение memory.max (--memory), cpu.max (--cpu), pids.max (--pids) и запись PID в cgroup.procs
    Supervisor->>Pipe: notify_proceed() (байт разблокировки)
    
    Container->>Container: setsid() (если --new-session или stdin не TTY)
    Container->>Container: setup_uts_namespace (sethostname)
    Container->>Container: setup_mount_namespace (MS_PRIVATE, bind-mount rootfs)
    Container->>Container: chdir(rootfs) + pivot_root(".", ".") + umount2(".", MNT_DETACH) + chdir("/")
    Container->>Container: mount("proc", "/proc", "proc")
    Container->>Container: setup_dev_filesystem (/dev tmpfs: null, zero, full, random, urandom, tty)
    Container->>Container: close_extra_fds() + sanitize_environment(clearenv)
    Container->>Container: apply_capabilities_and_user (PR_CAPBSET_DROP + setgroups/setresgid/setresuid + libcap + ambient)
    Container->>Container: prctl(PR_SET_NO_NEW_PRIVS, 1)
    Container->>Container: execute_command (execvp целевого бинарника)
    Note over Container: Контейнер запущен (PID 1)
    
    Supervisor->>Supervisor: ScopedChildProcess::wait() (waitpid с обработкой EINTR)
    
    Container-->>Supervisor: exit(code)
    deactivate Container
    Supervisor->>Cgroup: Сбор метрик ресурсов (cpu.stat, memory.*, pids.*)
    Supervisor->>Cgroup: RAII rmdir(/sys/fs/cgroup/catbox/<id>)
    Supervisor->>Supervisor: RAII-очистка стека/сигналов, опциональный вывод статистики (--stats / --stats-json) и возврат кода выхода
    Supervisor-->>User: Завершение работы
```

---

## Структура проекта

```
catbox/
├── .gitattributes             # Фиксация LF для исходников, CMake, YAML и shell-скриптов
├── .github/workflows/ci.yml   # GitHub Actions CI: сборка GCC/Clang (ASan/UBSan), CTest, smoke-тесты
├── CMakeLists.txt             # Конфигурация сборки CMake (C++17, catbox_core, строгие флаги)
├── docs/
│   └── MANUAL.md              # Техническая документация и полный справочник флагов CLI и OCI
├── include/
│   ├── capabilities.hpp       # Разбор имён, валидация и сброс POSIX capabilities
│   ├── cgroup.hpp             # Валидация ID и RAII-менеджер контрольных групп cgroups v2
│   ├── cli.hpp                # Типы результата парсинга и интерфейс CLI
│   ├── container.hpp          # Структура конфигурации ContainerConfig
│   ├── isolation.hpp          # Интерфейс изоляции и порождения процессов
│   ├── oci.hpp                # Структуры модели OCI Runtime Spec и сериализация config.json
│   ├── sync.hpp               # RAII-обертка над IPC-каналом синхронизации (pipe2)
│   └── telemetry.hpp          # Типы и парсеры метрик ресурсов из cgroupfs v2
├── src/
│   ├── capabilities.cpp       # Применение capabilities через prctl(PR_CAPBSET_DROP) и libcap
│   ├── cgroup.cpp             # Работа с cgroupfs v2 (statfs, mkdir, cgroup.procs, rmdir)
│   ├── cli.cpp                # Разбор флагов CLI и валидация имени хоста / ID
│   ├── isolation.cpp          # RAII-супервайзер, clone, pivot_root, очистка FD/env, execvp
│   ├── main.cpp               # Точка входа в утилиту
│   ├── oci.cpp                # Шаблон по умолчанию, парсинг и валидация OCI config.json
│   ├── sync.cpp               # Реализация SyncPipe с обработкой EINTR и errno
│   └── telemetry.cpp          # Сбор и валидация метрик cpu.stat, memory.*, pids.*
├── tests/
│   ├── catbox_tests.cpp       # Модульные тесты (CLI, SyncPipe, CgroupManager, OCI, capabilities, телеметрия)
│   └── stress_worker.c        # Статический C-воркер для стресс-тестов памяти, CPU, fork-бомб, IPC и безопасности
└── scripts/
    ├── benchmark_runc.sh      # Воспроизводимый бенчмарк времени старта catbox vs crun и runc (JSON/Markdown)
    ├── fetch_rootfs.sh        # Загрузка и SHA-256 проверка минимального rootfs (BusyBox)
    └── stress_test.sh         # Автоматизированный набор из 17 стресс- и изоляционных тестов
```

---

## Реализованные компоненты

### Этап 1: Базовая изоляция и запуск процессов (Готов)

1. **Изоляция пространств имён (Namespaces):**
   - **PID (`CLONE_NEWPID`)** — отдельное дерево процессов. Первый запущенный внутри контейнера процесс получает `PID = 1`.
   - **Mount (`CLONE_NEWNS`)** — собственная независимая таблица точек монтирования.
   - **UTS (`CLONE_NEWUTS`)** — собственное сетевое имя хоста (`hostname`), проверяемое на этапе разбора CLI.
   - **IPC (`CLONE_NEWIPC`)** — изолированные очереди сообщений POSIX/SysV и разделяемая память.

2. **Изоляция файловой системы (`pivot_root(".", ".")`):**
   - Перевод всех точек монтирования в приватный режим (`MS_REC | MS_PRIVATE`), предотвращающий утечку монтирований на хост.
   - Превращение каталога `rootfs` в точку монтирования через bind mount (`MS_BIND | MS_REC`).
   - Атомарная подмена корня приёмом `chdir(rootfs)` + `pivot_root(".", ".")` и мгновенное отсоединение хостового дерева через `umount2(".", MNT_DETACH)` — без создания временных каталогов внутри `rootfs` (работает в том числе с read-only `rootfs`).
   - Монтирование виртуальной псевдофайловой системы `/proc` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`), отображающей только изолированные процессы контейнера.

3. **Гигиена окружения и защита ресурсов (RAII и сисколлы):**
   - **Безопасный стек (`MmapStack`):** выделение 256 КБ стека через `mmap` с дополнительной защитной страницей (`mprotect(..., PROT_NONE)`) и автоматическим освобождением.
   - **Надёжное управление жизненным циклом (`ScopedChildProcess` / `ScopedParentSignals`):** проброс сигналов (`SIGTERM`, `SIGHUP`, и `SIGINT`/`SIGQUIT` в неинтерактивном режиме или с `--new-session`), игнорирование `SIGPIPE` в родителе, гарантия `SIGKILL` + `waitpid` при исключениях и `PR_SET_PDEATHSIG` в потомке.
   - **Закрытие лишних дескрипторов и очистка `environ`:** `close_range(..., CLOSE_RANGE_CLOEXEC)` с fallback-обходом `/proc/self/fd`, а также `clearenv()` с явной установкой минимальных переменных (`PATH`, `HOME`, `USER`, `LOGNAME`, `TERM`).

4. **Синхронизация процессов (IPC `SyncPipe`):**
   - Гарантирует отсутствие гонки (race condition) между родителем и потомком на базе `pipe2(O_CLOEXEC)` с повтором системных вызовов при `EINTR` и детализацией ошибок `errno`.

### Этап 2: Контроль ресурсов и cgroups v2 (Готов)

* **Проверка unified hierarchy:** проверка типа ФС в `/sys/fs/cgroup` через `statfs` (`CGROUP2_SUPER_MAGIC`) для явной диагностики отсутствия cgroups v2 и безопасное чтение/запись контрольных файлов (`O_NOFOLLOW | O_CLOEXEC`).
* **Делегирование контроллеров (`cgroup.subtree_control`):** быстрый путь создания группы при уже делегированном родителе `/sys/fs/cgroup/catbox` и автоматическое включение доступных на хосте контроллеров (`memory`, `cpu`, `pids`) по иерархии сверху вниз (`/sys/fs/cgroup` → `/sys/fs/cgroup/catbox`) с проверкой `cgroup.controllers` в группе контейнера (`has_controller` / `require_controller`).
* **Изолированная контрольная группа (`CgroupManager`):** создание `/sys/fs/cgroup/catbox/<id>` (идентификатор задаётся флагом `--id` или формируется автоматически как `cg-<PID>`) без перезаписи уже активной группы (`EEXIST`).
* **Ограничение оперативной памяти (`--memory` → `memory.max`):** разбор суффиксов (`B`, `K`/`KB`/`KiB`, `M`/`MB`/`MiB`, `G`/`GB`/`GiB`), выравнивание вниз по размеру страницы ядра, проверка контроллера `memory`, запись в `memory.max` и отключение обхода лимита через swap (`memory.swap.max=0`, если поддерживается ядром).
* **Ограничение процессорного времени (`--cpu` → `cpu.max`):** точный разбор числа ядер (минимум `0.01`, шаг `0.00001`, период `100000` мкс), проверка контроллера `cpu` и запись `<quota_us> <period_us>` в `cpu.max`.
* **Защита от fork-бомб (`--pids` → `pids.max`):** ограничение максимального числа процессов/потоков (`1..4194304`), проверка контроллера `pids` и запись лимита в `pids.max` до привязки PID.
* **Безопасная привязка процесса:** запись хостового PID потомка в `cgroup.procs` выполняется до разблокировки `SyncPipe`, поэтому целевая команда с момента `execvp` уже работает в условиях применённых ограничений.
* **RAII-очистка:** удаление `/sys/fs/cgroup/catbox/<id>` через `rmdir` (с прогрессивным микросекундным backoff при `EBUSY`) выполняется автоматически после завершения и сбора (`waitpid`) дочернего процесса, включая аварийные ветки с исключениями.

### Этап 3: Поддержка спецификации OCI и безопасность (Готов)

* **Интеграция `nlohmann/json` и модель OCI Runtime Spec (`oci.hpp` / `oci.cpp`):** поиск системного пакета `nlohmann-json3-dev` с автоматическим fallback на `FetchContent` (`v3.11.3`, SHA-256), структуры `OciSpec`, генерация конфигурации по умолчанию (`default_oci_spec`), сериализация и строгий разбор/валидация `config.json` (`ociVersion`, `hostname`, `root`, `process`, `mounts`, `linux.namespaces`, `linux.resources`, защита от нулевых байтов `\0`).
* **Генерация шаблона спецификации (`catbox spec`):** создание стандартного `config.json` без прав `root` с поддержкой флагов `--bundle`/`-b`, `--output`/`-o`, `--rootfs`, `--hostname`, `--force`/`-f` и `--help`/`-h`, а также проверкой существования целевого файла и родительского каталога.
* **Запуск из OCI Bundle (`catbox run --bundle`):** чтение `<PATH>/config.json`, разрешение относительного `root.path` от каталога bundle, применение `hostname`, `root.readonly`, `process.args`, `process.env`, `process.cwd`, `process.user`, `linux.cgroupsPath` и лимитов `linux.resources` (`memory`, `cpu`, `pids`) с возможностью переопределения отдельных параметров через CLI.
* **Непривилегированный пользователь и сброс POSIX capabilities (`libcap` + `prctl`):** поддержка `process.user` (`uid`/`gid`) и CLI-флага `--user <UID[:GID]>` / `-u` со сбросом дополнительных групп (`setgroups(0)`), переключением `setresgid` / `setresuid` (через `PR_SET_KEEPCAPS`), безопасным профилем из 11 возможностей по умолчанию (без `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE` и др.), очисткой bounding set (`PR_CAPBSET_DROP`) и `CapAmb` (`PR_CAP_AMBIENT_CLEAR_ALL`), применением `CapPrm`/`CapEff`/`CapInh` через `libcap` и настройкой через `process.capabilities` или флаги `--cap-drop` / `--cap-add`.
* **Запрет повышения привилегий (`PR_SET_NO_NEW_PRIVS`):** необратимая блокировка получения новых привилегий при `execve` через `prctl(PR_SET_NO_NEW_PRIVS, 1)` (включена по умолчанию для `--rootfs`, управляется полем `process.noNewPrivileges` в OCI `config.json` и флагами `--no-new-privileges` / `--allow-new-privileges`).
* **Безопасное монтирование `/dev` (`tmpfs`):** защита точек монтирования `/proc` и `/dev` через `lstat` (запрет символических ссылок), монтирование изолированной `tmpfs` (`MS_NOSUID | MS_NOEXEC | MS_STRICTATIME`), создание символьных устройств `null`, `zero`, `full`, `random`, `urandom`, `tty` (`0666`) и стандартных ссылок `fd`, `stdin`, `stdout`, `stderr` до перемонтирования `/` в read-only и до сброса `CAP_MKNOD`.

### Этап 4: Телеметрия, бенчмарки и отчет (Готов)

* **Сбор метрик ресурсов из cgroupfs v2 (`telemetry.hpp` / `telemetry.cpp`):** чтение `cpu.stat` (`usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled`, `throttled_usec`), `memory.current`, `memory.peak`, `pids.current` и `pids.peak` с флагами `O_NOFOLLOW | O_NONBLOCK`, проверкой обычного файла через `fstat` (`S_ISREG`), защитой от переполнения `uint64_t` и ограничением размера читаемых файлов перед RAII-удалением контрольной группы (в диагностическом режиме `--verbose` метрики выводятся в `stderr`).
* **Вывод статистики после завершения контейнера (`--stats` / `--stats-json`):** измерение времени работы контейнера (`std::chrono::steady_clock`), форматирование человекочитаемых единиц (`мкс`/`мс`/`с`, `Б`/`KiB`/`MiB`/`GiB`), расчёт процента утилизации лимита памяти, показателей троттлинга CPU и кода завершения, а также вывод сводки в текстовом виде (`--stats`) или в машиночитаемом формате JSON (`--stats-json`) в `stderr` без вмешательства в `stdout` контейнера.
* **Стресс-тестирование изоляции и лимитов (`scripts/stress_test.sh`, `tests/stress_worker.c`):** воспроизводимый набор из 17 проверок на реальных контейнерах (PID/UTS/Mount/IPC namespaces, гигиена FD/`env`, эскалация `SIGTERM`, срабатывание OOM-killer при `memory.max`, однопоточный и многопоточный троттлинг `cpu.max`, сдерживание fork-бомбы по `pids.max`, OCI bundle, сброс capabilities/`PR_SET_NO_NEW_PRIVS`, защита от симлинков на `/dev`/`/proc`, параллельные и серийные запуски с выгрузкой сводного JSON-отчёта `--report`).
* **Сравнительный бенчмарк с промышленными `crun` и `runc` (`scripts/benchmark_runc.sh`):** перекрёстные замеры (interleaved sampling с прогревом) полного цикла старт→выполнение→очистка `/bin/true` на полностью эквивалентном минимальном OCI-bundle (без лимитов и с `memory=64M, cpu=0.5, pids=64`), на штатных профилях `crun spec` / `runc spec` и при одновременном запуске нескольких контейнеров с выгрузкой в JSON и Markdown (`--json`, `--markdown`).

---

## Системные требования

- **Операционная система:** Linux с ядром $\ge$ 5.8 (для поддержки unified hierarchy cgroups v2).  
  *На Windows разработка и запуск производятся через **WSL2** (Ubuntu).*
- **Компилятор:** GCC $\ge$ 8 или Clang $\ge$ 7 с поддержкой C++17.
- **Система сборки:** CMake $\ge$ 3.16.
- **Привилегии:** Права суперпользователя (`EUID 0` / `sudo`) для вызовов `clone`, `pivot_root`, `mount` и управления `/sys/fs/cgroup`.

---

## Сборка и запуск

Подробное описание всех опций сборки CMake, флагов команд `run` / `spec`, параметров OCI и разбора ошибок см. в [docs/MANUAL.md](docs/MANUAL.md).

### 1. Подготовка окружения (в Linux / WSL2 Ubuntu)

```bash
sudo apt update && sudo apt install -y build-essential cmake curl pkg-config libcap-dev nlohmann-json3-dev busybox-static
```

### 2. Подготовка минимального rootfs (BusyBox)

```bash
chmod +x scripts/fetch_rootfs.sh
./scripts/fetch_rootfs.sh
```

При наличии в системе пакета `busybox-static` скрипт использует локальный статический бинарник (без обращения к сети); иначе для `x86_64` скачивает официальный бинарник BusyBox с проверкой контрольной суммы SHA-256 и создаёт символические ссылки для всех встроенных утилит.

### 3. Сборка, тестирование и установка проекта

```bash
# Сборка бинарника и модульных тестов в каталоге build
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

# Запуск модульных тестов
ctest --test-dir build --output-on-failure

# Установка утилиты в систему (/usr/local/bin)
sudo cmake --install build
```

### 4. Запуск изолированного контейнера

```bash
# Генерация стандартной спецификации OCI config.json (без прав root)
catbox spec --rootfs .rootfs/busybox --hostname mybox
catbox spec --bundle ./my-bundle --rootfs .rootfs/busybox --hostname mybox --force

# Просмотр опций команд spec и run (без прав root)
catbox spec --help
catbox run --help

# Запуск интерактивного шелла с собственным именем хоста, ID cgroup и лимитами памяти (64 МБ), CPU (0.5 ядра) и процессов (64)
sudo catbox run --id mybox --memory 64M --cpu 0.5 --pids 64 --rootfs .rootfs/busybox --hostname mybox /bin/sh

# Вывод сводной статистики потребления ресурсов в stderr в текстовом или JSON-формате после завершения контейнера
sudo catbox run --stats --id mybox --memory 64M --cpu 0.5 --pids 64 --rootfs .rootfs/busybox /bin/sh -c "hostname && cat /proc/1/cgroup"
sudo catbox run --stats-json --id mybox --memory 64M --cpu 0.5 --pids 64 --rootfs .rootfs/busybox /bin/true

# Запуск контейнера напрямую из каталога OCI bundle (команда, лимиты и rootfs берутся из config.json)
sudo catbox run --bundle ./my-bundle

# Запуск без прав root-возможностей или от непривилегированного пользователя UID:GID
sudo catbox run --cap-drop ALL --cap-add CAP_NET_BIND_SERVICE --rootfs .rootfs/busybox /bin/sh
sudo catbox run --user 1000:2000 --rootfs .rootfs/busybox /bin/id

# С диагностикой рантайма в stderr и разделителем '--' перед командой
sudo catbox run --verbose --rootfs .rootfs/busybox --hostname=mybox -- /bin/sh -c "hostname && cat /proc/1/cgroup"

# В новой терминальной сессии (setsid)
sudo catbox run --new-session --rootfs .rootfs/busybox /bin/sh
```

**Проверка изоляции внутри контейнера:**
```sh
/ # hostname
mybox

/ # cat /proc/1/cgroup
0::/catbox/mybox

/ # ps
PID   USER     TIME  COMMAND
    1 root      0:00 /bin/sh
    2 root      0:00 ps

/ # ls -la /
drwxr-xr-x    2 root     root          4096 bin
drwxr-xr-x    2 root     root          4096 dev
drwxr-xr-x    2 root     root          4096 etc
dr-xr-xr-x   11 root     root             0 proc
drwxr-xr-x    2 root     root          4096 root
drwxrwxrwt    2 root     root          4096 tmp
drwxr-xr-x    2 root     root          4096 sys
```

### 5. Стресс-тестирование изоляции и лимитов

```bash
# Справка по параметрам стресс-набора (без прав root)
chmod +x scripts/stress_test.sh
./scripts/stress_test.sh --help

# Полный прогон 17 сценариев (16 параллельных + 30 серийных контейнеров, OOM, CPU, fork-бомба, namespaces) с JSON-отчётом
sudo ./scripts/stress_test.sh --catbox ./build/catbox --rootfs .rootfs/busybox --report ./build/stress_report.json
```

### 6. Сравнение времени старта с промышленными `runc` и `crun`

```bash
# Установка runc и crun (Ubuntu/Debian) и просмотр опций бенчмарка
sudo apt-get install -y runc crun
chmod +x scripts/benchmark_runc.sh
./scripts/benchmark_runc.sh --help

# Полный замер catbox vs crun vs runc (5 прогревов + 50 прогонов + параллельный всплеск 16 контейнеров)
sudo ./scripts/benchmark_runc.sh --catbox ./build/catbox --rootfs .rootfs/busybox --warmup 5 --runs 50 --parallel 16 --json ./build/bench_report.json --markdown ./build/bench_report.md
```

**Результаты замера (`Ubuntu 26.04 LTS`, Linux `7.0.0-38-generic` `x86_64`, `AMD Ryzen 9 9900X` 4 vCPU, cgroups v2, Release + LTO `CATBOX_ENABLE_LTO=ON`):**

| Тест / Метрика (`N = 50`, `/bin/true`) | `catbox 0.1.0` (C++17) | `crun 1.21` (C) | `runc 1.4.0` (Go) |
|---|---:|---:|---:|
| Размер бинарника | **0.43 MiB** (`448 888` Б) | 0.46 MiB (`483 392` Б) | 11.04 MiB (`11 571 600` Б) |
| Minimal OCI — median (мс) | 26.91 | **21.89** | 82.11 |
| Minimal OCI — p95 / max (мс) | 33.07 / 41.84 | **23.62 / 37.00** | 98.63 / 121.64 |
| Minimal OCI — CPU median (мс) | **14.91** | 21.94 | 130.49 |
| cgroups v2 (`64M`, `0.5`, `64`) — median (мс) | 27.33 | **22.58** | 84.46 |
| cgroups v2 (`64M`, `0.5`, `64`) — p95 / max (мс) | 34.26 / 41.29 | **25.95 / 35.40** | 100.04 / 112.47 |
| cgroups v2 (`64M`, `0.5`, `64`) — CPU median (мс) | **15.33** | 22.51 | 132.85 |
| Штатный `spec` default — median / p95 (мс) | — *(см. Minimal OCI)* | **26.35** / 27.82 | 94.01 / 100.88 |
| Штатный `spec` default — CPU median (мс) | — | **26.24** | 143.13 |
| Параллельный всплеск (`16x`) — время залпа (мс) | **83.92** | 115.67 | 549.57 |
| Параллельный всплеск (`16x`) — пропускная способность | **190.65 конт./с** | 138.32 конт./с | 29.11 конт./с |

- **Против `runc`:** на полностью эквивалентном OCI bundle `catbox` быстрее в **3.05x–3.09x** (`26.91` vs `82.11` мс; против штатного `runc spec` — в **3.49x**), потребляя в **8.75x** меньше процессорного времени.
- **Против `crun`:** оба нативных рантайма находятся в одном классе производительности (~22–27 мс); по `CPU median` `catbox` экономичнее `crun` (`14.91` vs `21.94` мс), так как не ведёт файлы OCI state, но в одиночном запуске уступает ~5 мс по wall-time из-за ожидания `rmdir`/синхронизации cgroup.
- **Параллельный всплеск (`16` контейнеров одновременно, minimal OCI):** `catbox` — **`83.92 мс` (`190.65 конт./с`)** против `crun` — `115.67 мс` (`138.32 конт./с`, **+38%** у `catbox`) и `runc` — `549.57 мс` (`29.11 конт./с`, быстрее в **6.55x**).
- **Инженерная причина разницы:** `catbox` (C++17) и `crun` (C) работают без Go runtime/сборщика мусора и промежуточного самоперезапуска, характерных для `runc`. При этом `crun` и `runc` дополнительно реализуют полную промышленную поверхность OCI (`seccomp`, `CLONE_NEWNET`, `CLONE_NEWCGROUP`, `userns`, `maskedPaths`/`readonlyPaths`, LSM `AppArmor`/`SELinux` и сокеты консоли).

---

## Дорожная карта разработки (Roadmap)

- [x] **Этап 1: Базовая изоляция и запуск процессов (MVP) — ВЫПОЛНЕН**
  - [x] Сборочная система `CMakeLists.txt` (C++17, `catbox_core`, `CTest`, проверка `libcap` и `<sys/capability.h>`).
  - [x] CLI точка входа (`main.cpp`, `cli.cpp`), поддержка `--rootfs=`, `--hostname=`, `--verbose`, `--new-session`, `--`, справка `run --help` без прав `root`.
  - [x] Скрипт подготовки rootfs (`fetch_rootfs.sh`) с проверкой архитектуры и SHA-256.
  - [x] Канал синхронизации родителя и потомка `SyncPipe` на базе `pipe2(O_CLOEXEC)` с обработкой `EINTR`.
  - [x] Порождение процесса (`clone`: PID, Mount, UTS, IPC) с RAII-управлением стеком (guard page), дочерним PID и сигналами.
  - [x] Изоляция ФС (`pivot_root(".", ".")`, отмонтирование старого корня, `/proc`), очистка дескрипторов и переменных окружения (`clearenv`).
  - [x] Модульные тесты (`tests/catbox_tests.cpp`) и CI-пайплайн GitHub Actions.

- [x] **Этап 2: Контроль ресурсов и cgroups v2 — ВЫПОЛНЕН**
  - [x] Валидация unified hierarchy (`CGROUP2_SUPER_MAGIC`), создание `/sys/fs/cgroup/catbox/<id>`, запись PID в `cgroup.procs` до разблокировки `SyncPipe` и RAII-удаление контрольной группы.
  - [x] Делегирование контроллеров (`cgroup.subtree_control`: `memory`, `cpu`, `pids`) и проверка их доступности на хосте.
  - [x] Ограничение оперативной памяти (`memory.max`, флаг `--memory`).
  - [x] Ограничение процессорного времени (`cpu.max`, флаг `--cpu`).
  - [x] Ограничение числа процессов для защиты от fork-бомб (`pids.max`, флаг `--pids`).

- [x] **Этап 3: Поддержка спецификации OCI (config.json) и безопасность — ВЫПОЛНЕН**
  - [x] Интеграция легковесного JSON-парсера (`nlohmann/json`).
  - [x] Команда `catbox spec` для генерации стандартного шаблона спецификации `config.json`.
  - [x] Поддержка запуска из OCI Bundle (`catbox run --bundle <PATH>`).
  - [x] Сброс опасных POSIX capabilities (`libcap`).
  - [x] Запрет повышения привилегий через `prctl(PR_SET_NO_NEW_PRIVS)`.
  - [x] Безопасное монтирование узлов `/dev` (`null`, `zero`, `urandom`).

- [x] **Этап 4: Телеметрия, бенчмарки и отчет — ВЫПОЛНЕН**
  - [x] Сбор метрик ресурсов из cgroupfs (`cpu.stat`, `memory.current`, `memory.peak`, `pids.current`).
  - [x] Вывод статистики после завершения работы контейнера.
  - [x] Стресс-тестирование изоляции и лимитов.
  - [x] Сравнение времени старта с промышленными `runc` и `crun`.

- [ ] **Этап 5: Расширенная безопасность OCI и сетевая изоляция (Планируется)**
  - [ ] Маскирование и защита путей ядра (`maskedPaths` и `readonlyPaths` в `/proc` и `/sys`).
  - [ ] Фильтрация системных вызовов через `seccomp` (`linux.seccomp` и профиль по умолчанию с `--no-seccomp`).
  - [ ] Монтирование `/dev/shm` (`tmpfs`) и ограничение ресурсов процесса через `process.rlimits` (`RLIMIT_NOFILE` и др.).
  - [ ] Управляемая сетевая изоляция через `CLONE_NEWNET` (флаг `--net none|host` с подъёмом `lo` и поддержка `network` в OCI).
