# Техническая документация и руководство пользователя `catbox`

`catbox` (версия `0.2.0`) — легковесный контейнерный рантайм для Linux на C++17 без фонового демона, реализующий изоляцию процессов, файловой системы и сети (Namespaces `PID`/`Mount`/`UTS`/`IPC`/`Network`, `pivot_root`, изолированные `/dev` и `/dev/shm`, `maskedPaths`/`readonlyPaths`), контроль ресурсов (`cgroups v2`, `setrlimit`), телеметрию, запуск из OCI bundle (`config.json`), переключение UID/GID, сброс POSIX capabilities, `PR_SET_NO_NEW_PRIVS` и фильтрацию системных вызовов через нативный cBPF `seccomp`.

---

## Содержание

1. [Назначение и архитектура](#1-назначение-и-архитектура)
2. [Системные требования, сборка и подготовка rootfs](#2-системные-требования-сборка-и-подготовка-rootfs)
3. [Обзор CLI и подкоманд](#3-обзор-cli-и-подкоманд)
4. [Полный справочник флагов `catbox run`](#4-полный-справочник-флагов-catbox-run)
5. [Полный справочник флагов `catbox spec`](#5-полный-справочник-флагов-catbox-spec)
6. [Спецификация OCI (`config.json`) и приоритет CLI](#6-спецификация-oci-configjson-и-приоритет-cli)
7. [Модель изоляции и безопасности](#7-модель-изоляции-и-безопасности)
8. [Контрольные группы `cgroups v2` и телеметрия](#8-контрольные-группы-cgroups-v2-и-телеметрия)
9. [Управление сигналами и коды возврата](#9-управление-сигналами-и-коды-возврата)
10. [Скрипты тестирования и бенчмарков](#10-скрипты-тестирования-и-бенчмарков)
11. [Практические сценарии и диагностика ошибок](#11-практические-сценарии-и-диагностика-ошибок)

---

## 1. Назначение и архитектура

Рантайм использует двухпроцессную архитектуру с явной синхронизацией через анонимный канал `SyncPipe` (`pipe2(O_CLOEXEC)`):

- **Родительский процесс (Supervisor):**
  1. Разбирает CLI-аргументы (и при `--bundle` загружает/валидирует OCI `config.json`), проверяет привилегии (`EUID == 0`), валидирует `rlimits` и пути `maskedPaths`/`readonlyPaths`, при наличии профиля `seccomp` заранее компилирует cBPF-программу, канонизирует путь `rootfs` через `realpath()` и проверяет, что это каталог и не `/`.
  2. Выделяет стек потомка `MmapStack` размером **256 КБ** + нижняя защитная страница `PROT_NONE` через `mmap`/`mprotect` для защиты от переполнения стека.
  3. Создаёт процесс контейнера вызовом `clone(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC [| CLONE_NEWNET] | SIGCHLD)` и устанавливает перехватчики сигналов (`ScopedParentSignals`) и RAII-страж потомка (`ScopedChildProcess`).
  4. Создаёт контрольную группу `/sys/fs/cgroup/catbox/<id>`, применяет лимиты `--memory` (`memory.max` и best-effort `memory.swap.max=0`), `--cpu` (`cpu.max`), `--pids` (`pids.max`) и записывает хостовый PID потомка в `cgroup.procs`.
  5. Разблокирует дочерний процесс байтом синхронизации (`SyncPipe::notify_proceed()`), дожидается завершения (`waitpid`), при необходимости собирает метрики из `cgroupfs`, удаляет контрольную группу по RAII и при наличии `--stats`/`--stats-json` выводит статистику в `stderr`.

- **Дочерний процесс (Container Init, `PID 1` внутри контейнера):**
  1. Устанавливает `PR_SET_PDEATHSIG = SIGKILL`, чтобы не пережить аварийную гибель родителя, и блокируется на `SyncPipe::wait_proceed()` до полной настройки cgroup.
  2. Создаёт новую сессию `setsid()`, если передан `--new-session` или `stdin` не является TTY.
  3. Настраивает UTS hostname (`sethostname`) и при `NetworkMode::None` поднимает интерфейс обратной петли `lo` (`ioctl(SIOCSIFFLAGS, IFF_UP)`).
  4. Переводит монтирования в приватный режим (`MS_REC | MS_PRIVATE`), делает bind-mount `rootfs`, выполняет `chdir(rootfs)` -> `pivot_root(".", ".")` -> `umount2(".", MNT_DETACH)` -> `chdir("/")`.
  5. Проверяет `lstat` и монтирует `/proc` (`nosuid, nodev, noexec`), изолированный `/dev` (`tmpfs`), при необходимости `/dev/shm` (`tmpfs`, `mode=1777, nosuid, nodev, noexec`), применяет `readonlyPaths` и `maskedPaths` (с проверкой каждого сегмента на отсутствие симлинков), затем при `root.readonly: true` перемонтирует `/` с `MS_REMOUNT | MS_RDONLY`.
  6. Закрывает лишние файловые дескрипторы (`close_range` или обход `/proc/self/fd`), очищает окружение (`clearenv()` + `setenv`), применяет `setrlimit` (`process.rlimits`), сбрасывает capabilities и переключает `uid`/`gid`, устанавливает `PR_SET_NO_NEW_PRIVS` и фильтр `seccomp` (`SECCOMP_SET_MODE_FILTER`), после чего вызывает `execvp()`.

---

## 2. Системные требования, сборка и подготовка rootfs

### Системные требования

- **ОС:** Linux с ядром **>= 5.8** и смонтированной единой иерархией **cgroups v2** (`cgroup2fs` в `/sys/fs/cgroup`). На Windows запускается через WSL2 или Linux VM.
- **Компилятор:** GCC >= 8 или Clang >= 7 с поддержкой **C++17**.
- **Инструменты и библиотеки:** `cmake >= 3.16`, `pkg-config`, `libcap-dev` (`libcap` и `<sys/capability.h>`), `nlohmann-json3-dev` (опционально — при отсутствии CMake скачает `v3.11.3` автоматически, если включена `CATBOX_FETCH_NLOHMANN_JSON`), `libgtest-dev` (опционально — при отсутствии CMake скачает GoogleTest `v1.17.0` автоматически, если включена `CATBOX_FETCH_GTEST`).
- **Права:** для подкоманды `run` необходим `EUID == 0` (`sudo`); для `--help`, `--version` и подкоманды `spec` права суперпользователя **не требуются**.

### Зависимости (Ubuntu / Debian)

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake curl pkg-config libcap-dev nlohmann-json3-dev libgtest-dev busybox-static
```

### Опции конфигурации CMake

| Опция CMake | По умолчанию | Назначение |
|---|---|---|
| `CMAKE_BUILD_TYPE` | — | Рекомендуется `Release` для эксплуатации/бенчмарков или `Debug` для отладки с санитайзерами |
| `CATBOX_FETCH_NLOHMANN_JSON` | `ON` | Автоматически загружать `nlohmann/json` `v3.11.3` (SHA-256 проверен) через `FetchContent`, если пакет не найден локально |
| `CATBOX_BUILD_TESTS` | `ON` | Собирать модульные тесты GoogleTest `catbox_tests` и регистрировать каждый тест в CTest через `gtest_discover_tests` |
| `CATBOX_FETCH_GTEST` | `ON` | Автоматически загружать GoogleTest `v1.17.0` (SHA-256 проверен) через `FetchContent`, если `libgtest-dev` не найден локально |
| `CATBOX_ENABLE_LTO` | `ON` | Включать межмодульную оптимизацию (IPO/LTO) для конфигураций `Release` и `MinSizeRel` (если поддерживается компилятором) |
| `CATBOX_REQUIRE_LIBCAP` | `ON` | Требовать наличие `libcap` и `<sys/capability.h>` на Linux на этапе конфигурации CMake (ошибка конфигурации при отсутствии `libcap-dev`) |

Строгие флаги предупреждений (`-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow`) и `_GNU_SOURCE` включены в `CMakeLists.txt` для всех целей.

### Сборка, модульные тесты и установка

```bash
# 1. Релизная сборка (c IPO/LTO) и запуск модульных тестов (без прав root)
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# 2. Отладочная сборка с AddressSanitizer и UndefinedBehaviorSanitizer
cmake -B build-debug -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-debug --parallel
ctest --test-dir build-debug --output-on-failure

# 3. Установка бинарника catbox в систему (/usr/local/bin/catbox)
sudo cmake --install build
```

### Подготовка минимального rootfs (`scripts/fetch_rootfs.sh`)

```bash
chmod +x scripts/fetch_rootfs.sh
./scripts/fetch_rootfs.sh [ПУТЬ_К_ROOTFS]
```

По умолчанию скрипт готовит rootfs в `.rootfs/busybox`:
- Создаёт минимальную иерархию каталогов (`/bin`, `/dev`, `/proc`, `/sys`, `/etc`, `/root`, `/tmp` с правами `1777`), минимальные `/etc/passwd` и `/etc/group`.
- Ищет статически слинкованный `busybox` в `$BUSYBOX_BIN`, `/bin/busybox`, `/usr/bin/busybox`; если локального статического бинарника нет на `x86_64`, скачивает проверенный по SHA-256 BusyBox `1.35.0` и создаёт символические ссылки для всех апплетов.

---

## 3. Обзор CLI и подкоманд

| Вызов | Назначение | Требует `root` |
|---|---|---|
| `catbox --help`, `catbox -h`, `catbox` | Показать общую справку по CLI и выйти с кодом `0` | Нет |
| `catbox --version`, `catbox -v` | Вывести версию (`catbox 0.2.0 (Linux C++17 container runtime)`) | Нет |
| `catbox spec [OPTIONS]` | Сгенерировать шаблон OCI `config.json` | Нет |
| `catbox spec --help`, `catbox spec -h` | Показать справку по подкоманде `spec` | Нет |
| `catbox run [OPTIONS] --rootfs <PATH> [--] <CMD> [ARGS...]` | Запустить контейнер из каталога `rootfs` | Да (`EUID 0`) |
| `catbox run [OPTIONS] --bundle <PATH> [--] [CMD [ARGS...]]` | Запустить контейнер из OCI bundle (`<PATH>/config.json`) | Да (`EUID 0`) |
| `catbox run --help`, `catbox run -h` | Показать справку по подкоманде `run` | Нет |

Разбор флагов `catbox run` останавливается на первом аргументе-команде (не начинающемся с `-`) либо на явном разделителе `--`. Все последующие аргументы передаются внутрь контейнера без интерпретации.

---

## 4. Полный справочник флагов `catbox run`

Каждый параметризованный флаг поддерживает формы `--flag VALUE` и `--flag=VALUE` (для флагов с коротким алиасом также `-x VALUE`).

### Источник конфигурации (обязателен ровно один)

| Флаг | Формат | По умолчанию | Описание и правила валидации |
|---|---|---|---|
| `--rootfs <PATH>` | Непустой путь | — | Каталог корневой ФС контейнера. При передаче `--rootfs` обязательна команда `<CMD>` в CLI. Взаимоисключим с `--bundle` (`-b`). |
| `--bundle <PATH>`, `-b <PATH>` | Непустой путь | — | Каталог OCI bundle, содержащий `config.json`. Команда в CLI опциональна (если передана, заменяет `process.args`). Взаимоисключим с `--rootfs`. |

### Идентификация, сеть и пользователь

| Флаг | Формат | По умолчанию | Описание и правила валидации |
|---|---|---|---|
| `--id <ID>` | `1..64` симв. `[a-zA-Z0-9._-]` | `cg-<PID>` (или из `cgroupsPath`) | Имя подкаталога в `/sys/fs/cgroup/catbox/<ID>` и `containerId` в статистике. Не может начинаться с `.` или `-`, запрещено `..`. Повторное использование активного ID отклоняется (`EEXIST`). |
| `--hostname <NAME>` | `1..64` симв. `[a-zA-Z0-9.-]` | `catbox` (или из OCI) | Имя хоста в UTS-пространстве имён контейнера. Запрещены крайние `-` и `.`, а также последовательности `..`, `.-`, `-.`. |
| `--user <UID[:GID]>`, `-u` | `<UID>` или `<UID>:<GID>` (`uint32`) | `0:0` (или `process.user`) | Числовые идентификаторы пользователя и группы внутри контейнера. Если указан только `UID`, то `GID = UID`. Дополнительные группы сбрасываются через `setgroups(0, nullptr)`. |
| `--net <none\|host>` | `none` или `host` | `host` для `--rootfs` (или из `linux.namespaces`) | В режиме `none` создаёт изолированное сетевое пространство имён (`CLONE_NEWNET`) и поднимает интерфейс `lo`. В режиме `host` контейнер использует сетевой стек хоста. |

### Ограничения ресурсов (`cgroups v2`)

| Флаг | Формат | По умолчанию | Описание и правила валидации |
|---|---|---|---|
| `--memory <LIMIT>` | Целое `>= 4096` Б или с суффиксом | Без лимита | Поддерживаются суффиксы (без учёта регистра): `B`, `K`/`KB`/`KiB` (`×1024`), `M`/`MB`/`MiB` (`×1024²`), `G`/`GB`/`GiB` (`×1024³`). Выравнивается **вниз** по размеру страницы ядра и записывается в `memory.max`. Дополнительно пытается отключить swap (`memory.swap.max=0`, при `ENOENT` игнорируется). |
| `--cpu <CORES>` | Десятичное число `0.01..1000000` | Без лимита | Лимит ядра в долях (точность до `0.00001`). Переводится в `<quota_us> 100000` в `cpu.max` (`quota_us >= 1000` мкс, период `100000` мкс). Например: `0.25` → `25000 100000`, `1.5` → `150000 100000`. |
| `--pids <COUNT>` | Целое `1..4194304` | Без лимита | Максимальное число процессов и потоков в контейнере (`pids.max`) для защиты от fork-бомб. |
| `--shm-size <LIMIT>` | Размер `>= 4096` Б с суффиксом | `64M` | Размер `tmpfs`, монтируемой в `/dev/shm` (`mode=1777`, `nosuid,nodev,noexec`). Поддерживает те же суффиксы, что и `--memory`. |
| `--rlimit <TYPE=SOFT[:HARD]>` | Имя `RLIMIT_*` (повторяемый) | — | Устанавливает лимит процесса через `setrlimit` (например `nofile=1024:4096`, `core=0`, `memlock=unlimited`). Если `:HARD` опущено, `hard = soft`. |

### Привилегии и безопасность

| Флаг | Формат | По умолчанию | Описание и правила валидации |
|---|---|---|---|
| `--cap-drop <CAP\|ALL>` | Имя capability или `ALL` (повторяемый) | — | Удаляет возможность из всех наборов (`bounding`, `effective`, `permitted`, `inheritable`, `ambient`). Допускаются имена с префиксом `CAP_` и без него (например, `NET_RAW` или `CAP_NET_RAW`). Сначала применяются **все** `--cap-drop`. |
| `--cap-add <CAP\|ALL>` | Имя capability или `ALL` (повторяемый) | — | Добавляет возможность в наборы `bounding`, `effective` и `permitted` **после** выполнения всех `--cap-drop`. Типовой шаблон безопасного минимума: `--cap-drop ALL --cap-add CAP_NET_BIND_SERVICE`. |
| `--no-new-privileges` | Флаг | Вкл. для `--rootfs` | Вызывает `prctl(PR_SET_NO_NEW_PRIVS, 1)` перед `execvp`, необратимо блокируя SUID/file-caps повышение привилегий. Взаимоисключим с `--allow-new-privileges`. |
| `--allow-new-privileges` | Флаг | Выкл. | Отключает вызов `PR_SET_NO_NEW_PRIVS` (включая переопределение `process.noNewPrivileges: true` из `config.json`). Взаимоисключим с `--no-new-privileges`. |
| `--seccomp <FILE>` | Путь к JSON-файлу | Профиль по умолчанию для `--rootfs` | Загружает OCI-профиль `seccomp` (корневой объект `{"defaultAction": ...}` или `{"seccomp": {...}}`) и компилирует его в cBPF. Взаимоисключим с `--no-seccomp`. |
| `--no-seccomp` | Флаг | Выкл. | Отключает фильтр системных вызовов `seccomp` (как дефолтный при `--rootfs`, так и `linux.seccomp` из `config.json`). Взаимоисключим с `--seccomp`. |
| `--mask-path <PATH>` | Абсолютный не-корневой путь без `..` (повторяемый) | 11 системных путей для `--rootfs` | Добавляет нормализованный путь в `maskedPaths` (`/dev/null` для файла или пустая read-only `tmpfs` `mode=755,size=0` для каталога). Корневой путь (`/`, `//`, `/.`) отклоняется. |
| `--readonly-path <PATH>` | Абсолютный путь без `..` (повторяемый) | 5 системных путей для `--rootfs` | Добавляет нормализованный путь в `readonlyPaths` (bind-mount + remount `MS_RDONLY`). |

### Диагностика, телеметрия и терминал

| Флаг | Формат | По умолчанию | Описание и правила валидации |
|---|---|---|---|
| `--stats` | Флаг | Выкл. | Выводит сводную таблицу статистики ресурсов в `stderr` после завершения контейнера. Не вмешивается в `stdout` контейнера. Взаимоисключим с `--stats-json`. |
| `--stats-json` | Флаг | Выкл. | Выводит ту же статистику в машиночитаемом JSON (отступ `2`) в `stderr`. Взаимоисключим с `--stats`. |
| `--verbose` | Флаг | Выкл. | Подробное логирование этапов рантайма (`catbox [info]: ...`, `catbox [warn]: ...`) и сырых метрик cgroups v2 в `stderr`. |
| `--new-session` | Флаг | Авто при не-TTY | Принудительно вызывает `setsid()` перед инициализацией и включает проброс `SIGINT`/`SIGQUIT` внутрь контейнера даже при запуске с интерактивного терминала. |
| `--help`, `-h` | Флаг | — | Выводит справку по `catbox run` и завершается с кодом `0` без создания контейнера. |
| `--` | Разделитель | — | Завершает разбор флагов `catbox run`: всё после `--` трактуется исключительно как `<COMMAND> [ARGS...]`. Первый аргумент команды не может быть пустой строкой `""`. |

---

## 5. Полный справочник флагов `catbox spec`

Команда генерирует валидный файл `config.json` версии OCI `1.0.2` и работает без прав суперпользователя.

| Флаг | Формат | По умолчанию | Описание и правила валидации |
|---|---|---|---|
| `--bundle <PATH>`, `-b <PATH>` | Непустой путь | — | Каталог OCI bundle; шаблон сохраняется в `<PATH>/config.json`. Родительский каталог должен существовать. Взаимоисключим с `--output` (`-o`). |
| `--output <FILE>`, `-o <FILE>` | Непустой путь | `config.json` | Итоговый путь к создаваемому JSON-файлу. Родительский каталог (если указан в пути) должен существовать. Взаимоисключим с `--bundle` (`-b`). |
| `--rootfs <PATH>` | Непустая строка | `rootfs` | Значение поля `root.path` в сгенерированном `config.json` (относительный или абсолютный путь). |
| `--hostname <NAME>` | Валидное имя хоста | `catbox` | Значение поля `hostname` в `config.json` (правила совпадают с `--hostname` команды `run`). |
| `--force`, `-f` | Флаг | Выкл. | Перезаписать целевой файл, если он уже существует. Без `--force` существующий файл приводит к ошибке. |
| `--help`, `-h` | Флаг | — | Выводит справку по `catbox spec` и выходит с кодом `0`. |

Позиционные аргументы командой `catbox spec` не принимаются.

---

## 6. Спецификация OCI (`config.json`) и приоритет CLI

### Поддерживаемые поля `config.json`

| Поле OCI | Обязательность | Описание и правила валидации |
|---|---|---|
| `ociVersion` | Обязательно | Формат `1.<minor>.<patch>` (например, `"1.0.2"`, `"1.1.0"`; допустим суффикс `-...` без управляющих символов). |
| `hostname` | Опционально (`"catbox"`) | Имя хоста в UTS namespace (`is_valid_hostname`). |
| `root.path` | Обязательно | Путь к rootfs. Относительный путь разрешается **относительно каталога bundle**. |
| `root.readonly` | Опционально (`false`) | Перемонтировать корень контейнера `/` в read-only (`MS_RDONLY`). |
| `process.terminal` | Опционально (`false`) | Булево поле конфигурации терминала (сериализуется в модели OCI; в `run` сессия управляется через TTY/`--new-session`). |
| `process.user.uid` / `gid` | Опционально (`0` / `0`) | Неотрицательные целые `uint32` — числовые UID/GID процесса контейнера. |
| `process.args` | Обязательно | Непустой массив строк команды. `process.args[0]` не может быть пустой строкой. |
| `process.env` | Опционально (`[]`) | Массив строк формата `NAME=VALUE` (обязателен непустой ключ и `=`). |
| `process.cwd` | Опционально (`"/"`) | Абсолютный путь рабочего каталога внутри контейнера (должен начинаться с `/`). |
| `process.noNewPrivileges` | Опционально (`false` при парсинге, `true` в шаблоне `spec`) | Управляет `prctl(PR_SET_NO_NEW_PRIVS, 1)`. |
| `process.capabilities` | Опционально | Наборы `bounding`, `effective`, `inheritable`, `permitted`, `ambient` (каждый элемент — валидное имя вида `CAP_...` в верхнем регистре; если секция не задана, применяется стандартный профиль из 11 возможностей `--rootfs`). |
| `process.rlimits` | Опционально | Массив объектов `{"type": "RLIMIT_...", "hard": N, "soft": M}` (`soft <= hard`, без дубликатов `type`). В шаблоне `spec` по умолчанию: `RLIMIT_NOFILE = 1024`. |
| `mounts` | Опционально | Валидируются `destination` (должен начинаться с `/`), `type`, `source`, `options`. При запуске (`--bundle`) поддерживаются стандартные точки `/proc` (`proc`), `/dev` (`tmpfs`) и `/dev/shm` (`tmpfs`, с учётом `size=...`); неподдерживаемые пользовательские `mounts[]` (например `bind`) явно отклоняются. |
| `linux.cgroupsPath` | Опционально | Допускается формат `<id>` или `/catbox/<id>` / `catbox/<id>`, где `<id>` соответствует `is_valid_container_id`. |
| `linux.namespaces` | Опционально | Синтаксически валидируются `pid`, `network`, `mount`, `ipc`, `uts`, `user`, `cgroup`, `time` (без дубликатов). При запуске (`--bundle`) поддерживаются `pid`, `mount`, `uts`, `ipc` и `network` (`CLONE_NEWNET` + `lo`); непустое поле `path`, а также неподдерживаемые типы `user`, `cgroup`, `time` явно отклоняются (fail-closed). |
| `linux.maskedPaths` | Опционально | Массив абсолютных не-корневых путей без `..` для маскирования (`/dev/null` или пустая read-only `tmpfs` `mode=755,size=0`). В `catbox spec` содержит 11 стандартных путей ядра. |
| `linux.readonlyPaths` | Опционально | Массив абсолютных путей без `..` для перемонтирования в read-only (`MS_RDONLY`). В `catbox spec` содержит 5 стандартных путей `/proc/*`. |
| `linux.seccomp` | Опционально | Профиль фильтрации системных вызовов (`defaultAction`, `defaultErrnoRet`, `architectures`, `syscalls[]` с `names`, `action`, `errnoRet`, `args[]`). В `catbox spec` содержит профиль по умолчанию (блокирует 59 опасных сисколлов с `EPERM`, `clone3` с `ENOSYS` и `clone` с флагами `CLONE_NEW*` с `EPERM`). |
| `linux.resources.memory.limit` | Опционально | Лимит памяти в байтах (`>= 4096`) или `-1` (без лимита). |
| `linux.resources.cpu.quota` / `period` | Опционально | Квота `>= 1000` мкс (или `-1` без лимита) и период `1000..1000000` мкс (по умолчанию `100000`). |
| `linux.resources.pids.limit` | Опционально | Лимит процессов `1..4194304` или `-1` (без лимита). |

Все строковые поля в OCI `config.json` дополнительно проверяются на отсутствие встроенного нулевого байта (`\0` / `\u0000`), а максимальный размер загружаемого файла `config.json` и `--seccomp` ограничен `4 MiB`.

### Приоритет переопределения при `catbox run --bundle`

Значения из `config.json` используются как базовые, а флаги CLI имеют более высокий приоритет и переопределяют их точечно:

- `--hostname` → заменяет `hostname`;
- `--id` → заменяет идентификатор из `linux.cgroupsPath`;
- `--user` / `-u` → заменяет `process.user` (`uid`, `gid`);
- `--memory`, `--cpu`, `--pids` → заменяют соответствующие лимиты `linux.resources`;
- аргументы `<CMD> [ARGS...]` в CLI → заменяют `process.args`;
- `--cap-drop` / `--cap-add` → применяются поверх наборов `process.capabilities` (или профиля по умолчанию, если `process.capabilities` отсутствует);
- `--no-new-privileges` / `--allow-new-privileges` → заменяют `process.noNewPrivileges`;
- `--net none|host` → переопределяет наличие `network` в `linux.namespaces`;
- `--shm-size` → включает и задаёт размер `/dev/shm`;
- `--rlimit` → добавляет или переопределяет конкретный `type` в `process.rlimits`;
- `--mask-path` / `--readonly-path` → добавляют пути к `linux.maskedPaths` / `linux.readonlyPaths`;
- `--seccomp` / `--no-seccomp` → заменяют или отключают `linux.seccomp`.

### Пример `config.json`

```json
{
  "ociVersion": "1.0.2",
  "hostname": "app-box",
  "root": {
    "path": "rootfs",
    "readonly": true
  },
  "process": {
    "terminal": false,
    "user": { "uid": 1000, "gid": 2000 },
    "args": ["/bin/sh", "-c", "id && hostname && pwd"],
    "env": ["PATH=/bin:/usr/bin", "APP_ENV=prod"],
    "cwd": "/tmp",
    "noNewPrivileges": true,
    "capabilities": {
      "bounding": ["CAP_NET_BIND_SERVICE"],
      "effective": ["CAP_NET_BIND_SERVICE"],
      "inheritable": [],
      "permitted": ["CAP_NET_BIND_SERVICE"],
      "ambient": []
    },
    "rlimits": [
      { "type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024 }
    ]
  },
  "mounts": [
    { "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] },
    { "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"] },
    { "destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=16M"] }
  ],
  "linux": {
    "cgroupsPath": "/catbox/app-box",
    "namespaces": [
      { "type": "pid" },
      { "type": "network" },
      { "type": "mount" },
      { "type": "uts" },
      { "type": "ipc" }
    ],
    "maskedPaths": ["/proc/kcore", "/sys/firmware"],
    "readonlyPaths": ["/proc/sys", "/proc/sysrq-trigger"],
    "seccomp": {
      "defaultAction": "SCMP_ACT_ALLOW",
      "syscalls": [
        { "names": ["keyctl", "mount", "unshare", "ptrace"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1 }
      ]
    },
    "resources": {
      "memory": { "limit": 67108864 },
      "cpu": { "quota": 50000, "period": 100000 },
      "pids": { "limit": 32 }
    }
  }
}
```

---

## 7. Модель изоляции и безопасности

- **Пространства имён (4 обязательных + опциональный `network`):**
  - `CLONE_NEWPID` — изолированное дерево процессов; запускаемая команда получает `PID = 1`; при завершении `PID 1` ядро уничтожает все осиротевшие дочерние процессы контейнера.
  - `CLONE_NEWNS` — независимая таблица монтирований с `MS_REC | MS_PRIVATE` и `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)`.
  - `CLONE_NEWUTS` — изолированный `hostname`.
  - `CLONE_NEWIPC` — изолированные SysV SHM, семафоры и очереди сообщений POSIX/SysV.
  - `CLONE_NEWNET` (при `--net none` или `"type": "network"` в OCI) — собственный сетевой стек ядра с автоматическим поднятием loopback-интерфейса `lo` (`127.0.0.1` / `::1`) и без доступа к сетевым интерфейсам и портам хоста.
- **Изолированные `/proc`, `/dev`, `/dev/shm`, `maskedPaths` и `readonlyPaths`:**
  - Перед монтированием `/proc`, `/dev`, `/dev/shm`, `readonlyPaths` и `maskedPaths` выполняется проверка `lstat` (для `maskedPaths`/`readonlyPaths` — каждого сегмента пути): символические ссылки отклоняются.
  - `/dev` монтируется на свежую `tmpfs` (`MS_NOSUID | MS_NOEXEC | MS_STRICTATIME`, `mode=755,size=65536k`) и содержит 6 символьных устройств (`0666`) и 4 символические ссылки (`fd`, `stdin`, `stdout`, `stderr`).
  - `/dev/shm` монтируется на отдельную `tmpfs` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`, `mode=1777`, размер `--shm-size`, по умолчанию `64M`).
  - `readonlyPaths` (5 путей `/proc/*` по умолчанию) переводятся в read-only рекурсивно через `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` (с fallback на `MS_BIND | MS_REMOUNT | MS_RDONLY` на ядрах `< 5.12`); `maskedPaths` (11 путей `/proc/*` и `/sys/*` по умолчанию) перекрываются `/dev/null` (файлы) или пустой read-only `tmpfs` `mode=755,size=0` (каталоги). Все пути предварительно канонизируются и дедуплицируются, а попытка замаскировать корень (`/`, `//`, `/.`) отклоняется на этапе валидации.
- **Нативный `seccomp` (cBPF):**
  - Компилируется до `clone()` без внешней библиотеки `libseccomp`, проверяет `seccomp_data.arch`, безусловно отсекает x32 ABI на `x86_64` (включая профили с `SCMP_ACT_ALLOW` и `SCMP_ACT_LOG`) и ищет номер сисколла в сбалансированном бинарном дереве `O(log N)` с поддержкой 64-битных сравнений аргументов.
  - Профиль по умолчанию блокирует 59 опасных сисколлов (`EPERM`, включая `io_uring_*`, `name_to_handle_at`, `modify_ldt`, `vhangup`, `memfd_secret`), отклоняет `clone3` с `ENOSYS` (для прозрачного fallback `glibc` на `clone`) и запрещает создание новых пространств имён через `clone` с флагами `CLONE_NEW*` (`EPERM`).
  - При `noNewPrivileges=true` фильтр устанавливается после сброса capabilities и `PR_SET_NO_NEW_PRIVS`. При `--allow-new-privileges` (`noNewPrivileges=false`) фильтр устанавливается непосредственно перед сбросом capabilities (пока процесс ещё имеет `CAP_SYS_ADMIN`), сохраняя `NoNewPrivs: 0` и активный `Seccomp: 2`; при использовании строгого allowlist-профиля (`defaultAction: "SCMP_ACT_ERRNO"`) совместно с `--allow-new-privileges` в профиле должны быть разрешены системные вызовы завершающей инициализации (`prctl`, `capget`, `capset`, `setgroups`, `setresgid`, `setresuid`, `execve`).
- **Гигиена дескрипторов и окружения:**
  - Все унаследованные FD `>= 3` закрываются через `SYS_close_range(..., CLOSE_RANGE_CLOEXEC)` (или fallback через `/proc/self/fd`).
  - В режиме `--rootfs` переменные окружения очищаются через `clearenv()`, и задаётся минимальный набор:
    - при `uid == 0`: `PATH=/bin:/usr/bin:/sbin:/usr/sbin`, `HOME=/root`, `USER=root`, `LOGNAME=root`, `TERM`;
    - при `uid != 0`: `HOME=/`, `USER=container`, `LOGNAME=container`.
    В режиме `--bundle` применяется список `process.env` из `config.json`.
- **Профили POSIX Capabilities и инварианты ядра:**
  - **По умолчанию для `--rootfs` (11 возможностей):** `CAP_AUDIT_WRITE`, `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_KILL`, `CAP_NET_BIND_SERVICE`, `CAP_SETFCAP`, `CAP_SETGID`, `CAP_SETPCAP`, `CAP_SETUID`. Опасные возможности (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_MKNOD` и т.д.) сброшены.
  - **В шаблоне `catbox spec` (3 возможности):** `CAP_AUDIT_WRITE`, `CAP_KILL`, `CAP_NET_BIND_SERVICE`.
  - **Инварианты:** каждая возможность из `effective` обязана присутствовать в `permitted`; каждая возможность из `ambient` обязана присутствовать в `permitted`, `inheritable` и `bounding`.
- **Последовательность переключения UID/GID и capabilities:**
  1. `prctl(PR_CAP_AMBIENT_CLEAR_ALL)`, удаление лишних бит bounding set (`PR_CAPBSET_DROP`) и безусловный сброс дополнительных групп хоста (`setgroups(0, nullptr)`, в том числе при `uid=0, gid=0`) выполняются пока процесс ещё `uid == 0`.
  2. При ненулевом `uid` или `gid`: `setresgid(gid, gid, gid)`, установка `PR_SET_KEEPCAPS=1`, `setresuid(uid, uid, uid)`, сброс `PR_SET_KEEPCAPS=0`.
  3. Запись целевых `permitted`/`effective`/`inheritable` через `libcap` (`cap_set_proc`) и поднятие `ambient` (`PR_CAP_AMBIENT_RAISE`).
  4. Установка необратимого `prctl(PR_SET_NO_NEW_PRIVS, 1)` (если включено).

---

## 8. Контрольные группы `cgroups v2` и телеметрия

- **Иерархия и безопасность:** при инициализации `CgroupManager` проверяется тип ФС `CGROUP2_SUPER_MAGIC` на `/sys/fs/cgroup`. Все чтения и записи контрольных файлов (`memory.max`, `cpu.max`, `pids.max`, `cgroup.procs`, метрик) выполняются с флагом `O_NOFOLLOW` и проверкой обычного файла через `fstat` (`S_ISREG`) в модуле телеметрии.
- **Оптимизация жизненного цикла:** сначала предпринимается быстрое создание `/sys/fs/cgroup/catbox/<id>`; если контроллеры `memory`, `cpu`, `pids` уже делегированы в родительском каталоге `catbox`, лишние обращения к родительским файлам `cgroup.subtree_control` пропускаются. При удалении каталога после завершения контейнера используется прогрессивный микросекундный backoff (начиная с `50` мкс) на случай временного `EBUSY`.
- **Разделение потоков вывода:** флаги `--stats`, `--stats-json` и `--verbose` выводят данные строго в `stderr`, не искажая `stdout` запущенной внутри контейнера программы.

### Пример текстовой статистики (`--stats`)

```text
--- Статистика контейнера (mybox) ---
Код возврата:       0
Время выполнения:   24.87 мс (24870 мкс)
CPU (всего):        14.45 мс (user: 9.10 мс, system: 5.35 мс)
Лимит CPU:          0.50 CPU (50000/100000 мкс)
Троттлинг CPU:      0 из 0 периодов (0 мкс)
Память (пик):       1.25 MiB (1310720 Б) / лимит 64.00 MiB (1.95%)
Память (текущая):   128.00 KiB (131072 Б)
Процессы (пик):     2 / лимит 64
Процессы (текущие): 0
-------------------------------------
```

### Формат JSON-статистики (`--stats-json`)

```json
{
  "containerId": "stress-mem-oom",
  "exitCode": 137,
  "termSignal": 9,
  "wallTimeUsec": 90973,
  "limits": {
    "memoryBytes": 16777216,
    "cpuQuotaUsec": null,
    "cpuPeriodUsec": null,
    "pidsMax": null
  },
  "cpu": {
    "usageUsec": 77978,
    "userUsec": 52661,
    "systemUsec": 25317,
    "nrPeriods": 0,
    "nrThrottled": 0,
    "throttledUsec": 0
  },
  "memory": {
    "currentBytes": 106496,
    "peakBytes": 16777216
  },
  "pids": {
    "current": 0,
    "peak": 1
  }
}
```

Если метрика или лимит недоступны (например, лимит не задавался или файл не поддерживается ядром), соответствующее поле принимает значение `null`.

---

## 9. Управление сигналами и коды возврата

### Проброс сигналов супервайзером

- `SIGPIPE` в родителе игнорируется.
- `SIGTERM` и `SIGHUP` прозрачно пересылаются процессу `PID 1` контейнера:
  - **Первый `SIGTERM`** отправляет `SIGTERM` контейнеру (позволяя штатно завершить работу).
  - **Второй и последующие `SIGTERM`** в течение одного запуска эскалируются супервайзером в **`SIGKILL`** для гарантированной остановки зависшего или игнорирующего сигналы контейнера.
- `SIGINT` и `SIGQUIT`:
  - Если `stdin` — TTY и не передан `--new-session`, супервайзер игнорирует `SIGINT`/`SIGQUIT` (их получает передняя группа процесса в том же терминале).
  - В неинтерактивном режиме или при `--new-session` супервайзер пересылает `SIGINT`/`SIGQUIT` контейнеру.

### Коды возврата `catbox`

| Код возврата | Значение |
|---|---|
| `0` | Успешное выполнение справки, `--version`, `catbox spec` или команды контейнера |
| `1..125`, `126`, `128..` | Код завершения, возвращённый процессом `PID 1` внутри контейнера (`WEXITSTATUS`) |
| `127` | Не удалось выполнить `execvp()` целевого бинарника внутри контейнера (файл не найден / нет доступа / отсутствует динамический линковщик) |
| `128 + N` | Контейнер уничтожен сигналом ядра или хоста номер `N` (например, **`137`** = `128 + 9` при `SIGKILL` от OOM-killer или двойного `SIGTERM`, **`143`** = `128 + 15` при `SIGTERM`) |
| `1` | Ошибка CLI, отсутствие прав `root`, ошибка валидации OCI/rootfs/cgroup или сбой инициализации до `execvp` |

---

## 10. Скрипты тестирования и бенчмарков

### Набор стресс- и изоляционных тестов (`scripts/stress_test.sh`)

Запускает 21 сквозную проверку на реальных контейнерах (PID/UTS/Mount/IPC namespaces, гигиена FD/`env`, эскалация `SIGTERM`, `OOM` при `memory.max`, однопоточный и 4-поточный троттлинг `cpu.max`, fork-бомба по `pids.max`, OCI bundle + read-only + `user`, capabilities/`PR_SET_NO_NEW_PRIVS`/`--user`, атака симлинками на `/dev` и `/proc`, `maskedPaths`/`readonlyPaths`, `seccomp` + `--seccomp` + `--no-seccomp`, `/dev/shm` + `--rlimit`, `CLONE_NEWNET` `--net none|host` + `lo`, параллельный всплеск, коллизия `--id`, серийное профилирование и аудит утечек):

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--catbox <PATH>` | `./build/catbox` или `./build-release/catbox` | Путь к тестируемому бинарнику `catbox` |
| `--rootfs <PATH>` | `./.rootfs/busybox` | Путь к подготовленному rootfs |
| `--parallel <N>` | `16` | Число одновременно запускаемых контейнеров (сценарий 20) |
| `--seq <N>` | `30` | Число последовательных запусков для профилирования (сценарий 21) |
| `--report <FILE>` | — | Сохранить сводный JSON-отчёт стресс-тестирования |
| `--help`, `-h` | — | Справка (работает без прав `root`) |

```bash
sudo ./scripts/stress_test.sh --catbox ./build/catbox --rootfs .rootfs/busybox --parallel 16 --seq 30 --report ./build/stress_report.json
```

### Сравнительный бенчмарк с `crun` и `runc` (`scripts/benchmark_runc.sh`)

Выполняет перекрёстные замеры старта и завершения `/bin/true` против промышленных `runc` и `crun` на эквивалентных OCI bundles (`minimal` и с лимитами cgroups), штатных профилях `runc spec` / `crun spec` и в параллельном всплеске:

| Флаг | По умолчанию | Описание |
|---|---|---|
| `--catbox <PATH>` | `./build/catbox` или `./build-release/catbox` | Путь к бинарнику `catbox` |
| `--runc <PATH>` | `runc` из `PATH` | Путь к бинарнику `runc` |
| `--crun <PATH\|none>` | `auto` (поиск `crun` в `PATH`) | Путь к бинарнику `crun` (`none` отключает сравнение с `crun`) |
| `--rootfs <PATH>` | `./.rootfs/busybox` | Путь к rootfs |
| `--runs <N>` | `50` | Число измеряемых прогонов в каждом сценарии |
| `--warmup <N>` | `5` | Число прогревочных прогонов до замера |
| `--parallel <N>` | `16` | Число одновременных контейнеров в параллельном всплеске |
| `--json <FILE>` | — | Сохранить полный JSON-отчёт |
| `--markdown <FILE>` | — | Сохранить отчёт с таблицами в формате Markdown |
| `--help`, `-h` | — | Справка (работает без прав `root`) |

```bash
sudo ./scripts/benchmark_runc.sh --catbox ./build/catbox --rootfs .rootfs/busybox --warmup 5 --runs 50 --parallel 16 --json ./build/bench_report.json --markdown ./build/bench_report.md
```

---

## 11. Практические сценарии и диагностика ошибок

### Типовые сценарии использования

```bash
# 1. Интерактивная сессия с изоляцией хоста и лимитами ресурсов
sudo ./build/catbox run --id devbox --hostname devbox --memory 128M --cpu 1.0 --pids 64 --rootfs .rootfs/busybox /bin/sh

# 2. Максимально жёсткий sandbox от непривилегированного пользователя без capabilities
sudo ./build/catbox run --user 1000:2000 --cap-drop ALL --memory 32M --cpu 0.25 --pids 16 --rootfs .rootfs/busybox /bin/id

# 3. Создание и запуск read-only OCI bundle с кастомным портом (CAP_NET_BIND_SERVICE)
./build/catbox spec --bundle ./svc-bundle --rootfs ../.rootfs/busybox --hostname svc
sudo ./build/catbox run --bundle ./svc-bundle --cap-drop ALL --cap-add CAP_NET_BIND_SERVICE --stats-json 2>./svc_stats.json

# 4. Получение JSON-статистики без смешивания со stdout команды
OUT="$(sudo ./build/catbox run --stats-json --id job1 --memory 64M --rootfs .rootfs/busybox /bin/echo hello 2>./job1.stats.json)"
```

### Частые ошибки и их причины

| Симптом / сообщение | Причина и решение |
|---|---|
| `недостаточные привилегии: ... требуется EUID 0` | Запустите команду `run` через `sudo`. |
| `не смонтирована единая иерархия cgroups v2` | Ядро/хост использует устаревший cgroups v1 или cgroupfs не смонтирован в `/sys/fs/cgroup`. Проверьте `stat -fc %T /sys/fs/cgroup` (должно быть `cgroup2fs`). |
| `mkdir("/sys/fs/cgroup/catbox/<id>"): File exists` | Контейнер с таким `--id` уже выполняется (или осталась старая директория после ручного вмешательства). Выберите уникальный `--id` или не передавайте его (автоматический `cg-<PID>`). |
| `execvp("..."): No such file or directory` (код `127`), хотя файл в `rootfs/bin` существует | Бинарник в `rootfs` скомпилирован динамически (`ld-linux-x86-64.so.2`), а требуемые `/lib` / `/lib64` отсутствуют внутри `rootfs`. Используйте статическую сборку или скопируйте нужные `.so` и динамический линковщик в `rootfs`. |
| Код завершения `137` без внешних сигналов | Процесс внутри контейнера превысил `--memory` и был остановлен OOM-killer ядра (`termSignal: 9` в `--stats-json`). |
| `точка монтирования '/dev' не может быть символической ссылкой` | В `rootfs` каталог `/dev` или `/proc` является симлинком — `catbox` блокирует такой `rootfs` по соображениям безопасности. Замените симлинк на обычный каталог. |
