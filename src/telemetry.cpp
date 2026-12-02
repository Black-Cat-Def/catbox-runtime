#include "telemetry.hpp"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <nlohmann/json.hpp>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace catbox {

namespace {

constexpr std::size_t kMaxMetricFileBytes = 1024U * 1024U;

bool is_ascii_space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
}

bool is_line_space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r';
}

bool is_ascii_alpha(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

bool is_printable_token(std::string_view token) {
    if (token.empty()) {
        return false;
    }
    for (const char ch : token) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        if (uch < 0x21U || uch > 0x7EU) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> read_metric_file(
    const std::filesystem::path& file_path,
    int& err_out,
    const char*& failed_op_out
) {
    err_out = 0;
    failed_op_out = "open";

    int open_flags = O_RDONLY;
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    open_flags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    open_flags |= O_NONBLOCK;
#endif

    int fd = -1;
    while (true) {
        fd = ::open(file_path.c_str(), open_flags);
        if (fd >= 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        err_out = errno;
        failed_op_out = "open";
        return std::nullopt;
    }

    struct stat st{};
    if (::fstat(fd, &st) < 0) {
        err_out = errno;
        failed_op_out = "fstat";
        ::close(fd);
        return std::nullopt;
    }

    if (!S_ISREG(st.st_mode)) {
        err_out = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        failed_op_out = "open";
        ::close(fd);
        return std::nullopt;
    }

    std::string content;
    char buf[4096];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n > 0) {
            const std::size_t chunk_size = static_cast<std::size_t>(n);
            if (chunk_size > kMaxMetricFileBytes - content.size()) {
                err_out = EFBIG;
                failed_op_out = "read";
                ::close(fd);
                return std::nullopt;
            }
            content.append(buf, chunk_size);
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        err_out = errno;
        failed_op_out = "read";
        ::close(fd);
        return std::nullopt;
    }

    if (::close(fd) < 0 && errno != EINTR) {
        err_out = errno;
        failed_op_out = "close";
        return std::nullopt;
    }

    return content;
}

void warn_metric_io_error(const char* op, const std::filesystem::path& file_path, int err) {
    std::cerr << "catbox [warn]: " << op << "(\"" << file_path.string() << "\"): "
              << std::strerror(err) << "\n";
}

void warn_metric_parse_error(const std::filesystem::path& file_path) {
    std::cerr << "catbox [warn]: некорректный формат метрики в \"" << file_path.string() << "\"\n";
}

std::optional<std::uint64_t> read_uint64_metric(const std::filesystem::path& file_path, bool verbose) {
    int read_err = 0;
    const char* failed_op = "open";
    const std::optional<std::string> raw = read_metric_file(file_path, read_err, failed_op);
    if (!raw.has_value()) {
        if (read_err != ENOENT && verbose) {
            warn_metric_io_error(failed_op, file_path, read_err);
        }
        return std::nullopt;
    }

    const std::optional<std::uint64_t> parsed = parse_cgroup_uint64(*raw);
    if (!parsed.has_value() && verbose) {
        warn_metric_parse_error(file_path);
    }
    return parsed;
}

std::optional<std::uint64_t>* select_cpu_stat_field(CpuStatMetrics& metrics, std::string_view key) {
    struct KeyField {
        std::string_view name;
        std::optional<std::uint64_t> CpuStatMetrics::* member;
    };
    constexpr KeyField kFields[] = {
        {"usage_usec", &CpuStatMetrics::usage_usec},
        {"user_usec", &CpuStatMetrics::user_usec},
        {"system_usec", &CpuStatMetrics::system_usec},
        {"nr_periods", &CpuStatMetrics::nr_periods},
        {"nr_throttled", &CpuStatMetrics::nr_throttled},
        {"throttled_usec", &CpuStatMetrics::throttled_usec},
    };
    for (const KeyField& field : kFields) {
        if (field.name == key) {
            return &(metrics.*(field.member));
        }
    }
    return nullptr;
}

std::string format_two_decimals(std::uint64_t whole, std::uint64_t frac) {
    std::string out = std::to_string(whole);
    out.push_back('.');
    out.push_back(static_cast<char>('0' + (frac / 10U) % 10U));
    out.push_back(static_cast<char>('0' + (frac % 10U)));
    return out;
}

void divide_round_two_decimals(
    std::uint64_t value,
    std::uint64_t unit,
    std::uint64_t& whole_out,
    std::uint64_t& frac_out
) {
    if (unit == 0U) {
        whole_out = 0U;
        frac_out = 0U;
        return;
    }
    if (unit > std::numeric_limits<std::uint64_t>::max() / 10U) {
        value >>= 4U;
        unit >>= 4U;
    }
    const std::uint64_t whole_raw = value / unit;
    const std::uint64_t rem = value % unit;
    const std::uint64_t rem10 = rem * 10U;
    const std::uint64_t d1 = rem10 / unit;
    const std::uint64_t rem1 = rem10 % unit;
    const std::uint64_t rem100 = rem1 * 10U;
    const std::uint64_t d2 = rem100 / unit;
    const std::uint64_t rem2 = rem100 % unit;

    std::uint64_t frac = d1 * 10U + d2;
    if (rem2 >= unit - rem2) {
        ++frac;
    }
    if (frac >= 100U) {
        whole_out = whole_raw + 1U;
        frac_out = frac - 100U;
    } else {
        whole_out = whole_raw;
        frac_out = frac;
    }
}

std::string format_percentage(std::uint64_t part, std::uint64_t total) {
    if (total == 0U) {
        return "0.00%";
    }
    if (part == 0U) {
        return "0.00%";
    }
    if (total > std::numeric_limits<std::uint64_t>::max() / 10U) {
        part >>= 4U;
        total >>= 4U;
        if (total == 0U) {
            return "0.00%";
        }
        if (part == 0U) {
            return "<0.01%";
        }
    }

    const std::uint64_t q = part / total;
    std::uint64_t rem = part % total;
    std::uint64_t bp = 0U;
    for (int step = 0; step < 4; ++step) {
        const std::uint64_t scaled = rem * 10U;
        bp = bp * 10U + (scaled / total);
        rem = scaled % total;
    }
    if (rem >= total - rem) {
        ++bp;
    }
    if (q == 0U && bp == 0U) {
        return "<0.01%";
    }
    constexpr std::uint64_t kMaxQuotient =
        (std::numeric_limits<std::uint64_t>::max() - 100U) / 100U;
    const std::uint64_t safe_q = q > kMaxQuotient ? kMaxQuotient : q;
    return format_two_decimals(safe_q * 100U + (bp / 100U), bp % 100U) + "%";
}

std::string format_bytes_detailed(std::uint64_t bytes) {
    if (bytes < 1024U) {
        return format_bytes(bytes);
    }
    return format_bytes(bytes) + " (" + std::to_string(bytes) + " Б)";
}

std::size_t utf8_codepoint_count(std::string_view text) {
    std::size_t count = 0U;
    for (const char ch : text) {
        if ((static_cast<unsigned char>(ch) & 0xC0U) != 0x80U) {
            ++count;
        }
    }
    return count;
}

template <typename T>
nlohmann::ordered_json optional_to_json(const std::optional<T>& value) {
    if (value.has_value()) {
        return nlohmann::ordered_json(*value);
    }
    return nlohmann::ordered_json(nullptr);
}

}

bool CpuStatMetrics::has_any() const noexcept {
    return usage_usec.has_value() ||
           user_usec.has_value() ||
           system_usec.has_value() ||
           nr_periods.has_value() ||
           nr_throttled.has_value() ||
           throttled_usec.has_value();
}

bool CgroupMetrics::has_any() const noexcept {
    return (cpu.has_value() && cpu->has_any()) ||
           memory_current_bytes.has_value() ||
           memory_peak_bytes.has_value() ||
           pids_current.has_value() ||
           pids_peak.has_value();
}

std::optional<std::uint64_t> parse_cgroup_uint64(std::string_view raw_content) {
    std::size_t begin = 0;
    std::size_t end = raw_content.size();
    while (begin < end && is_ascii_space(raw_content[begin])) {
        ++begin;
    }
    while (end > begin && is_ascii_space(raw_content[end - 1])) {
        --end;
    }

    if (begin == end) {
        return std::nullopt;
    }

    std::uint64_t value = 0;
    constexpr std::uint64_t kMaxVal = std::numeric_limits<std::uint64_t>::max();
    for (std::size_t idx = begin; idx < end; ++idx) {
        const char ch = raw_content[idx];
        if (ch < '0' || ch > '9') {
            return std::nullopt;
        }
        const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
        if (value > (kMaxVal - digit) / 10U) {
            return std::nullopt;
        }
        value = value * 10U + digit;
    }

    return value;
}

std::optional<CpuStatMetrics> parse_cpu_stat(std::string_view raw_content) {
    CpuStatMetrics metrics;
    bool has_known_field = false;
    std::size_t pos = 0;

    while (pos < raw_content.size()) {
        const std::size_t line_end_raw = raw_content.find('\n', pos);
        const std::size_t next_pos = (line_end_raw == std::string_view::npos)
            ? raw_content.size()
            : (line_end_raw + 1U);
        std::string_view line = (line_end_raw == std::string_view::npos)
            ? raw_content.substr(pos)
            : raw_content.substr(pos, line_end_raw - pos);
        pos = next_pos;

        std::size_t lbegin = 0;
        std::size_t lend = line.size();
        while (lbegin < lend && is_line_space(line[lbegin])) {
            ++lbegin;
        }
        while (lend > lbegin && is_line_space(line[lend - 1])) {
            --lend;
        }
        line = line.substr(lbegin, lend - lbegin);
        if (line.empty()) {
            continue;
        }

        std::size_t key_end = 0;
        while (key_end < line.size() && !is_line_space(line[key_end])) {
            ++key_end;
        }
        const std::string_view key = line.substr(0, key_end);
        if (!is_printable_token(key) || !is_ascii_alpha(key.front())) {
            return std::nullopt;
        }

        std::size_t val_begin = key_end;
        while (val_begin < line.size() && is_line_space(line[val_begin])) {
            ++val_begin;
        }
        if (val_begin >= line.size()) {
            return std::nullopt;
        }

        std::size_t val_end = val_begin;
        while (val_end < line.size() && !is_line_space(line[val_end])) {
            ++val_end;
        }
        if (val_end != line.size()) {
            return std::nullopt;
        }

        const std::string_view value_token = line.substr(val_begin, val_end - val_begin);
        if (!is_printable_token(value_token)) {
            return std::nullopt;
        }

        std::optional<std::uint64_t>* target = select_cpu_stat_field(metrics, key);
        if (target == nullptr) {
            continue;
        }
        if (target->has_value()) {
            return std::nullopt;
        }

        const std::optional<std::uint64_t> parsed = parse_cgroup_uint64(value_token);
        if (!parsed.has_value()) {
            return std::nullopt;
        }
        *target = *parsed;
        has_known_field = true;
    }

    if (!has_known_field) {
        return std::nullopt;
    }
    return metrics;
}

CgroupMetrics collect_cgroup_metrics(const std::filesystem::path& cgroup_dir, bool verbose) {
    CgroupMetrics metrics;
    if (cgroup_dir.empty()) {
        return metrics;
    }

    const std::filesystem::path cpu_stat_path = cgroup_dir / "cpu.stat";
    int cpu_err = 0;
    const char* cpu_op = "open";
    const std::optional<std::string> cpu_raw = read_metric_file(cpu_stat_path, cpu_err, cpu_op);
    if (!cpu_raw.has_value()) {
        if (cpu_err != ENOENT && verbose) {
            warn_metric_io_error(cpu_op, cpu_stat_path, cpu_err);
        }
    } else {
        metrics.cpu = parse_cpu_stat(*cpu_raw);
        if (!metrics.cpu.has_value() && verbose) {
            warn_metric_parse_error(cpu_stat_path);
        }
    }

    metrics.memory_current_bytes = read_uint64_metric(cgroup_dir / "memory.current", verbose);
    metrics.memory_peak_bytes = read_uint64_metric(cgroup_dir / "memory.peak", verbose);
    metrics.pids_current = read_uint64_metric(cgroup_dir / "pids.current", verbose);
    metrics.pids_peak = read_uint64_metric(cgroup_dir / "pids.peak", verbose);

    return metrics;
}

std::string format_bytes(std::uint64_t bytes) {
    if (bytes < 1024U) {
        return std::to_string(bytes) + " Б";
    }

    struct ByteUnit {
        std::uint64_t scale;
        const char* label;
    };
    constexpr ByteUnit kUnits[] = {
        {std::uint64_t{1} << 10U, "KiB"},
        {std::uint64_t{1} << 20U, "MiB"},
        {std::uint64_t{1} << 30U, "GiB"},
        {std::uint64_t{1} << 40U, "TiB"},
        {std::uint64_t{1} << 50U, "PiB"},
        {std::uint64_t{1} << 60U, "EiB"},
    };
    constexpr std::size_t kUnitCount = sizeof(kUnits) / sizeof(kUnits[0]);

    std::size_t unit_index = 0U;
    for (std::size_t idx = 1U; idx < kUnitCount; ++idx) {
        if (bytes >= kUnits[idx].scale) {
            unit_index = idx;
        } else {
            break;
        }
    }

    std::uint64_t whole = 0U;
    std::uint64_t frac = 0U;
    divide_round_two_decimals(bytes, kUnits[unit_index].scale, whole, frac);

    if (whole >= 1024U && unit_index + 1U < kUnitCount) {
        ++unit_index;
        whole = 1U;
        frac = 0U;
    }

    return format_two_decimals(whole, frac) + " " + kUnits[unit_index].label;
}

std::string format_duration_usec(std::uint64_t usec) {
    if (usec < 1000U) {
        return std::to_string(usec) + " мкс";
    }
    if (usec < 1000000U) {
        std::uint64_t whole = 0U;
        std::uint64_t frac = 0U;
        divide_round_two_decimals(usec, 1000U, whole, frac);
        if (whole >= 1000U) {
            return "1.00 с";
        }
        return format_two_decimals(whole, frac) + " мс";
    }
    std::uint64_t whole = 0U;
    std::uint64_t frac = 0U;
    divide_round_two_decimals(usec, 1000000U, whole, frac);
    return format_two_decimals(whole, frac) + " с";
}

std::string format_container_stats_text(const ContainerRunStats& stats) {
    const std::string display_id = stats.container_id.empty()
        ? std::string("unknown")
        : stats.container_id;
    const std::string header = "--- Статистика контейнера (" + display_id + ") ---";

    std::string out = header + "\n";

    out += "Код возврата:       " + std::to_string(stats.exit_code);
    if (stats.term_signal.has_value()) {
        out += " (сигнал " + std::to_string(*stats.term_signal) + ")";
    }
    out.push_back('\n');

    out += "Время выполнения:   " + format_duration_usec(stats.wall_time_usec);
    if (stats.wall_time_usec >= 1000U) {
        out += " (" + std::to_string(stats.wall_time_usec) + " мкс)";
    }
    out.push_back('\n');

    out += "CPU (всего):        ";
    if (stats.metrics.cpu.has_value() && stats.metrics.cpu->usage_usec.has_value()) {
        out += format_duration_usec(*stats.metrics.cpu->usage_usec);
        if (stats.metrics.cpu->user_usec.has_value() || stats.metrics.cpu->system_usec.has_value()) {
            const std::string user_str = stats.metrics.cpu->user_usec.has_value()
                ? format_duration_usec(*stats.metrics.cpu->user_usec)
                : std::string("н/д");
            const std::string sys_str = stats.metrics.cpu->system_usec.has_value()
                ? format_duration_usec(*stats.metrics.cpu->system_usec)
                : std::string("н/д");
            out += " (user: " + user_str + ", system: " + sys_str + ")";
        }
    } else {
        out += "н/д";
    }
    out.push_back('\n');

    if (stats.cpu_limit.has_value() && stats.cpu_limit->period_us > 0U) {
        std::uint64_t whole_cores = 0U;
        std::uint64_t frac_cores = 0U;
        divide_round_two_decimals(
            stats.cpu_limit->quota_us,
            stats.cpu_limit->period_us,
            whole_cores,
            frac_cores
        );
        const std::string cores_str = (stats.cpu_limit->quota_us > 0U && whole_cores == 0U && frac_cores == 0U)
            ? std::string("<0.01")
            : format_two_decimals(whole_cores, frac_cores);
        out += "Лимит CPU:          " + cores_str +
               " CPU (" + std::to_string(stats.cpu_limit->quota_us) + "/" +
               std::to_string(stats.cpu_limit->period_us) + " мкс)\n";
    }

    if (stats.metrics.cpu.has_value()) {
        const CpuStatMetrics& cpu = *stats.metrics.cpu;
        const bool has_throttle_fields = cpu.nr_throttled.has_value() || cpu.throttled_usec.has_value();
        const bool show_throttle = stats.cpu_limit.has_value() ||
            (cpu.nr_throttled.has_value() && *cpu.nr_throttled > 0U);
        if (has_throttle_fields && show_throttle) {
            const std::string throttled_count = cpu.nr_throttled.has_value()
                ? std::to_string(*cpu.nr_throttled)
                : std::string("н/д");
            const std::string periods_count = cpu.nr_periods.has_value()
                ? std::to_string(*cpu.nr_periods)
                : std::string("н/д");
            const std::string throttled_time = cpu.throttled_usec.has_value()
                ? format_duration_usec(*cpu.throttled_usec)
                : std::string("н/д");
            out += "Троттлинг CPU:      " + throttled_count + " из " + periods_count +
                   " периодов (" + throttled_time + ")\n";
        }
    }

    out += "Память (пик):       ";
    if (stats.metrics.memory_peak_bytes.has_value()) {
        out += format_bytes_detailed(*stats.metrics.memory_peak_bytes);
    } else {
        out += "н/д";
    }
    if (stats.memory_limit_bytes.has_value()) {
        out += " / лимит " + format_bytes(*stats.memory_limit_bytes);
        if (stats.metrics.memory_peak_bytes.has_value() && *stats.memory_limit_bytes > 0U) {
            out += " (" + format_percentage(*stats.metrics.memory_peak_bytes, *stats.memory_limit_bytes) + ")";
        }
    }
    out.push_back('\n');

    out += "Память (текущая):   ";
    if (stats.metrics.memory_current_bytes.has_value()) {
        out += format_bytes_detailed(*stats.metrics.memory_current_bytes);
    } else {
        out += "н/д";
    }
    out.push_back('\n');

    out += "Процессы (пик):     ";
    if (stats.metrics.pids_peak.has_value()) {
        out += std::to_string(*stats.metrics.pids_peak);
    } else {
        out += "н/д";
    }
    if (stats.pids_limit.has_value()) {
        out += " / лимит " + std::to_string(*stats.pids_limit);
    }
    out.push_back('\n');

    out += "Процессы (текущие): ";
    if (stats.metrics.pids_current.has_value()) {
        out += std::to_string(*stats.metrics.pids_current);
    } else {
        out += "н/д";
    }
    out.push_back('\n');

    out += std::string(utf8_codepoint_count(header), '-');
    out.push_back('\n');
    return out;
}

std::string format_container_stats_json(const ContainerRunStats& stats, int indent) {
    nlohmann::ordered_json limits_obj = nlohmann::ordered_json::object();
    limits_obj["memoryBytes"] = optional_to_json(stats.memory_limit_bytes);
    if (stats.cpu_limit.has_value()) {
        limits_obj["cpuQuotaUsec"] = stats.cpu_limit->quota_us;
        limits_obj["cpuPeriodUsec"] = stats.cpu_limit->period_us;
    } else {
        limits_obj["cpuQuotaUsec"] = nullptr;
        limits_obj["cpuPeriodUsec"] = nullptr;
    }
    limits_obj["pidsMax"] = optional_to_json(stats.pids_limit);

    nlohmann::ordered_json cpu_obj = nlohmann::ordered_json::object();
    if (stats.metrics.cpu.has_value()) {
        cpu_obj["usageUsec"] = optional_to_json(stats.metrics.cpu->usage_usec);
        cpu_obj["userUsec"] = optional_to_json(stats.metrics.cpu->user_usec);
        cpu_obj["systemUsec"] = optional_to_json(stats.metrics.cpu->system_usec);
        cpu_obj["nrPeriods"] = optional_to_json(stats.metrics.cpu->nr_periods);
        cpu_obj["nrThrottled"] = optional_to_json(stats.metrics.cpu->nr_throttled);
        cpu_obj["throttledUsec"] = optional_to_json(stats.metrics.cpu->throttled_usec);
    } else {
        cpu_obj["usageUsec"] = nullptr;
        cpu_obj["userUsec"] = nullptr;
        cpu_obj["systemUsec"] = nullptr;
        cpu_obj["nrPeriods"] = nullptr;
        cpu_obj["nrThrottled"] = nullptr;
        cpu_obj["throttledUsec"] = nullptr;
    }

    nlohmann::ordered_json memory_obj = nlohmann::ordered_json::object();
    memory_obj["currentBytes"] = optional_to_json(stats.metrics.memory_current_bytes);
    memory_obj["peakBytes"] = optional_to_json(stats.metrics.memory_peak_bytes);

    nlohmann::ordered_json pids_obj = nlohmann::ordered_json::object();
    pids_obj["current"] = optional_to_json(stats.metrics.pids_current);
    pids_obj["peak"] = optional_to_json(stats.metrics.pids_peak);

    nlohmann::ordered_json root = nlohmann::ordered_json::object();
    root["containerId"] = stats.container_id;
    root["exitCode"] = stats.exit_code;
    root["termSignal"] = optional_to_json(stats.term_signal);
    root["wallTimeUsec"] = stats.wall_time_usec;
    root["limits"] = std::move(limits_obj);
    root["cpu"] = std::move(cpu_obj);
    root["memory"] = std::move(memory_obj);
    root["pids"] = std::move(pids_obj);

    return root.dump(indent) + "\n";
}

}
