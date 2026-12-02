#include "telemetry.hpp"

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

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

}
