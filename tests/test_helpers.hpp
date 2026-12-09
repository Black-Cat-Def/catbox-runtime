#pragma once

#include <atomic>
#include <cerrno>
#include <filesystem>
#include <gtest/gtest.h>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace catbox_test {

class CerrCapture {
public:
    CerrCapture() : old_buf_(std::cerr.rdbuf(buffer_.rdbuf())) {}
    ~CerrCapture() {
        std::cerr.rdbuf(old_buf_);
    }

    CerrCapture(const CerrCapture&) = delete;
    CerrCapture& operator=(const CerrCapture&) = delete;

    std::string str() const {
        return buffer_.str();
    }

private:
    std::ostringstream buffer_;
    std::streambuf* old_buf_ = nullptr;
};

class TempDirFixture : public ::testing::Test {
protected:
    void SetUp() override {
        static std::atomic<unsigned long long> counter{0};
        const unsigned long long seq = counter.fetch_add(1ULL, std::memory_order_relaxed);
        const ::testing::TestInfo* info = ::testing::UnitTest::GetInstance()->current_test_info();
        std::string label = "catbox_gtest";
        if (info != nullptr) {
            label += "_";
            label += info->test_suite_name();
            label += "_";
            label += info->name();
        }
        for (char& ch : label) {
            const bool ok =
                (ch >= 'a' && ch <= 'z') ||
                (ch >= 'A' && ch <= 'Z') ||
                (ch >= '0' && ch <= '9') ||
                ch == '_' || ch == '-';
            if (!ok) {
                ch = '_';
            }
        }
        temp_dir_ = std::filesystem::temp_directory_path() /
            (label + "_" + std::to_string(static_cast<long>(::getpid())) + "_" + std::to_string(seq));
        std::error_code ec;
        std::filesystem::remove_all(temp_dir_, ec);
        std::filesystem::create_directories(temp_dir_);
    }

    void TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(temp_dir_, ec);
    }

    const std::filesystem::path& temp_dir() const noexcept {
        return temp_dir_;
    }

    std::filesystem::path make_subdir(std::string_view name) const {
        const std::filesystem::path sub = temp_dir_ / name;
        std::filesystem::create_directories(sub);
        return sub;
    }

private:
    std::filesystem::path temp_dir_;
};

inline std::vector<std::string_view> to_string_views(const std::vector<std::string>& items) {
    std::vector<std::string_view> views;
    views.reserve(items.size());
    for (const std::string& item : items) {
        views.emplace_back(item);
    }
    return views;
}

template <typename Fn>
void expect_child_succeeds(Fn&& fn) {
    std::cout.flush();
    std::cerr.flush();
    const pid_t pid = ::fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        bool ok = false;
        try {
            ok = fn();
        } catch (...) {
            ok = false;
        }
        ::_exit(ok ? 0 : 1);
    }
    int status = 0;
    pid_t waited = -1;
    do {
        waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    ASSERT_EQ(waited, pid);
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

}
