#pragma once

namespace catbox {

class SyncPipe {
public:
    SyncPipe();
    ~SyncPipe();

    SyncPipe(const SyncPipe&) = delete;
    SyncPipe& operator=(const SyncPipe&) = delete;
    SyncPipe(SyncPipe&& other) noexcept;
    SyncPipe& operator=(SyncPipe&& other) noexcept;

    void wait_proceed();
    void notify_proceed();
    void close_read() noexcept;
    void close_write() noexcept;

    int read_fd() const noexcept {
        return fds_[0];
    }

    int write_fd() const noexcept {
        return fds_[1];
    }

private:
    int fds_[2]{-1, -1};
};

}
