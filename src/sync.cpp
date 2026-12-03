#include "sync.hpp"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace catbox {

SyncPipe::SyncPipe() {
    if (::pipe2(fds_, O_CLOEXEC) < 0) {
        throw std::runtime_error(
            "pipe2(O_CLOEXEC): " + std::string(std::strerror(errno))
        );
    }
}

SyncPipe::~SyncPipe() {
    close_read();
    close_write();
}

SyncPipe::SyncPipe(SyncPipe&& other) noexcept {
    fds_[0] = other.fds_[0];
    fds_[1] = other.fds_[1];
    other.fds_[0] = -1;
    other.fds_[1] = -1;
}

SyncPipe& SyncPipe::operator=(SyncPipe&& other) noexcept {
    if (this != &other) {
        close_read();
        close_write();
        fds_[0] = other.fds_[0];
        fds_[1] = other.fds_[1];
        other.fds_[0] = -1;
        other.fds_[1] = -1;
    }
    return *this;
}

void SyncPipe::wait_proceed() {
    char buf = 0;
    while (true) {
        const ssize_t bytes = ::read(fds_[0], &buf, sizeof(buf));
        if (bytes > 0) {
            return;
        }
        if (bytes == 0) {
            throw std::runtime_error(
                "преждевременное закрытие канала синхронизации IPC (получен EOF до байта разблокировки)"
            );
        }
        if (errno == EINTR) {
            continue;
        }
        throw std::runtime_error(
            "read() из канала синхронизации IPC: " + std::string(std::strerror(errno))
        );
    }
}

void SyncPipe::notify_proceed() {
    const char buf = 'G';
    while (true) {
        const ssize_t bytes = ::write(fds_[1], &buf, sizeof(buf));
        if (bytes == 1) {
            return;
        }
        if (bytes < 0 && errno == EINTR) {
            continue;
        }
        if (bytes < 0) {
            throw std::runtime_error(
                "write() в канал синхронизации IPC: " + std::string(std::strerror(errno))
            );
        }
        throw std::runtime_error("неполная запись байта синхронизации в канал IPC");
    }
}

void SyncPipe::close_read() noexcept {
    if (fds_[0] != -1) {
        ::close(fds_[0]);
        fds_[0] = -1;
    }
}

void SyncPipe::close_write() noexcept {
    if (fds_[1] != -1) {
        ::close(fds_[1]);
        fds_[1] = -1;
    }
}

}
