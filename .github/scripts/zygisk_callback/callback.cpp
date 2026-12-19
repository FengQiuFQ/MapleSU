#include <sys/types.h>
#include <sys/stat.h>
#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "zygisk.hpp"

#ifndef CALLBACK_SOURCE_COMMIT
#error CALLBACK_SOURCE_COMMIT must identify the immutable cloud source
#endif

namespace {
constexpr char target[] = "dev.maplesu.acceptance.su.arm64";
constexpr char directory[] = "/data/user/0/dev.maplesu.acceptance.su.arm64/files";
constexpr uid_t target_uid = 10553;

void record_callback() {
    if (getuid() != target_uid) {
        __android_log_print(ANDROID_LOG_ERROR, "MapleNextProbe",
                            "[DEBUG-next-callback-r1] unexpected_uid=%u", getuid());
        return;
    }
    struct timespec stamp = {};
    if (clock_gettime(CLOCK_BOOTTIME, &stamp)) return;
    unsigned long long nanos = static_cast<unsigned long long>(stamp.tv_sec) * 1000000000ULL
                             + static_cast<unsigned long long>(stamp.tv_nsec);
    if (mkdir(directory, 0700) && errno != EEXIST) return;
    char path[256];
    int length = snprintf(path, sizeof(path), "%s/next-callback-r1-%d-%llu.json",
                          directory, getpid(), nanos);
    if (length < 0 || static_cast<size_t>(length) >= sizeof(path)) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        __android_log_print(ANDROID_LOG_ERROR, "MapleNextProbe",
                            "[DEBUG-next-callback-r1] open_errno=%d", errno);
        return;
    }
    char data[512];
    length = snprintf(data, sizeof(data),
        "{\"fixture\":\"maplesu-next-callback-r1\",\"phase\":\"postAppSpecialize\","
        "\"package\":\"%s\",\"uid\":%u,\"gid\":%u,\"pid\":%d,"
        "\"boottimeNs\":%llu,\"api\":%d,\"sourceCommit\":\"%s\"}\n",
        target, getuid(), getgid(), getpid(), nanos, ZYGISK_API_VERSION, CALLBACK_SOURCE_COMMIT);
    errno = 0;
    ssize_t written = length > 0 && static_cast<size_t>(length) < sizeof(data)
                    ? write(fd, data, static_cast<size_t>(length)) : -1;
    int write_error = errno;
    errno = 0;
    int synced = fsync(fd);
    int sync_error = errno;
    errno = 0;
    int closed = close(fd);
    int close_error = errno;
    __android_log_print(ANDROID_LOG_INFO, "MapleNextProbe",
        "[DEBUG-next-callback-r1] pid=%d uid=%u written=%zd expected=%d write_errno=%d "
        "fsync=%d fsync_errno=%d close=%d close_errno=%d source=%s",
        getpid(), getuid(), written, length, write_error, synced, sync_error,
        closed, close_error, CALLBACK_SOURCE_COMMIT);
}

class CallbackProbe final : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override { api_ = api; env_ = env; }
    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        target_ = false;
        if (args->uid != static_cast<jint>(target_uid) || env_->ExceptionCheck()) return;
        const char *name = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (!name) return;
        target_ = !strcmp(name, target);
        env_->ReleaseStringUTFChars(args->nice_name, name);
    }
    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (target_) record_callback();
    }
    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool target_ = false;
};
}

REGISTER_ZYGISK_MODULE(CallbackProbe)
