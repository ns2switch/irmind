/* Linux release benchmark only: delay successful durability calls. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>

static pthread_once_t resolve_once = PTHREAD_ONCE_INIT;
static int (*real_fsync)(int);
static int (*real_fdatasync)(int);
static _Atomic unsigned long fsync_calls;
static _Atomic unsigned long fdatasync_calls;

static void resolve_sync(void) {
    real_fsync = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    real_fdatasync = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
}

static int sync_with_delay(int fd, int (*sync_call)(int), _Atomic unsigned long *calls) {
    if (!sync_call) { errno = ENOSYS; return -1; }
    int result = sync_call(fd);
    if (result == 0) {
        int original_errno = errno;
        struct timespec delay = { .tv_sec = 0, .tv_nsec = 2000000 };
        atomic_fetch_add_explicit(calls, 1, memory_order_relaxed);
        while (nanosleep(&delay, &delay) == -1 && errno == EINTR) {}
        errno = original_errno;
    }
    return result;
}

int fsync(int fd) {
    pthread_once(&resolve_once, resolve_sync);
    return sync_with_delay(fd, real_fsync, &fsync_calls);
}

int fdatasync(int fd) {
    pthread_once(&resolve_once, resolve_sync);
    return sync_with_delay(fd, real_fdatasync, &fdatasync_calls);
}

__attribute__((destructor)) static void report_counts(void) {
    fprintf(stderr, "SLOW_SYNC delay_ms=2 fsync=%lu fdatasync=%lu\n", atomic_load(&fsync_calls), atomic_load(&fdatasync_calls));
}
