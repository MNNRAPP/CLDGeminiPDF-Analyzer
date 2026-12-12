#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Records path arguments of the libc calls the JDK uses to stat and open
 * files (libjava and libnio on this runtime import stat64, lstat64, open64,
 * and __open64_2). The test uses the log to see whether a rejected URI was
 * still touched. Logging goes through SYS_write so the logger does not
 * recurse into the hooks.
 */

static int logfd = -1;
static __thread int busy = 0;

static int (*real_stat64)(const char *, struct stat64 *);
static int (*real_lstat64)(const char *, struct stat64 *);
static int (*real_open64)(const char *, int, ...);
static int (*real_openat64)(int, const char *, int, ...);
static int (*real_access)(const char *, int);
static int (*real_open64_2)(const char *, int);
static int (*real_openat64_2)(int, const char *, int);

static void note(const char *op, const char *path) {
    if (logfd < 0 || path == NULL || busy) {
        return;
    }
    busy = 1;
    char buf[8192];
    int n = snprintf(buf, sizeof buf, "%s %s\n", op, path);
    if (n > 0) {
        if (n >= (int)sizeof buf) {
            n = (int)sizeof buf - 1;
        }
        syscall(SYS_write, logfd, buf, (size_t)n);
    }
    busy = 0;
}

__attribute__((constructor)) static void init_fs_access_log(void) {
    const char *path = getenv("FILE_URI_ACCESS_LOG");
    if (path != NULL) {
        logfd = (int)syscall(SYS_openat, AT_FDCWD, path,
                             O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    real_stat64 = dlsym(RTLD_NEXT, "stat64");
    real_lstat64 = dlsym(RTLD_NEXT, "lstat64");
    real_open64 = dlsym(RTLD_NEXT, "open64");
    real_openat64 = dlsym(RTLD_NEXT, "openat64");
    real_access = dlsym(RTLD_NEXT, "access");
    real_open64_2 = dlsym(RTLD_NEXT, "__open64_2");
    real_openat64_2 = dlsym(RTLD_NEXT, "__openat64_2");
}

int stat64(const char *pathname, struct stat64 *buf) {
    note("stat", pathname);
    return real_stat64(pathname, buf);
}

int lstat64(const char *pathname, struct stat64 *buf) {
    note("lstat", pathname);
    return real_lstat64(pathname, buf);
}

int open64(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    note("open", pathname);
    if (flags & O_CREAT) {
        return real_open64(pathname, flags, mode);
    }
    return real_open64(pathname, flags);
}

int open(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (flags & O_CREAT) {
        return open64(pathname, flags, mode);
    }
    return open64(pathname, flags);
}

int openat64(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    note("openat", pathname);
    if (flags & O_CREAT) {
        return real_openat64(dirfd, pathname, flags, mode);
    }
    return real_openat64(dirfd, pathname, flags);
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (flags & O_CREAT) {
        return openat64(dirfd, pathname, flags, mode);
    }
    return openat64(dirfd, pathname, flags);
}

int __open64_2(const char *pathname, int flags) {
    note("open", pathname);
    return real_open64_2(pathname, flags);
}

int __open_2(const char *pathname, int flags) {
    return __open64_2(pathname, flags);
}

int __openat64_2(int dirfd, const char *pathname, int flags) {
    note("openat", pathname);
    return real_openat64_2(dirfd, pathname, flags);
}

int access(const char *pathname, int mode) {
    note("access", pathname);
    return real_access(pathname, mode);
}
