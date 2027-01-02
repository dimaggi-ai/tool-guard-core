#ifndef _WIN32
#define _GNU_SOURCE
#include "os.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/attr.h>
#elif defined __linux__
#include <sys/prctl.h>
#endif
#ifndef SOCK_CLOEXEC
#include <pthread.h>
#endif

static volatile sig_atomic_t json_failure, watching;
void os_watch(void) { watching = true; }
static void stop(int sig) {
    if (watching) _exit(0);
    if (json_failure) {
        static const char msg[] = "{\"decision\":\"deny\",\"reason\":\"hook failed\"}\n";
        ssize_t n = write(1, msg, sizeof msg - 1);
        _exit(n == (ssize_t)sizeof msg - 1 ? 0 : 2);
    }
    static const char alarm[] = "hook timed out\n", crash[] = "hook failed\n";
    ssize_t n = sig == SIGALRM ? write(2, alarm, sizeof alarm - 1) : write(2, crash, sizeof crash - 1);
    (void)n;
    _exit(2);
}
void os_init(bool json) {
    json_failure = json;
#ifdef __linux__
    prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
#endif
    signal(SIGPIPE, SIG_IGN);
    signal(SIGXFSZ, SIG_IGN);
    struct sigaction action = {.sa_handler = stop};
    sigfillset(&action.sa_mask);
    const int signals[] = {SIGALRM, SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE, SIGTERM, SIGINT, SIGHUP};
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++)
        if (sigaction(signals[i], &action, NULL)) stop(SIGABRT);
}
void os_alarm(uint32_t ms) {
    struct itimerval t = {{0, 0}, {ms / 1000, (ms % 1000) * 1000}};
    if (setitimer(ITIMER_REAL, &t, NULL)) stop(SIGALRM);
}
uint64_t os_time(bool wall) {
    struct timespec ts;
    if (clock_gettime(wall ? CLOCK_REALTIME : CLOCK_MONOTONIC, &ts)) stop(SIGABRT);
    return (uint64_t)ts.tv_sec * 1000000000u + ts.tv_nsec;
}
static bool read_bytes(int fd, char *s, size_t cap, size_t *len) {
    *len = 0;
    while (*len < cap) {
        ssize_t n = read(fd, s + *len, cap - *len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n == 0;
        *len += (size_t)n;
    }
    return true;
}
bool os_input(char *s, size_t cap, size_t *n) { return read_bytes(0, s, cap, n); }
void *os_load(const char *path, size_t *len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return NULL;
    struct stat st;
    char *s = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= TG_MAX_FILE) {
        size_t n = (size_t)st.st_size;
        s = malloc(n + 1);
        if (s && (!read_bytes(fd, s, n + 1, len) || *len != n)) {
            free(s);
            s = NULL;
        }
    }
    close(fd);
    return s;
}
static bool write_bytes(int fd, const char *s, size_t n) {
    while (n) {
        ssize_t k = write(fd, s, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        s += k;
        n -= k;
    }
    return true;
}
bool os_output(bool err, const char *s, size_t n) { return write_bytes(err ? 2 : 1, s, n); }
static int create(const char *path) {
    int fd = open(path, O_CREAT | O_RDWR | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode) || ((st.st_mode & 077) && fchmod(fd, 0600)))) {
        close(fd);
        return -1;
    }
    return fd;
}
bool os_begin(journal *log, const char *path) {
    char name[PATH_MAX];
    size_t n = strlen(path);
    if (n + 6 > sizeof name) return false;
    memcpy(name, path, n);
    memcpy(name + n, ".lock", 6);
    int fd = create(name);
    if (fd < 0) return false;
    uint64_t deadline = os_time(false) + LOCK_WAIT;
    while (flock(fd, LOCK_EX | LOCK_NB)) {
        if ((errno != EWOULDBLOCK && errno != EINTR) || os_time(false) >= deadline) {
            close(fd);
            return false;
        }
        struct timespec delay = {0, 2000000};
        nanosleep(&delay, NULL);
    }
    log->lock = fd;
    log->file = create(path);
    if (log->file < 0) {
        close(fd);
        return false;
    }
    return true;
}
bool os_tail(journal log, char *data, size_t cap, size_t *len) {
    off_t end = lseek((int)log.file, 0, SEEK_END);
    if (end < 0) return false;
    size_t n = (uint64_t)end > cap ? cap : (size_t)end;
    if (n && pread((int)log.file, data, n, end - (off_t)n) != (ssize_t)n) return false;
    *len = n;
    return true;
}
static bool shorten(int fd, off_t size) {
    int bad;
    while ((bad = ftruncate(fd, size)) && errno == EINTR) {}
    return !bad;
}
bool os_append(journal log, str line) {
    int fd = (int)log.file;
    off_t end = lseek(fd, 0, SEEK_END);
    if (end < 0) return false;
    if (write_bytes(fd, (const char *)line.s, line.n) && !fsync(fd)) return true;
    shorten(fd, end); // half a record would stop the next writer
    return false;
}
bool os_cut(journal log, size_t n) {
    off_t end = lseek((int)log.file, 0, SEEK_END);
    return end >= (off_t)n && shorten((int)log.file, end - (off_t)n);
}
void os_end(journal log) {
    close((int)log.file);
    close((int)log.lock);
}
size_t os_cwd(void *user, char *out, size_t cap) {
    (void)user;
    return cap && getcwd(out, cap) ? strlen(out) : errno == ERANGE ? cap : 0;
}
// macOS finds a file by other names too: in another letter case or with other forms of accents, below
// "/System/Volumes/Data", "/.vol/VOLUME/NUMBER", "/.nofollow" and "/.resolve/NUMBER". The longest part that exists gets
// the name under which the system stores it.
static size_t stored(char *path, size_t len, size_t cap) {
#ifdef __APPLE__
    struct attrlist want = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FULLPATH};
    for (size_t n = len; n; n--) {
        if (path[n] && path[n] != '/') continue;
        struct { uint32_t size; attrreference_t at; char text[2 * PATH_MAX]; } got = {0};
        char next = path[n];
        path[n] = 0;
        bool found = !getattrlist(path, &want, &got, sizeof got - 1, FSOPT_NOFOLLOW);
        path[n] = next;
        if (!found) continue;
        const char *name = (char *)&got.at + got.at.attr_dataoffset;
        if (!strncmp(name, "/.nofollow/", 11)) name += 10;
        else if (!strncmp(name, "/.resolve/", 10) && strchr(name + 10, '/')) name = strchr(name + 10, '/');
        size_t m = strlen(name);
        if (m + len - n >= cap) break;
        memmove(path + m, path + n, len - n + 1);
        memcpy(path, name, m);
        return m + len - n;
    }
#endif
    (void)path, (void)cap;
    return len;
}
size_t os_resolve(void *user, const char *path, size_t len, char *out, size_t cap, unsigned *found) {
    (void)user;
    char name[4097], link[4097]; // the limit of the path conditions, the same on every system
    if (!len || *path != '/' || len >= sizeof name) return cap;
    memcpy(name, path, len);
    name[len] = 0;
    if (name[1] == '.') len = stored(name, len, sizeof name);
    unsigned hops = 0;
    for (size_t i = 1; i < len;) {
        if (name[i] == '/') { i++; continue; }
        size_t j = i;
        while (name[j] && name[j] != '/') j++;
        char sep = name[j];
        name[j] = 0;
        ssize_t n = readlink(name, link, sizeof link);
        name[j] = sep;
        if (n < 0 && errno != EINVAL) { // not there yet, or not to be opened by this user: the rest counts as written
            *found |= TG_PATH_MISSING;
            break;
        }
        if (n < 0) {
            i = j;
            continue;
        }
        if (++hops > 40) return 0;
        *found |= TG_PATH_LINK;
        if (*link == '/') i = 0;
        if (i + n + len - j >= sizeof name) return cap;
        memmove(name + i + n, name + j, len - j + 1);
        memcpy(name + i, link, (size_t)n);
        len = i + n + len - j;
    }
    if (len > 1 && name[len - 1] == '/' && readlink(name, link, sizeof link) < 0 && errno != EINVAL) *found |= TG_PATH_MISSING; // "file/"
    len = stored(name, len, sizeof name);
    if (len >= cap) return cap;
    memcpy(out, name, len + 1);
    return len;
}

static void child(int fd, pid_t parent, const char *path, const char *const *names) {
    signal(SIGXFSZ, SIG_DFL);
#ifdef __linux__
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(127);
#else
    (void)parent;
#endif
    setpgid(0, 0);
    int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (dup2(fd, 0) < 0 || dup2(fd, 1) < 0 || null < 0 || dup2(null, 2) < 0) _exit(127);
    if (fcntl(0, F_SETFD, 0) < 0 || fcntl(1, F_SETFD, 0) < 0 || fcntl(2, F_SETFD, 0) < 0) _exit(127);
    if (fd > 2) close(fd);
    if (null > 2) close(null);
    char *env[TG_MAX_ENV + 1] = {0};
    for (char **e = env; *names; names++) {
        extern char **environ;
        size_t n = strlen(*names);
        for (char **v = environ; *v; v++)
            if (!strncmp(*v, *names, n) && (*v)[n] == '=') { *e++ = *v; break; }
    }
    char *args[] = {(char *)path, NULL};
    execve(path, args, env);
    _exit(127);
}
bool os_exec(const char *path, const char *const *names, uint32_t ms, str req, buf *reply) {
    uint64_t deadline = os_time(false) + (uint64_t)ms * 1000000;
    int pair[2];
    pid_t parent = getpid();
#ifdef SOCK_CLOEXEC
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair)) return false;
    pid_t pid = fork();
#else
    static pthread_mutex_t fork_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&fork_lock);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) {
        pthread_mutex_unlock(&fork_lock);
        return false;
    }
    if (fcntl(pair[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(pair[1], F_SETFD, FD_CLOEXEC) < 0) {
        close(pair[0]);
        close(pair[1]);
        pthread_mutex_unlock(&fork_lock);
        return false;
    }
    pid_t pid = fork();
    if (pid != 0) pthread_mutex_unlock(&fork_lock);
#endif
    if (!pid) {
        close(pair[0]);
        child(pair[1], parent, path, names);
    }
    int fd = pair[0];
    close(pair[1]);
    if (pid < 0) {
        close(fd);
        return false;
    }
    setpgid(pid, pid);
    bool ok = false, done = false, eof = false;
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto end;
    for (;;) {
        uint64_t now = os_time(false);
        if (now >= deadline) break;
        if (!done) {
            int status;
            pid_t q = waitpid(pid, &status, WNOHANG);
            if (q < 0 && errno != EINTR) break;
            if (q == pid) {
                done = true;
                if (!WIFEXITED(status) || WEXITSTATUS(status)) break;
            }
        }
        if (eof && done) {
            ok = !req.n;
            break;
        }
        struct pollfd event = {eof ? -1 : fd, POLLIN | (req.n ? POLLOUT : 0), 0};
        uint64_t left = (deadline - now + 999999) / 1000000;
        int t = eof ? 1 : left > 1000 ? 1000 : (int)left;
        int rc = poll(&event, 1, t);
        if (rc < 0 && errno != EINTR) break;
        if (rc <= 0) continue;
        if (event.revents & POLLOUT) {
            ssize_t n = send(fd, req.s, req.n, MSG_NOSIGNAL);
            if (n > 0) {
                req.s += n;
                req.n -= (uint32_t)n;
                if (!req.n) shutdown(fd, SHUT_WR);
            } else if (errno != EINTR && errno != EAGAIN) break;
        }
        if (event.revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = read(fd, reply->s + reply->n, reply->cap - reply->n);
            if (n > 0) {
                reply->n += n;
                if (reply->n == reply->cap) break;
            } else if (!n) eof = true;
            else if (errno != EINTR && errno != EAGAIN) break;
        }
    }
end:
    close(fd);
    if (!done) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
    return ok;
}
#endif
