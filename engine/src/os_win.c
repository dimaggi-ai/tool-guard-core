#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <signal.h>
#include <stdlib.h>
#include <wchar.h>
#include "os.h"

#define WLEN 32768
static BOOL json_failure, watching;
static HANDLE alarm_handle;
void os_watch(void) { watching = TRUE; }
static void stop(int sig) {
    (void)sig;
    if (watching) ExitProcess(0);
    static const char deny[] = "{\"decision\":\"deny\",\"reason\":\"hook failed\"}\n";
    if (json_failure) ExitProcess(os_output(false, deny, sizeof deny - 1) ? 0 : 2);
    os_output(true, "hook failed\n", 12);
    ExitProcess(2);
}
static LONG WINAPI crash(EXCEPTION_POINTERS *e) {
    (void)e;
    stop(0);
    return EXCEPTION_EXECUTE_HANDLER;
}
static VOID CALLBACK timeout_hook(PVOID arg, BOOLEAN fired) {
    (void)arg;
    (void)fired;
    stop(0);
}
void os_init(bool json) {
    json_failure = json;
    SetUnhandledExceptionFilter(crash);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    const int signals[] = {SIGABRT, SIGSEGV, SIGILL, SIGFPE, SIGINT, SIGTERM};
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++) signal(signals[i], stop);
}
void os_alarm(uint32_t ms) {
    if (alarm_handle) DeleteTimerQueueTimer(NULL, alarm_handle, INVALID_HANDLE_VALUE);
    alarm_handle = NULL;
    if (ms && !CreateTimerQueueTimer(&alarm_handle, NULL, timeout_hook, NULL, ms, 0, WT_EXECUTEONLYONCE)) stop(0);
}
uint64_t os_time(bool wall) {
    if (wall) {
        FILETIME t;
        GetSystemTimeAsFileTime(&t);
        return ((((uint64_t)t.dwHighDateTime << 32) | t.dwLowDateTime) - 116444736000000000ULL) * 100;
    }
    LARGE_INTEGER q, f;
    QueryPerformanceCounter(&q);
    QueryPerformanceFrequency(&f);
    return q.QuadPart / f.QuadPart * 1000000000ULL + q.QuadPart % f.QuadPart * 1000000000ULL / f.QuadPart;
}
static bool wide(const char *s, WCHAR *out) {
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, WLEN) > 0;
}
static size_t utf8(const WCHAR *s, char *out, size_t cap) {
    if (!cap) return 0;
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s, -1, out, cap > INT_MAX ? INT_MAX : (int)cap, NULL, NULL);
    return n > 0 ? (size_t)n - 1 : cap;
}
static bool read_bytes(HANDLE h, char *s, size_t cap, size_t *n) {
    *n = 0;
    while (*n < cap) {
        DWORD got;
        if (!ReadFile(h, s + *n, (DWORD)(cap - *n), &got, NULL)) return GetLastError() == ERROR_BROKEN_PIPE;
        if (!got) break;
        *n += got;
    }
    return true;
}
static bool write_bytes(HANDLE h, const char *s, size_t n) {
    while (n) {
        DWORD k;
        if (!WriteFile(h, s, (DWORD)n, &k, NULL) || !k) return false;
        s += k;
        n -= k;
    }
    return true;
}
bool os_input(char *s, size_t cap, size_t *n) { return read_bytes(GetStdHandle(STD_INPUT_HANDLE), s, cap, n); }
bool os_output(bool err, const char *s, size_t n) {
    return write_bytes(GetStdHandle(err ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE), s, n);
}
void *os_load(const char *path, size_t *len) {
    WCHAR *name = malloc(WLEN * sizeof *name);
    if (!name || !wide(path, name)) return free(name), NULL;
    // The file can be replaced while a hook reads it.
    HANDLE h = CreateFileW(name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(name);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER size;
    char *s = NULL;
    if (GetFileType(h) == FILE_TYPE_DISK && GetFileSizeEx(h, &size) && size.QuadPart > 0 && size.QuadPart <= TG_MAX_FILE) {
        size_t n = (size_t)size.QuadPart;
        s = malloc(n + 1);
        if (s && (!read_bytes(h, s, n + 1, len) || *len != n)) {
            free(s);
            s = NULL;
        }
    }
    CloseHandle(h);
    return s;
}
// A link or a device in the place of the log is refused.
static HANDLE open_log(WCHAR *path) {
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    FILE_ATTRIBUTE_TAG_INFO info;
    if (h == INVALID_HANDLE_VALUE || (GetFileType(h) == FILE_TYPE_DISK &&
                                      GetFileInformationByHandleEx(h, FileAttributeTagInfo, &info, sizeof info) &&
                                      info.ReparseTag != IO_REPARSE_TAG_SYMLINK)) return h;
    CloseHandle(h);
    return INVALID_HANDLE_VALUE;
}
bool os_begin(journal *log, const char *path) {
    WCHAR *name = malloc(WLEN * sizeof *name);
    if (!name || !wide(path, name)) return free(name), false;
    size_t n = wcslen(name);
    if (n + 6 > WLEN) return free(name), false;
    wcscpy(name + n, L".lock");
    HANDLE lock = open_log(name);
    if (lock == INVALID_HANDLE_VALUE) return free(name), false;
    OVERLAPPED o = {0};
    uint64_t deadline = os_time(false) + LOCK_WAIT;
    while (!LockFileEx(lock, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &o)) {
        if (GetLastError() != ERROR_LOCK_VIOLATION || os_time(false) >= deadline) {
            free(name);
            CloseHandle(lock);
            return false;
        }
        Sleep(2);
    }
    name[n] = 0;
    HANDLE file = open_log(name);
    free(name);
    if (file == INVALID_HANDLE_VALUE) {
        CloseHandle(lock);
        return false;
    }
    log->file = (intptr_t)file;
    log->lock = (intptr_t)lock;
    return true;
}
bool os_tail(journal log, char *data, size_t cap, size_t *len) {
    HANDLE h = (HANDLE)log.file;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size)) return false;
    size_t n = (uint64_t)size.QuadPart > cap ? cap : (size_t)size.QuadPart;
    size.QuadPart -= (LONGLONG)n;
    return SetFilePointerEx(h, size, NULL, FILE_BEGIN) && read_bytes(h, data, n, len) && n == *len;
}
bool os_append(journal log, str line) {
    HANDLE h = (HANDLE)log.file;
    LARGE_INTEGER zero = {0}, end;
    if (!SetFilePointerEx(h, zero, &end, FILE_END)) return false;
    if (write_bytes(h, (const char *)line.s, line.n) && FlushFileBuffers(h)) return true;
    // Half a record would stop the next writer.
    if (SetFilePointerEx(h, end, NULL, FILE_BEGIN)) SetEndOfFile(h);
    return false;
}
bool os_cut(journal log, size_t n) {
    LARGE_INTEGER back = {.QuadPart = -(LONGLONG)n};
    return SetFilePointerEx((HANDLE)log.file, back, NULL, FILE_END) && SetEndOfFile((HANDLE)log.file);
}
void os_end(journal log) {
    OVERLAPPED o = {0};
    CloseHandle((HANDLE)log.file);
    UnlockFileEx((HANDLE)log.lock, 0, 1, 0, &o);
    CloseHandle((HANDLE)log.lock);
}
size_t os_cwd(void *user, char *out, size_t cap) {
    (void)user;
    WCHAR *name = malloc(WLEN * sizeof *name);
    if (!name) return cap;
    DWORD n = GetCurrentDirectoryW(WLEN, name);
    size_t size = n && n < WLEN ? utf8(name, out, cap) : n ? cap : 0;
    free(name);
    return size;
}
static size_t resolve(WCHAR *name, WCHAR *full, const char *path, char *out, size_t cap, unsigned *found) {
    if (!wide(path, name)) return cap;
    for (WCHAR *q = name; *q; q++)
        if (*q == '/') *q = '\\';
    size_t n = wcslen(name), k = n, hops = 0;
    for (;;) {
        WCHAR ch = name[k];
        name[k] = 0;
        HANDLE h = CreateFileW(name, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            name[k] = ch;
            bool device = GetFileType(h) != FILE_TYPE_DISK;
            DWORD m = device ? 0 : GetFinalPathNameByHandleW(h, full, WLEN, FILE_NAME_NORMALIZED);
            CloseHandle(h);
            if (device) return utf8(name, out, cap); // NUL is no file
            if (!m || m + n - k >= WLEN) return cap;
            wcscpy(full + m, name + k);
            WCHAR *start = full;
            if (!wcsncmp(start, L"\\\\?\\UNC\\", 8)) {
                start += 6;
                *start = '\\';
            } else if (!wcsncmp(start, L"\\\\?\\", 4)) start += 4;
            return utf8(start, out, cap);
        }
        // A link whose target is not there yet can still be opened itself.
        h = CreateFileW(name, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
        name[k] = ch;
        DWORD bytes = 0, tag = 0;
        if (h != INVALID_HANDLE_VALUE) {
            if (!DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, full, WLEN * sizeof *full, &bytes, NULL)) bytes = 0;
            CloseHandle(h);
            if (bytes >= 20) memcpy(&tag, full, sizeof tag);
        }
        bool junction = tag == IO_REPARSE_TAG_MOUNT_POINT;
        if (junction || tag == IO_REPARSE_TAG_SYMLINK) {
            unsigned names = junction ? 8 : 10;
            if (++hops > 40 || 2 * names + full[4] + full[5] > bytes || (full[4] | full[5]) & 1) return 0;
            WCHAR *target = full + names + full[4] / 2;
            size_t size = full[5] / 2, base = k;
            if (!junction && full[8] & 1) {
                while (base && name[base - 1] != '\\') base--;
            } else {
                if (size < 4 || wcsncmp(target, L"\\??\\", 4)) return 0;
                target[1] = '\\';
                base = 0;
            }
            if (base + size + n - k >= WLEN) return cap;
            memmove(name + base + size, name + k, (n - k + 1) * sizeof *name);
            memcpy(name + base, target, size * sizeof *name);
            k = n = base + size + n - k;
            continue;
        }
        // Not there yet, or not to be opened by this user: this part counts as written.
        *found |= TG_PATH_MISSING;
        if (k <= 3) return utf8(name, out, cap);
        while (k > 3 && name[k - 1] != '\\') k--;
        if (k > 3) k--;
    }
}
size_t os_resolve(void *user, const char *path, size_t len, char *out, size_t cap, unsigned *found) {
    (void)user;
    (void)len;
    WCHAR *name = malloc(2 * WLEN * sizeof *name);
    size_t size = name ? resolve(name, name + WLEN, path, out, cap, found) : cap;
    free(name);
    return size;
}
typedef struct {
    HANDLE pipe;
    str data;
} writer;
static DWORD WINAPI send_request(void *arg) {
    writer *w = arg;
    bool ok = write_bytes(w->pipe, (const char *)w->data.s, w->data.n);
    CloseHandle(w->pipe);
    return ok ? 0 : 1;
}
static void release(HANDLE h) {
    if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
bool os_exec(const char *path, const char *const *names, uint32_t ms, str request, buf *reply) {
    WCHAR *name = malloc(4 * WLEN * sizeof *name);
    if (!name) return false;
    WCHAR *env = name + WLEN, *cmd = env + WLEN, *key = cmd + WLEN;
    if (!wide(path, name) || wcslen(name) + 3 > WLEN) return free(name), false;
    swprintf(cmd, WLEN, L"\"%ls\"", name);
    size_t n = 0;
    for (; *names; names++) {
        size_t k = wide(*names, key) ? wcslen(key) : WLEN;
        if (n + k + 3 >= WLEN) return free(name), false;
        wcscpy(env + n, key);
        env[n + k] = '=';
        DWORD got = GetEnvironmentVariableW(key, env + n + k + 1, (DWORD)(WLEN - n - k - 2));
        if (got >= WLEN - n - k - 2) return free(name), false;
        if (got) n += k + 2 + got;
    }
    env[n] = 0;
    if (!n) env[1] = 0;
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE in = NULL, out = NULL, rd = NULL, wr = NULL, thread = NULL, job = CreateJobObjectW(NULL, NULL);
    STARTUPINFOW si = {0};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    PROCESS_INFORMATION pi = {0};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = {0};
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    bool ok = false;
    uint64_t deadline = os_time(false) + (uint64_t)ms * 1000000;
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof info) ||
        !CreatePipe(&in, &wr, &sa, 0) || !CreatePipe(&rd, &out, &sa, 0) ||
        !SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0) || !SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0))
        goto end;
    si.hStdInput = in;
    si.hStdOutput = out;
    si.hStdError = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    if (!CreateProcessW(name, cmd, NULL, NULL, TRUE, CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | CREATE_SUSPENDED, env,
                        NULL, &si, &pi))
        goto end;
    release(in);
    in = NULL;
    release(out);
    out = NULL;
    if (!AssignProcessToJobObject(job, pi.hProcess) || ResumeThread(pi.hThread) == (DWORD)-1) goto end;
    writer w = {wr, request};
    thread = CreateThread(NULL, 0, send_request, &w, 0, NULL);
    if (!thread) goto end;
    wr = NULL;
    while (os_time(false) < deadline) {
        DWORD avail = 0, got = 0, status = 0;
        if (!PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && GetLastError() != ERROR_BROKEN_PIPE) break;
        if (avail) {
            if (avail >= reply->cap - reply->n || !ReadFile(rd, reply->s + reply->n, avail, &got, NULL)) break;
            reply->n += got;
        } else if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
            if (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail) continue;
            ok = GetExitCodeProcess(pi.hProcess, &status) && !status;
            break;
        } else Sleep(1);
    }
end:
    free(name);
    if (pi.hProcess && !ok) TerminateProcess(pi.hProcess, 1);
    release(job);
    release(in);
    release(out);
    release(wr);
    release(rd);
    release(si.hStdError);
    if (thread) {
        DWORD status;
        WaitForSingleObject(thread, INFINITE);
        ok = ok && GetExitCodeThread(thread, &status) && !status;
    }
    release(thread);
    release(pi.hThread);
    release(pi.hProcess);
    return ok;
}
#endif
