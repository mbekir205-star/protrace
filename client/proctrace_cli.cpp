// proctrace_cli.cpp - quick console viewer for \\.\ProcTrace0
// cl /std:c++20 /W4 /EHsc client\proctrace_cli.cpp
// usually run w/ --no-threads unless u wanna drown in output

#include "../shared/proctrace_shared.h"
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

static std::atomic<bool> g_stop = false;

struct ScopedHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit ScopedHandle(HANDLE handle) : h(handle) {}
    ~ScopedHandle() {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    bool ok() const { return h && h != INVALID_HANDLE_VALUE; }
};

static BOOL WINAPI on_ctrl(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        g_stop.store(true, std::memory_order_relaxed);
        return TRUE;
    }
    return FALSE;
}

static void fmt_time(const LARGE_INTEGER& ts, char* out, size_t sz) {
    FILETIME utc{}, loc{};
    SYSTEMTIME st{};
    utc.dwLowDateTime = (DWORD)ts.LowPart;
    utc.dwHighDateTime = (DWORD)ts.HighPart;

    if (FileTimeToLocalFileTime(&utc, &loc) && FileTimeToSystemTime(&loc, &st)) {
        std::snprintf(out, sz, "%02u:%02u:%02u.%03u", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    } else {
        std::snprintf(out, sz, "??:??:??.???");
    }
}

static void dump_event(PROCTRACE_EVENT& ev) {
    char t[24]{};
    fmt_time(ev.Timestamp, t, sizeof(t));
    ev.ImagePath[PT_MAX_PATH_CHARS - 1] = L'\0'; // just in case
    const char* tr = (ev.Flags & PT_FLAG_NAME_TRUNCATED) ? " [trunc]" : "";

    switch (ev.EventType) {
    case PT_EVENT_PROCESS_CREATE:
        std::printf("[%s] #%-6llu PROC+  pid=%-6lu ppid=%-6lu %ls%s\n",
            t, (unsigned long long)ev.SequenceId, ev.ProcessId, ev.ParentOrThreadId,
            ev.ImagePath[0] ? ev.ImagePath : L"?", tr);
        break;
    case PT_EVENT_PROCESS_EXIT:
        std::printf("[%s] #%-6llu PROC-  pid=%-6lu exit=0x%08lX\n",
            t, (unsigned long long)ev.SequenceId, ev.ProcessId, ev.ExitStatus);
        break;
    case PT_EVENT_THREAD_CREATE:
        std::printf("[%s] #%-6llu THRD+  pid=%-6lu tid=%-6lu\n",
            t, (unsigned long long)ev.SequenceId, ev.ProcessId, ev.ParentOrThreadId);
        break;
    case PT_EVENT_THREAD_EXIT:
        std::printf("[%s] #%-6llu THRD-  pid=%-6lu tid=%-6lu\n",
            t, (unsigned long long)ev.SequenceId, ev.ProcessId, ev.ParentOrThreadId);
        break;
    case PT_EVENT_IMAGE_LOAD:
        std::printf("[%s] #%-6llu IMG    [%s] pid=%-6lu base=0x%016llX size=0x%llX %ls%s\n",
            t, (unsigned long long)ev.SequenceId,
            (ev.Flags & PT_FLAG_KERNEL_IMAGE) ? "KRNL" : "USER",
            ev.ProcessId, (unsigned long long)ev.ImageBase, (unsigned long long)ev.ImageSize,
            ev.ImagePath[0] ? ev.ImagePath : L"<unnamed>", tr);
        break;
    default:
        std::printf("[%s] #%-6llu UNK(%lu) pid=%lu\n",
            t, (unsigned long long)ev.SequenceId, ev.EventType, ev.ProcessId);
        break;
    }
}

static bool get_stats(HANDLE dev, PROCTRACE_STATS& s) {
    DWORD ret = 0;
    return DeviceIoControl(dev, IOCTL_PROCTRACE_QUERY_STATS, nullptr, 0, &s, sizeof(s), &ret, nullptr) != 0;
}

static void dump_stats(const PROCTRACE_STATS& s) {
    std::printf(
        "\nstats:\n"
        "  captured  %llu (dropped %llu)\n"
        "  procs     +%llu / -%llu\n"
        "  threads   +%llu / -%llu\n"
        "  images    %llu\n"
        "  queue     %lu/%lu (peak %lu)\n"
        "  filter    0x%02lX\n",
        (unsigned long long)s.TotalCaptured, (unsigned long long)s.EventsDropped,
        (unsigned long long)s.ProcessCreates, (unsigned long long)s.ProcessExits,
        (unsigned long long)s.ThreadCreates, (unsigned long long)s.ThreadExits,
        (unsigned long long)s.ImageLoads,
        s.CurrentQueueDepth, s.RingCapacity, s.PeakQueueDepth, s.ActiveFilter);
}

static void usage() {
    std::puts(
        "proctrace_cli [--procs-only] [--no-threads] [--no-user-img]\n"
        "              [--no-kernel-img] [--clear] [--stats-only]");
}

int main(int argc, char** argv) {
    ULONG flt = PT_FILTER_ALL;
    bool clear = false;
    bool statsOnly = false;

    for (int i = 1; i < argc; i++) {
        if (!std::strcmp(argv[i], "--procs-only")) flt = PT_FILTER_PROCESS_CREATE | PT_FILTER_PROCESS_EXIT;
        else if (!std::strcmp(argv[i], "--no-threads")) flt &= ~(PT_FILTER_THREAD_CREATE | PT_FILTER_THREAD_EXIT);
        else if (!std::strcmp(argv[i], "--no-user-img")) flt &= ~PT_FILTER_USER_IMAGE;
        else if (!std::strcmp(argv[i], "--no-kernel-img")) flt &= ~PT_FILTER_KERNEL_IMAGE;
        else if (!std::strcmp(argv[i], "--clear")) clear = true;
        else if (!std::strcmp(argv[i], "--stats-only")) statsOnly = true;
        else if (!std::strcmp(argv[i], "--help") || !std::strcmp(argv[i], "-h")) { usage(); return 0; }
        else { std::fprintf(stderr, "bad arg: %s\n", argv[i]); usage(); return 1; }
    }

    ScopedHandle dev(CreateFileW(PT_USER_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr));
    if (!dev.ok()) {
        std::fprintf(stderr, "CreateFile failed (%lu) - driver loaded + admin?\n", GetLastError());
        return 1;
    }

    if (statsOnly) {
        PROCTRACE_STATS s{};
        if (!get_stats(dev.h, s)) {
            std::fprintf(stderr, "QUERY_STATS failed (%lu)\n", GetLastError());
            return 1;
        }
        dump_stats(s);
        return 0;
    }

    DWORD ret = 0;
    if (!DeviceIoControl(dev.h, IOCTL_PROCTRACE_SET_FILTER, &flt, sizeof(flt), nullptr, 0, &ret, nullptr)) {
        std::fprintf(stderr, "SET_FILTER failed (%lu)\n", GetLastError());
        return 1;
    }
    if (clear && !DeviceIoControl(dev.h, IOCTL_PROCTRACE_CLEAR_RING, nullptr, 0, nullptr, 0, &ret, nullptr)) {
        std::fprintf(stderr, "CLEAR_RING failed (%lu)\n", GetLastError());
        return 1;
    }

    SetConsoleCtrlHandler(on_ctrl, TRUE);
    std::printf("attached to %ls (flt=0x%02lX)\n", PT_USER_DEVICE_NAME, flt);

    const size_t batch = 64;
    const size_t hdr = FIELD_OFFSET(PROCTRACE_DRAIN_RESPONSE, Events);
    std::vector<uint8_t> buf(hdr + batch * sizeof(PROCTRACE_EVENT));

    while (!g_stop.load(std::memory_order_relaxed)) {
        PROCTRACE_WAIT_REQ req{ 1000 };
        PROCTRACE_WAIT_RESP wr{};
        if (!DeviceIoControl(dev.h, IOCTL_PROCTRACE_WAIT_EVENTS, &req, sizeof(req), &wr, sizeof(wr), &ret, nullptr)) {
            std::fprintf(stderr, "wait err %lu\n", GetLastError());
            break;
        }
        if (wr.Reason == PT_WAIT_SHUTTING_DOWN) {
            std::puts("driver unloading");
            break;
        }
        if (wr.Reason == PT_WAIT_TIMED_OUT && wr.QueuedEvents == 0)
            continue;

        // loop til batch isnt full so bursts dont back up
        while (!g_stop.load(std::memory_order_relaxed)) {
            if (!DeviceIoControl(dev.h, IOCTL_PROCTRACE_DRAIN_EVENTS, nullptr, 0, buf.data(), (DWORD)buf.size(), &ret, nullptr)) {
                std::fprintf(stderr, "drain err %lu\n", GetLastError());
                g_stop.store(true, std::memory_order_relaxed);
                break;
            }
            if (ret < hdr) break;

            auto* resp = reinterpret_cast<PROCTRACE_DRAIN_RESPONSE*>(buf.data());
            if (resp->DroppedSinceLastDrain)
                std::printf("[warn] dropped %lu events\n", resp->DroppedSinceLastDrain);

            for (ULONG i = 0; i < resp->EventCount; i++)
                dump_event(resp->Events[i]);

            if (resp->EventCount < batch) break;
        }
    }

    PROCTRACE_STATS s{};
    if (get_stats(dev.h, s))
        dump_stats(s);
    return 0;
}
