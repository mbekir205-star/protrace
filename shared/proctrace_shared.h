// proctrace_shared.h - shared kernel/user ABI, dont reorder structs without rebuilding both
#pragma once

#ifdef _KERNEL_MODE
#ifndef _NTIFS_
#include <ntifs.h>
#endif
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#endif

#define PT_POOL_TAG 'crTP'
#define PT_DEVICE_NAME L"\\Device\\ProcTrace0"
#define PT_SYMLINK_NAME L"\\DosDevices\\ProcTrace0"
#define PT_USER_DEVICE_NAME L"\\\\.\\ProcTrace0"

#define PT_RING_CAPACITY 512u // power of 2 so wrap stays a mask
#define PT_MAX_PATH_CHARS 260u // might bump later if long paths get annoying
#define PT_MAX_WAIT_MS 5000u
#define FILE_DEVICE_PROCTRACE 0x00008420u

C_ASSERT((PT_RING_CAPACITY & (PT_RING_CAPACITY - 1u)) == 0u);

#define IOCTL_PROCTRACE_DRAIN_EVENTS CTL_CODE(FILE_DEVICE_PROCTRACE, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_PROCTRACE_QUERY_STATS  CTL_CODE(FILE_DEVICE_PROCTRACE, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_PROCTRACE_WAIT_EVENTS  CTL_CODE(FILE_DEVICE_PROCTRACE, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_PROCTRACE_SET_FILTER   CTL_CODE(FILE_DEVICE_PROCTRACE, 0x804, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_PROCTRACE_CLEAR_RING   CTL_CODE(FILE_DEVICE_PROCTRACE, 0x805, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define PT_EVENT_PROCESS_CREATE 1u
#define PT_EVENT_PROCESS_EXIT 2u
#define PT_EVENT_THREAD_CREATE 3u
#define PT_EVENT_THREAD_EXIT 4u
#define PT_EVENT_IMAGE_LOAD 5u

#define PT_FLAG_KERNEL_IMAGE 0x01u
#define PT_FLAG_NAME_TRUNCATED 0x02u
#define PT_FLAG_EXIT_STATUS_VALID 0x04u

#define PT_FILTER_PROCESS_CREATE 0x01u
#define PT_FILTER_PROCESS_EXIT 0x02u
#define PT_FILTER_THREAD_CREATE 0x04u
#define PT_FILTER_THREAD_EXIT 0x08u
#define PT_FILTER_USER_IMAGE 0x10u
#define PT_FILTER_KERNEL_IMAGE 0x20u
#define PT_FILTER_ALL 0x3Fu

#define PT_WAIT_SIGNALED 1u
#define PT_WAIT_TIMED_OUT 2u
#define PT_WAIT_SHUTTING_DOWN 3u

typedef struct _PROCTRACE_EVENT {
    ULONGLONG SequenceId;
    LARGE_INTEGER Timestamp;
    ULONG EventType;
    ULONG Flags;
    ULONG ProcessId;
    ULONG ParentOrThreadId;
    ULONG ExitStatus;
    ULONG Reserved; // keeping aligned for x64
    ULONGLONG ImageBase;
    ULONGLONG ImageSize;
    WCHAR ImagePath[PT_MAX_PATH_CHARS];
} PROCTRACE_EVENT, *PPROCTRACE_EVENT;

C_ASSERT(sizeof(PROCTRACE_EVENT) == 576u);

typedef struct _PROCTRACE_DRAIN_RESPONSE {
    ULONG EventCount;
    ULONG DroppedSinceLastDrain;
    PROCTRACE_EVENT Events[1];
} PROCTRACE_DRAIN_RESPONSE, *PPROCTRACE_DRAIN_RESPONSE;

typedef struct _PROCTRACE_STATS {
    ULONGLONG TotalCaptured;
    ULONGLONG EventsDropped;
    ULONGLONG ProcessCreates;
    ULONGLONG ProcessExits;
    ULONGLONG ThreadCreates;
    ULONGLONG ThreadExits;
    ULONGLONG ImageLoads;
    ULONG CurrentQueueDepth;
    ULONG PeakQueueDepth;
    ULONG RingCapacity;
    ULONG ActiveFilter;
} PROCTRACE_STATS, *PPROCTRACE_STATS;

typedef struct _PROCTRACE_WAIT_REQ {
    ULONG TimeoutMs;
} PROCTRACE_WAIT_REQ, *PPROCTRACE_WAIT_REQ;

typedef struct _PROCTRACE_WAIT_RESP {
    ULONG QueuedEvents;
    ULONG Reason;
} PROCTRACE_WAIT_RESP, *PPROCTRACE_WAIT_RESP;
