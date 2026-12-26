// proctrace.c - win kernel telemetry driver
// hooks proc/thread create+exit and dll/sys loads -> nonpaged ring buf -> \\.\ProcTrace0
//
// build: wdk + wdmsec.lib, add /INTEGRITYCHECK or ProcessNotifyEx fails w/ ACCESS_DENIED
// vm only w/ testsigning on

#include <ntifs.h>
#include <wdmsec.h>
#include "../shared/proctrace_shared.h"

// todo: add cmdline capture eventually (probably needs a bigger struct or separate pool alloc)

typedef struct _PT_DEV_EXT {
    PDEVICE_OBJECT devObj;
    KSPIN_LOCK lock;
    PPROCTRACE_EVENT ring;
    ULONG cap;
    ULONG head;
    ULONG tail;
    ULONG count;
    ULONG droppedPending;
    ULONGLONG seq;
    PROCTRACE_STATS stats;
    volatile LONG filter;
    volatile LONG stopping;
    EX_RUNDOWN_REF cbRundown; // stops unload from pulling the rug out mid-callback
    KEVENT dataEv;
    KEVENT stopEv;
    BOOLEAN procCb;
    BOOLEAN threadCb;
    BOOLEAN imgCb;
    BOOLEAN symOk;
} PT_DEV_EXT, *PPT_DEV_EXT;

static const GUID g_clsGuid = {
    0x8f4d2c1e, 0x3b7a, 0x4e91,
    { 0x9a, 0x22, 0x5c, 0x71, 0x0d, 0x48, 0xe2, 0x19 }
};

static PDEVICE_OBJECT g_dev = NULL;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD PtUnload;

static NTSTATUS PtCreate(PDEVICE_OBJECT dev, PIRP irp);
static NTSTATUS PtClose(PDEVICE_OBJECT dev, PIRP irp);
static NTSTATUS PtCleanup(PDEVICE_OBJECT dev, PIRP irp);
static NTSTATUS PtRead(PDEVICE_OBJECT dev, PIRP irp);
static NTSTATUS PtIoctl(PDEVICE_OBJECT dev, PIRP irp);

static BOOLEAN copy_uni(PWCHAR dst, SIZE_T maxChars, PCUNICODE_STRING src) {
    BOOLEAN trunc = FALSE;
    SIZE_T n;

    dst[0] = L'\0';
    if (!src || !src->Buffer || src->Length == 0 || maxChars == 0)
        return FALSE;

    n = src->Length / sizeof(WCHAR);
    if (n >= maxChars) {
        n = maxChars - 1;
        trunc = TRUE;
    }

    if (n > 0)
        RtlCopyMemory(dst, src->Buffer, n * sizeof(WCHAR));
    dst[n] = L'\0';
    return trunc;
}

static __forceinline ULONG get_filter(PPT_DEV_EXT ext) {
    return (ULONG)InterlockedCompareExchange(&ext->filter, 0, 0);
}

// overwrites oldest slot if consumer falls behind
static VOID ring_push(PPT_DEV_EXT ext, PPROCTRACE_EVENT ev) {
    KIRQL irql;
    ULONG mask;

    KeAcquireSpinLock(&ext->lock, &irql);
    mask = ext->cap - 1u;
    ev->SequenceId = ++ext->seq;

    if (ext->count == ext->cap) {
        ext->tail = (ext->tail + 1u) & mask;
        ext->count--;
        ext->stats.EventsDropped++;
        ext->droppedPending++;
    }

    ext->ring[ext->head] = *ev;
    ext->head = (ext->head + 1u) & mask;
    ext->count++;

    ext->stats.TotalCaptured++;
    if (ext->count > ext->stats.PeakQueueDepth)
        ext->stats.PeakQueueDepth = ext->count;

    switch (ev->EventType) {
    case PT_EVENT_PROCESS_CREATE: ext->stats.ProcessCreates++; break;
    case PT_EVENT_PROCESS_EXIT:   ext->stats.ProcessExits++; break;
    case PT_EVENT_THREAD_CREATE:  ext->stats.ThreadCreates++; break;
    case PT_EVENT_THREAD_EXIT:    ext->stats.ThreadExits++; break;
    case PT_EVENT_IMAGE_LOAD:     ext->stats.ImageLoads++; break;
    default: break;
    }

    KeSetEvent(&ext->dataEv, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&ext->lock, irql);
}

// out needs to be nonpaged (SystemBuffer w/ DO_BUFFERED_IO is fine)
static VOID ring_drain(PPT_DEV_EXT ext, PPROCTRACE_EVENT out, ULONG maxN, PULONG outN, PULONG outDrop) {
    KIRQL irql;
    ULONG mask, take, i;

    KeAcquireSpinLock(&ext->lock, &irql);
    mask = ext->cap - 1u;
    take = (maxN < ext->count) ? maxN : ext->count;

    for (i = 0; i < take; i++) {
        out[i] = ext->ring[ext->tail];
        ext->tail = (ext->tail + 1u) & mask;
        ext->count--;
    }

    if (outDrop) *outDrop = ext->droppedPending;
    ext->droppedPending = 0;

    if (ext->count == 0)
        KeClearEvent(&ext->dataEv);

    KeReleaseSpinLock(&ext->lock, irql);
    *outN = take;
}

static VOID on_process(PEPROCESS proc, HANDLE pid, PPS_CREATE_NOTIFY_INFO info) {
    PDEVICE_OBJECT dev = g_dev;
    PPT_DEV_EXT ext;
    PROCTRACE_EVENT ev;
    ULONG flt;

    if (!dev) return;
    ext = (PPT_DEV_EXT)dev->DeviceExtension;
    if (!ExAcquireRundownProtection(&ext->cbRundown)) return;

    flt = get_filter(ext);
    RtlZeroMemory(&ev, sizeof(ev));
    KeQuerySystemTimePrecise(&ev.Timestamp);
    ev.ProcessId = HandleToULong(pid);

    if (info) {
        if (flt & PT_FILTER_PROCESS_CREATE) {
            ev.EventType = PT_EVENT_PROCESS_CREATE;
            ev.ParentOrThreadId = HandleToULong(info->ParentProcessId);

            // copy string here at passive_level, src can be paged mem
            if (copy_uni(ev.ImagePath, PT_MAX_PATH_CHARS, info->ImageFileName))
                ev.Flags |= PT_FLAG_NAME_TRUNCATED;

            // KdPrint(("[pt] +proc %lu (ppid %lu) %ws\n", ev.ProcessId, ev.ParentOrThreadId, ev.ImagePath));
            ring_push(ext, &ev);
        }
    } else {
        if (flt & PT_FILTER_PROCESS_EXIT) {
            ev.EventType = PT_EVENT_PROCESS_EXIT;
            ev.ExitStatus = (ULONG)PsGetProcessExitStatus(proc);
            ev.Flags |= PT_FLAG_EXIT_STATUS_VALID;
            ring_push(ext, &ev);
        }
    }

    ExReleaseRundownProtection(&ext->cbRundown);
}

// heads up this spams the ring fast on a busy desktop
static VOID on_thread(HANDLE pid, HANDLE tid, BOOLEAN create) {
    PDEVICE_OBJECT dev = g_dev;
    PPT_DEV_EXT ext;
    PROCTRACE_EVENT ev;
    ULONG bit;

    if (!dev) return;
    ext = (PPT_DEV_EXT)dev->DeviceExtension;
    if (!ExAcquireRundownProtection(&ext->cbRundown)) return;

    bit = create ? PT_FILTER_THREAD_CREATE : PT_FILTER_THREAD_EXIT;
    if (get_filter(ext) & bit) {
        RtlZeroMemory(&ev, sizeof(ev));
        KeQuerySystemTimePrecise(&ev.Timestamp);
        ev.EventType = create ? PT_EVENT_THREAD_CREATE : PT_EVENT_THREAD_EXIT;
        ev.ProcessId = HandleToULong(pid);
        ev.ParentOrThreadId = HandleToULong(tid);
        ring_push(ext, &ev);
    }

    ExReleaseRundownProtection(&ext->cbRundown);
}

// no blocking or file io in here, loader lock might be held
static VOID on_image(PUNICODE_STRING name, HANDLE pid, PIMAGE_INFO img) {
    PDEVICE_OBJECT dev = g_dev;
    PPT_DEV_EXT ext;
    PROCTRACE_EVENT ev;
    ULONG bit;
    BOOLEAN krnl;

    if (!dev || !img) return;
    ext = (PPT_DEV_EXT)dev->DeviceExtension;
    if (!ExAcquireRundownProtection(&ext->cbRundown)) return;

    krnl = (img->SystemModeImage != 0);
    bit = krnl ? PT_FILTER_KERNEL_IMAGE : PT_FILTER_USER_IMAGE;

    if (get_filter(ext) & bit) {
        RtlZeroMemory(&ev, sizeof(ev));
        KeQuerySystemTimePrecise(&ev.Timestamp);
        ev.EventType = PT_EVENT_IMAGE_LOAD;
        ev.ProcessId = HandleToULong(pid);
        ev.ImageBase = (ULONGLONG)(ULONG_PTR)img->ImageBase;
        ev.ImageSize = (ULONGLONG)img->ImageSize;
        if (krnl) ev.Flags |= PT_FLAG_KERNEL_IMAGE;
        if (copy_uni(ev.ImagePath, PT_MAX_PATH_CHARS, name))
            ev.Flags |= PT_FLAG_NAME_TRUNCATED;

        ring_push(ext, &ev);
    }

    ExReleaseRundownProtection(&ext->cbRundown);
}

static NTSTATUS complete_irp(PIRP irp, NTSTATUS st, ULONG_PTR info) {
    irp->IoStatus.Status = st;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS PtCreate(PDEVICE_OBJECT dev, PIRP irp) {
    PPT_DEV_EXT ext = (PPT_DEV_EXT)dev->DeviceExtension;
    if (InterlockedCompareExchange(&ext->stopping, 0, 0) != 0)
        return complete_irp(irp, STATUS_DELETE_PENDING, 0);

    return complete_irp(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS PtClose(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    return complete_irp(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS PtCleanup(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    return complete_irp(irp, STATUS_SUCCESS, 0);
}

// raw ReadFile path in case something just wants packed structs
static NTSTATUS PtRead(PDEVICE_OBJECT dev, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    PPT_DEV_EXT ext = (PPT_DEV_EXT)dev->DeviceExtension;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;
    ULONG len = sp->Parameters.Read.Length;
    ULONG n = 0;

    if (!buf || len < sizeof(PROCTRACE_EVENT))
        return complete_irp(irp, STATUS_BUFFER_TOO_SMALL, 0);

    ring_drain(ext, (PPROCTRACE_EVENT)buf, len / sizeof(PROCTRACE_EVENT), &n, NULL);
    return complete_irp(irp, STATUS_SUCCESS, (ULONG_PTR)n * sizeof(PROCTRACE_EVENT));
}

static NTSTATUS handle_wait(PPT_DEV_EXT ext, PVOID buf, ULONG inLen, ULONG outLen, PULONG_PTR outInfo) {
    PVOID objs[2];
    LARGE_INTEGER to;
    ULONG ms, reason, queued;
    KIRQL irql;
    NTSTATUS ws;
    PPROCTRACE_WAIT_RESP resp;

    *outInfo = 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_DEVICE_STATE;
    if (!buf || inLen < sizeof(PROCTRACE_WAIT_REQ) || outLen < sizeof(PROCTRACE_WAIT_RESP))
        return STATUS_BUFFER_TOO_SMALL;

    // pull input before writing response, buffered io shares the buffer
    ms = ((PPROCTRACE_WAIT_REQ)buf)->TimeoutMs;
    if (ms > PT_MAX_WAIT_MS) ms = PT_MAX_WAIT_MS;

    to.QuadPart = -((LONGLONG)ms * 10000LL); // relative 100ns units
    objs[0] = &ext->dataEv;
    objs[1] = &ext->stopEv;

    ws = KeWaitForMultipleObjects(2, objs, WaitAny, Executive, KernelMode, FALSE, &to, NULL);
    if (ws == STATUS_WAIT_0) reason = PT_WAIT_SIGNALED;
    else if (ws == STATUS_WAIT_1) reason = PT_WAIT_SHUTTING_DOWN;
    else if (ws == STATUS_TIMEOUT) reason = PT_WAIT_TIMED_OUT;
    else return ws;

    KeAcquireSpinLock(&ext->lock, &irql);
    queued = ext->count;
    KeReleaseSpinLock(&ext->lock, irql);

    resp = (PPROCTRACE_WAIT_RESP)buf;
    resp->QueuedEvents = queued;
    resp->Reason = reason;
    *outInfo = sizeof(*resp);
    return STATUS_SUCCESS;
}

static NTSTATUS PtIoctl(PDEVICE_OBJECT dev, PIRP irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    PPT_DEV_EXT ext = (PPT_DEV_EXT)dev->DeviceExtension;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;
    ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    switch (code) {
    case IOCTL_PROCTRACE_DRAIN_EVENTS: {
        ULONG hdr = FIELD_OFFSET(PROCTRACE_DRAIN_RESPONSE, Events);
        PPROCTRACE_DRAIN_RESPONSE resp;
        ULONG maxN, n = 0, drop = 0;

        if (!buf || outLen < hdr) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        resp = (PPROCTRACE_DRAIN_RESPONSE)buf;
        maxN = (outLen - hdr) / sizeof(PROCTRACE_EVENT);
        if (maxN > 0) {
            ring_drain(ext, resp->Events, maxN, &n, &drop);
        } else {
            KIRQL irql;
            KeAcquireSpinLock(&ext->lock, &irql);
            drop = ext->droppedPending;
            ext->droppedPending = 0;
            KeReleaseSpinLock(&ext->lock, irql);
        }

        resp->EventCount = n;
        resp->DroppedSinceLastDrain = drop;
        info = hdr + (ULONG_PTR)n * sizeof(PROCTRACE_EVENT);
        st = STATUS_SUCCESS;
        break;
    }

    case IOCTL_PROCTRACE_QUERY_STATS: {
        KIRQL irql;
        PPROCTRACE_STATS s;
        if (!buf || outLen < sizeof(PROCTRACE_STATS)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        s = (PPROCTRACE_STATS)buf;
        KeAcquireSpinLock(&ext->lock, &irql);
        *s = ext->stats;
        s->CurrentQueueDepth = ext->count;
        s->RingCapacity = ext->cap;
        s->ActiveFilter = get_filter(ext);
        KeReleaseSpinLock(&ext->lock, irql);
        info = sizeof(PROCTRACE_STATS);
        st = STATUS_SUCCESS;
        break;
    }

    case IOCTL_PROCTRACE_WAIT_EVENTS:
        st = handle_wait(ext, buf, inLen, outLen, &info);
        break;

    case IOCTL_PROCTRACE_SET_FILTER: {
        ULONG mask;
        if (!buf || inLen < sizeof(ULONG)) {
            st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        mask = *(PULONG)buf;
        if (mask & ~PT_FILTER_ALL) {
            st = STATUS_INVALID_PARAMETER;
            break;
        }
        InterlockedExchange(&ext->filter, (LONG)mask);
        st = STATUS_SUCCESS;
        break;
    }

    case IOCTL_PROCTRACE_CLEAR_RING: {
        KIRQL irql;
        KeAcquireSpinLock(&ext->lock, &irql);
        ext->head = ext->tail = ext->count = 0;
        ext->droppedPending = 0;
        KeClearEvent(&ext->dataEv);
        KeReleaseSpinLock(&ext->lock, irql);
        st = STATUS_SUCCESS;
        break;
    }

    default:
        break;
    }

    return complete_irp(irp, st, info);
}

static VOID teardown(PPT_DEV_EXT ext) {
    UNICODE_STRING sym;

    InterlockedExchange(&ext->stopping, 1);
    KeSetEvent(&ext->stopEv, IO_NO_INCREMENT, FALSE);

    if (ext->imgCb) {
        PsRemoveLoadImageNotifyRoutine(on_image);
        ext->imgCb = FALSE;
    }
    if (ext->threadCb) {
        PsRemoveCreateThreadNotifyRoutine(on_thread);
        ext->threadCb = FALSE;
    }
    if (ext->procCb) {
        PsSetCreateProcessNotifyRoutineEx(on_process, TRUE);
        ext->procCb = FALSE;
    }

    // kept bsoding on unload under load until rundown went in here
    ExWaitForRundownProtectionRelease(&ext->cbRundown);

    if (ext->ring) {
        ExFreePoolWithTag(ext->ring, PT_POOL_TAG);
        ext->ring = NULL;
    }
    if (ext->symOk) {
        RtlInitUnicodeString(&sym, PT_SYMLINK_NAME);
        IoDeleteSymbolicLink(&sym);
        ext->symOk = FALSE;
    }
    if (g_dev) {
        IoDeleteDevice(g_dev);
        g_dev = NULL;
    }
}

VOID PtUnload(PDRIVER_OBJECT drv) {
    UNREFERENCED_PARAMETER(drv);
    if (g_dev)
        teardown((PPT_DEV_EXT)g_dev->DeviceExtension);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING regPath) {
    UNICODE_STRING devName, sym;
    PPT_DEV_EXT ext;
    NTSTATUS st;

    UNREFERENCED_PARAMETER(regPath);
    RtlInitUnicodeString(&devName, PT_DEVICE_NAME);
    RtlInitUnicodeString(&sym, PT_SYMLINK_NAME);

    // admin + system only
    st = IoCreateDeviceSecure(
        drv, sizeof(PT_DEV_EXT), &devName, FILE_DEVICE_PROCTRACE,
        FILE_DEVICE_SECURE_OPEN, FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
        &g_clsGuid, &g_dev);
    if (!NT_SUCCESS(st))
        return st;

    ext = (PPT_DEV_EXT)g_dev->DeviceExtension;
    RtlZeroMemory(ext, sizeof(*ext));
    ext->devObj = g_dev;
    ext->cap = PT_RING_CAPACITY;
    ext->filter = (LONG)PT_FILTER_ALL;

    KeInitializeSpinLock(&ext->lock);
    KeInitializeEvent(&ext->dataEv, NotificationEvent, FALSE);
    KeInitializeEvent(&ext->stopEv, NotificationEvent, FALSE);
    ExInitializeRundownProtection(&ext->cbRundown);

    ext->ring = (PPROCTRACE_EVENT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, (SIZE_T)ext->cap * sizeof(PROCTRACE_EVENT), PT_POOL_TAG);
    if (!ext->ring) {
        st = STATUS_NO_MEMORY;
        goto fail;
    }

    st = IoCreateSymbolicLink(&sym, &devName);
    if (!NT_SUCCESS(st)) goto fail;
    ext->symOk = TRUE;

    drv->MajorFunction[IRP_MJ_CREATE] = PtCreate;
    drv->MajorFunction[IRP_MJ_CLOSE] = PtClose;
    drv->MajorFunction[IRP_MJ_CLEANUP] = PtCleanup;
    drv->MajorFunction[IRP_MJ_READ] = PtRead;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = PtIoctl;
    drv->DriverUnload = PtUnload;

    g_dev->Flags |= DO_BUFFERED_IO;
    g_dev->Flags &= ~DO_DEVICE_INITIALIZING;

    st = PsSetCreateProcessNotifyRoutineEx(on_process, FALSE);
    if (!NT_SUCCESS(st)) goto fail;
    ext->procCb = TRUE;

    st = PsSetCreateThreadNotifyRoutine(on_thread);
    if (!NT_SUCCESS(st)) goto fail;
    ext->threadCb = TRUE;

    st = PsSetLoadImageNotifyRoutine(on_image);
    if (!NT_SUCCESS(st)) goto fail;
    ext->imgCb = TRUE;

    // DbgPrint("[pt] loaded ok\n");
    return STATUS_SUCCESS;

fail:
    teardown(ext);
    return st;
}
