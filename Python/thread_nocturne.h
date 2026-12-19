/* Nocturne のスレッド（docs/nocturne-native-abi.md §5）：core.NLIB の n_thread_create・
   N_THREAD_QUERY_INFO・N_THREAD_QUERY_STACK・64 bit 番地の待ち（n_wait_on_address）と
   ISO C23 の tss（threads.h）。 */

#include "pycore_interp.h"        // _PyInterpreterState.threads.stacksize
#include <stdatomic.h>
#include "pycore_time.h"          // _PyTime_AsMicroseconds()
#include "descriptors.h"

#include <nocturne/core/process.h>
#include <nocturne/core/queue.h>
#include <nocturne/core/time.h>
#include <stdlib.h>
#include <threads.h>

static size_t nocturne_default_stack;

struct nocturne_thread_box {
    void (*func)(void *);
    void *arg;
    _Alignas(8) uint64_t done;
    _Alignas(8) uint64_t refs;
    n_handle handle;
};

static thread_local struct nocturne_thread_box *_py_nocturne_tbox = NULL;
static thread_local uint64_t _py_nocturne_tid = 0;

static void
nocturne_box_put(struct nocturne_thread_box *box)
{
    if (atomic_fetch_sub_explicit(&box->refs, 1, memory_order_acq_rel) == 1) {
        if (box->handle > 0) {
            n_handle_close(box->handle);
        }
        free(box);
    }
}

static uint64_t
nocturne_query_thread_number(n_handle th)
{
    if (th <= 0) {
        return 0;
    }
    struct n_frame *f = NULL;
    if (_Py_nocturne_handle_query(th, N_TEXT(N_THREAD_QUERY_INFO), sizeof(struct n_thread_info), &f) < 0) {
        return 0;
    }
    uint64_t number = 0;
    if (n_frame_is(f, N_THREAD_INFO_SCHEMA)) {
        const struct n_thread_info *info = n_frame_payload(f);
        number = info->number;
    }
    n_free(f);
    return number;
}

static void
nocturne_thread_trampoline(void *context, n_handle self)
{
    struct nocturne_thread_box *box = (struct nocturne_thread_box *)context;
    _py_nocturne_tbox = box;
    _py_nocturne_tid = nocturne_query_thread_number(self);
    box->func(box->arg);
    _py_nocturne_tbox = NULL;
    atomic_store_explicit(&box->done, 1, memory_order_release);
    n_wake_address(&box->done, UINT64_MAX);
    nocturne_box_put(box);
}

static void
PyThread__init_thread(void)
{
    struct n_frame *f = NULL;
    if (_Py_nocturne_handle_query(n_thread_self(), N_TEXT(N_THREAD_QUERY_STACK),
                                  sizeof(struct n_thread_stack), &f) >= 0) {
        if (n_frame_is(f, N_THREAD_STACK_SCHEMA)) {
            const struct n_thread_stack *st = n_frame_payload(f);
            if (st->bytes > 0) {
                nocturne_default_stack = (size_t)st->bytes;
            }
        }
        n_free(f);
    }
}

int
PyThread_start_joinable_thread(void (*func)(void *), void *arg,
                               PyThread_ident_t *ident, PyThread_handle_t *handle)
{
    if (!initialized) {
        PyThread_init_thread();
    }
    PyThreadState *tstate = _PyThreadState_GET();
    size_t stacksize = tstate ? tstate->interp->threads.stacksize : 0;
    struct nocturne_thread_box *box = calloc(1, sizeof *box);
    if (box == NULL) {
        return -1;
    }
    box->func = func;
    box->arg = arg;
    box->done = 0;
    box->refs = 2;
    n_handle th = 0;
    n_result r = n_thread_create(_Py_nocturne_job(), nocturne_thread_trampoline, box,
                                 stacksize ? stacksize : nocturne_default_stack, &th);
    if (r < 0) {
        free(box);
        return -1;
    }
    box->handle = th;
    uint64_t tid = nocturne_query_thread_number(th);
    *ident = (PyThread_ident_t)(tid ? tid : (uint64_t)th);
    *handle = (PyThread_handle_t)(uintptr_t)box;
    return 0;
}

unsigned long
PyThread_start_new_thread(void (*func)(void *), void *arg)
{
    PyThread_handle_t handle;
    PyThread_ident_t ident;
    if (PyThread_start_joinable_thread(func, arg, &ident, &handle)) {
        return PYTHREAD_INVALID_THREAD_ID;
    }
    if (PyThread_detach_thread(handle)) {
        return PYTHREAD_INVALID_THREAD_ID;
    }
    return (unsigned long)ident;
}

int
PyThread_join_thread(PyThread_handle_t handle)
{
    struct nocturne_thread_box *box = (struct nocturne_thread_box *)(uintptr_t)handle;
    if (box == NULL) {
        return -1;
    }
    while (atomic_load_explicit(&box->done, memory_order_acquire) == 0) {
        n_wait_on_address(&box->done, 0, N_CLOCK_NEVER);
    }
    nocturne_box_put(box);
    return 0;
}

int
PyThread_detach_thread(PyThread_handle_t handle)
{
    struct nocturne_thread_box *box = (struct nocturne_thread_box *)(uintptr_t)handle;
    if (box == NULL) {
        return -1;
    }
    nocturne_box_put(box);
    return 0;
}

PyThread_ident_t
PyThread_get_thread_ident_ex(void)
{
    if (!initialized) {
        PyThread_init_thread();
    }
    if (_py_nocturne_tid == 0) {
        n_handle self = n_thread_self();
        uint64_t tid = nocturne_query_thread_number(self);
        _py_nocturne_tid = tid ? tid : (uint64_t)self;
    }
    return (PyThread_ident_t)_py_nocturne_tid;
}

unsigned long
PyThread_get_thread_ident(void)
{
    return (unsigned long)PyThread_get_thread_ident_ex();
}

unsigned long
PyThread_get_thread_native_id(void)
{
    return (unsigned long)PyThread_get_thread_ident_ex();
}

void _Py_NO_RETURN
PyThread_exit_thread(void)
{
    if (!initialized) {
        exit(0);
    }
    struct nocturne_thread_box *box = _py_nocturne_tbox;
    if (box != NULL) {
        _py_nocturne_tbox = NULL;
        atomic_store_explicit(&box->done, 1, memory_order_release);
        n_wake_address(&box->done, UINT64_MAX);
        nocturne_box_put(box);
    }
    n_thread_exit();
}

void _Py_NO_RETURN
PyThread_hang_thread(void)
{
    for (;;) {
        n_sleep_until(N_CLOCK_NEVER);
    }
}

/* stack の大きさ：0 は既定。下限は 256 KiB。 */
#define THREAD_MIN_STACKSIZE (256 * 1024)

static int
_pythread_nocturne_set_stacksize(size_t size)
{
    if (size != 0 && size < THREAD_MIN_STACKSIZE) {
        return -1;
    }
    _PyInterpreterState_GET()->threads.stacksize = size;
    return 0;
}

#define THREAD_SET_STACKSIZE(x) _pythread_nocturne_set_stacksize(x)


/* 古い TLS の API（PEP 539 で非推奨）：ISO C23 の tss をそのまま鍵にする。 */

int
PyThread_create_key(void)
{
    tss_t key;
    if (tss_create(&key, NULL) != thrd_success) {
        return -1;
    }
    return (int)key;
}

void
PyThread_delete_key(int key)
{
    tss_delete((tss_t)key);
}

int
PyThread_set_key_value(int key, void *value)
{
    return tss_set((tss_t)key, value) == thrd_success ? 0 : -1;
}

void *
PyThread_get_key_value(int key)
{
    return tss_get((tss_t)key);
}

void
PyThread_delete_key_value(int key)
{
    tss_set((tss_t)key, NULL);
}

void
PyThread_ReInitTLS(void)
{
}


/* TSS の API（PEP 539）。 */

int
PyThread_tss_create(Py_tss_t *key)
{
    assert(key != NULL);
    if (key->_is_initialized) {
        return 0;
    }
    if (tss_create(&key->_key, NULL) != thrd_success) {
        return -1;
    }
    key->_is_initialized = 1;
    return 0;
}

void
PyThread_tss_delete(Py_tss_t *key)
{
    assert(key != NULL);
    if (!key->_is_initialized) {
        return;
    }
    tss_delete(key->_key);
    key->_is_initialized = 0;
}

int
PyThread_tss_set(Py_tss_t *key, void *value)
{
    assert(key != NULL);
    return tss_set(key->_key, value) == thrd_success ? 0 : -1;
}

void *
PyThread_tss_get(Py_tss_t *key)
{
    assert(key != NULL);
    return tss_get(key->_key);
}
