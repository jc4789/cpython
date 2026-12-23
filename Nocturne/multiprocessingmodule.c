/* _multiprocessing：Nocturne の上の multiprocessing のネイティブ実装（64 bit ABI）。
   - SemLock：共有 section（N_TYPE_SECTION）の上の 64 bit 番地待ち（n_wait_on_address / n_wake_address）。
   - Shared：書ける buffer としての N_TYPE_SECTION。
   - channel_send / channel_receive：NFrame（_PY_MP_MSG_SCHEMA）+ 添付ハンドルで一括送受信。
   - wait：completion_queue（N_TYPE_COMPLETION_QUEUE）+ watch 直後の現在状態確認。 */
#include "Python.h"
#include <stdatomic.h>
#include "pycore_signal.h"        // _PyOS_NocturneWait(), _PyOS_NocturneWaitEvents()
#include "pycore_time.h"          // _PyTime_FromSecondsObject()
#include "descriptors.h"

#include <errno.h>
#include <limits.h>
#include <nocturne/core/memory.h>
#include <nocturne/net.h>
#include <stdbool.h>
#include <stdint.h>

enum { RECURSIVE_MUTEX, SEMAPHORE };

static constexpr struct n_schema _PY_MP_MSG_SCHEMA = {0x4a7e19c38d502b61ull, 0xf20b7c4e61a938d5ull};
struct mp_msg_payload {
    struct n_frame_slice data;
};

typedef struct {
    PyTypeObject *semlock_type;
    PyTypeObject *shared_type;
} module_state;

static inline module_state *
get_state(PyObject *module)
{
    return (module_state *)PyModule_GetState(module);
}

static PyObject *
raise_result(n_result r)
{
    errno = (int)-r;
    return PyErr_SetFromErrno(PyExc_OSError);
}

static int
deadline_of(PyObject *timeout, uint64_t *deadline)
{
    *deadline = N_CLOCK_NEVER;
    if (timeout == Py_None) {
        return 0;
    }
    PyTime_t t;
    if (_PyTime_FromSecondsObject(&t, timeout, _PyTime_ROUND_TIMEOUT) < 0) {
        return -1;
    }
    *deadline = t <= 0 ? 0 : n_clock_after((uint64_t)t);
    return 0;
}

static n_result
section_create_memory(uint64_t bytes, n_handle *out)
{
    N_FRAME_OF(struct n_section_create) req = {
        n_frame_head(N_SECTION_CREATE_SCHEMA, sizeof(struct n_section_create), sizeof(struct n_section_create), 0),
        {
            .kind = N_SECTION_MEMORY,
            .bytes = bytes,
            .flags = N_SECTION_COMMIT,
            .numa = N_NUMA_ANY,
        },
    };
    struct n_frames fr = {&req.head, sizeof req, NULL, 0};
    return n_object_create(N_TEXT(N_TYPE_SECTION), _Py_nocturne_job(), &fr, out);
}

/* ---- SemLock ---- */

struct semaphore_page {
    _Alignas(8) uint64_t value;
    _Alignas(8) uint64_t waiters;
};

typedef struct {
    PyObject_HEAD
    n_handle handle;
    struct semaphore_page *page;
    size_t page_bytes;
    unsigned long last_tid;
    int count;
    int maxvalue;
    int kind;
} SemLockObject;

#define ISMINE(o) ((o)->count > 0 && PyThread_get_thread_ident() == (o)->last_tid)

static bool
semaphore_take(struct semaphore_page *page)
{
    uint64_t v = atomic_load_explicit(&page->value, memory_order_seq_cst);
    while (v > 0) {
        if (atomic_compare_exchange_strong_explicit(&page->value, &v, v - 1, memory_order_seq_cst, memory_order_seq_cst)) {
            return true;
        }
    }
    return false;
}

static void
semaphore_pass_on(struct semaphore_page *page)
{
    if (atomic_load_explicit(&page->value, memory_order_seq_cst) > 0 &&
        atomic_load_explicit(&page->waiters, memory_order_seq_cst) > 0) {
        n_wake_address(&page->value, 1);
    }
}

static int
semaphore_wait(struct semaphore_page *page, uint64_t deadline)
{
    for (;;) {
        atomic_fetch_add_explicit(&page->waiters, 1, memory_order_seq_cst);
        if (semaphore_take(page)) {
            atomic_fetch_sub_explicit(&page->waiters, 1, memory_order_seq_cst);
            return 1;
        }
        int woke;
        Py_BEGIN_ALLOW_THREADS
        woke = _PyOS_NocturneWait(0, 0, &page->value, 0, deadline);
        Py_END_ALLOW_THREADS
        atomic_fetch_sub_explicit(&page->waiters, 1, memory_order_seq_cst);
        if (woke < 0) {
            semaphore_pass_on(page);
            if (PyErr_CheckSignals() < 0) {
                return -1;
            }
            continue;
        }
        if (woke == 0 && n_clock_monotonic() >= deadline) {
            if (semaphore_take(page)) {
                return 1;
            }
            semaphore_pass_on(page);
            return 0;
        }
    }
}

static PyObject *
semlock_acquire(PyObject *op, PyObject *args, PyObject *kwargs)
{
    SemLockObject *self = (SemLockObject *)op;
    static char *keywords[] = {"block", "timeout", NULL};
    int blocking = 1;
    PyObject *timeout = Py_None;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "|pO:acquire", keywords, &blocking, &timeout)) {
        return NULL;
    }
    if (self->kind == RECURSIVE_MUTEX && ISMINE(self)) {
        ++self->count;
        Py_RETURN_TRUE;
    }
    uint64_t deadline;
    if (deadline_of(timeout, &deadline) < 0) {
        return NULL;
    }
    int taken = semaphore_take(self->page);
    if (!taken && blocking) {
        taken = semaphore_wait(self->page, deadline);
        if (taken < 0) {
            return NULL;
        }
    }
    if (!taken) {
        Py_RETURN_FALSE;
    }
    ++self->count;
    self->last_tid = PyThread_get_thread_ident();
    Py_RETURN_TRUE;
}

static PyObject *
semlock_release(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    SemLockObject *self = (SemLockObject *)op;
    if (self->kind == RECURSIVE_MUTEX) {
        if (!ISMINE(self)) {
            PyErr_SetString(PyExc_AssertionError, "attempt to release recursive lock not owned by thread");
            return NULL;
        }
        if (self->count > 1) {
            --self->count;
            Py_RETURN_NONE;
        }
    }
    struct semaphore_page *page = self->page;
    uint64_t v = atomic_load_explicit(&page->value, memory_order_seq_cst);
    do {
        if (v >= (uint64_t)self->maxvalue) {
            PyErr_SetString(PyExc_ValueError, "semaphore or lock released too many times");
            return NULL;
        }
    } while (!atomic_compare_exchange_strong_explicit(&page->value, &v, v + 1, memory_order_seq_cst, memory_order_seq_cst));
    if (atomic_load_explicit(&page->waiters, memory_order_seq_cst) > 0) {
        n_wake_address(&page->value, 1);
    }
    --self->count;
    Py_RETURN_NONE;
}

static PyObject *
semlock_enter(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    PyObject *args = PyTuple_New(0);
    if (args == NULL) {
        return NULL;
    }
    PyObject *r = semlock_acquire(op, args, NULL);
    Py_DECREF(args);
    return r;
}

static PyObject *
semlock_exit(PyObject *op, PyObject *Py_UNUSED(args))
{
    return semlock_release(op, NULL);
}

static PyObject *
semlock_count(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    return PyLong_FromLong(((SemLockObject *)op)->count);
}

static PyObject *
semlock_is_mine(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    return PyBool_FromLong(ISMINE((SemLockObject *)op));
}

static PyObject *
semlock_get_value(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    return PyLong_FromUnsignedLongLong(atomic_load_explicit(&((SemLockObject *)op)->page->value, memory_order_seq_cst));
}

static PyObject *
semlock_is_zero(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    return PyBool_FromLong(atomic_load_explicit(&((SemLockObject *)op)->page->value, memory_order_seq_cst) == 0);
}

static PyObject *
semlock_after_fork(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    ((SemLockObject *)op)->count = 0;
    Py_RETURN_NONE;
}

static PyObject *
semlock_over(PyTypeObject *type, n_handle handle, int kind, int maxvalue)
{
    uint64_t page_bytes = n_memory_page_bytes();
    void *mapping = NULL;
    n_result r = n_section_map(handle, 0, 0, page_bytes, N_MEMORY_READ | N_MEMORY_WRITE, &mapping);
    if (r < 0) {
        return raise_result(r);
    }
    SemLockObject *self = (SemLockObject *)type->tp_alloc(type, 0);
    if (self == NULL) {
        n_memory_release(0, mapping, page_bytes);
        return NULL;
    }
    self->handle = handle;
    self->page = (struct semaphore_page *)mapping;
    self->page_bytes = (size_t)page_bytes;
    self->kind = kind;
    self->maxvalue = maxvalue;
    return (PyObject *)self;
}

static int
semlock_check(int kind, int maxvalue)
{
    if (kind != RECURSIVE_MUTEX && kind != SEMAPHORE) {
        PyErr_SetString(PyExc_ValueError, "unrecognized kind");
        return -1;
    }
    if (maxvalue < 1) {
        PyErr_SetString(PyExc_ValueError, "maxvalue must be at least 1");
        return -1;
    }
    return 0;
}

static PyObject *
semlock_new(PyTypeObject *type, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"kind", "value", "maxvalue", NULL};
    int kind, value, maxvalue;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "iii:SemLock", keywords, &kind, &value, &maxvalue)) {
        return NULL;
    }
    if (semlock_check(kind, maxvalue) < 0) {
        return NULL;
    }
    if (value < 0 || value > maxvalue) {
        PyErr_SetString(PyExc_ValueError, "invalid value");
        return NULL;
    }
    n_handle section = 0;
    n_result created = section_create_memory(n_memory_page_bytes(), &section);
    if (created < 0) {
        return raise_result(created);
    }
    PyObject *self = semlock_over(type, section, kind, maxvalue);
    if (self == NULL) {
        n_handle_close(section);
        return NULL;
    }
    atomic_store_explicit(&((SemLockObject *)self)->page->value, (uint64_t)value, memory_order_seq_cst);
    return self;
}

static PyObject *
semlock_rebuild(PyObject *cls, PyObject *args)
{
    long long handle_val;
    int kind, maxvalue;
    PyObject *name;
    if (!PyArg_ParseTuple(args, "LiiO:_rebuild", &handle_val, &kind, &maxvalue, &name)) {
        return NULL;
    }
    if (name != Py_None) {
        PyErr_SetString(PyExc_ValueError, "a SemLock has no name on Nocturne");
        return NULL;
    }
    if (semlock_check(kind, maxvalue) < 0) {
        return NULL;
    }
    return semlock_over((PyTypeObject *)cls, (n_handle)handle_val, kind, maxvalue);
}

static void
semlock_dealloc(PyObject *op)
{
    SemLockObject *self = (SemLockObject *)op;
    PyTypeObject *tp = Py_TYPE(self);
    PyObject_GC_UnTrack(self);
    if (self->page != NULL) {
        n_memory_release(0, self->page, self->page_bytes);
    }
    if (self->handle > 0) {
        n_handle_close(self->handle);
    }
    tp->tp_free(self);
    Py_DECREF(tp);
}

static int
semlock_traverse(PyObject *op, visitproc visit, void *arg)
{
    Py_VISIT(Py_TYPE(op));
    return 0;
}

static PyObject *
semlock_handle(PyObject *op, void *Py_UNUSED(closure))
{
    return PyLong_FromLongLong(((SemLockObject *)op)->handle);
}

static PyObject *
semlock_name(PyObject *op, void *Py_UNUSED(closure))
{
    Py_RETURN_NONE;
}

static PyMethodDef semlock_methods[] = {
    {"acquire", _PyCFunction_CAST(semlock_acquire), METH_VARARGS | METH_KEYWORDS,
     "acquire($self, /, block=True, timeout=None)\n--\n\nAcquire the semaphore/lock."},
    {"release", semlock_release, METH_NOARGS, "release($self, /)\n--\n\nRelease the semaphore/lock."},
    {"__enter__", semlock_enter, METH_NOARGS, "__enter__($self, /)\n--\n\nEnter the semaphore/lock."},
    {"__exit__", semlock_exit, METH_VARARGS, "__exit__($self, type=None, value=None, traceback=None, /)\n--\n\n"
                                             "Exit the semaphore/lock."},
    {"_count", semlock_count, METH_NOARGS,
     "_count($self, /)\n--\n\nNum of `acquire()`s minus num of `release()`s for this process."},
    {"_is_mine", semlock_is_mine, METH_NOARGS, "_is_mine($self, /)\n--\n\nWhether the lock is owned by this thread."},
    {"_get_value", semlock_get_value, METH_NOARGS, "_get_value($self, /)\n--\n\nGet the value of the semaphore."},
    {"_is_zero", semlock_is_zero, METH_NOARGS, "_is_zero($self, /)\n--\n\nReturn whether semaphore has value zero."},
    {"_rebuild", semlock_rebuild, METH_VARARGS | METH_CLASS,
     "_rebuild(handle, kind, maxvalue, name, /)\n--\n\nThe SemLock a spawned process inherited."},
    {"_after_fork", semlock_after_fork, METH_NOARGS, "_after_fork($self, /)\n--\n\nRezero the net acquisition count."},
    {NULL}
};

static PyMemberDef semlock_members[] = {
    {"kind", Py_T_INT, offsetof(SemLockObject, kind), Py_READONLY, ""},
    {"maxvalue", Py_T_INT, offsetof(SemLockObject, maxvalue), Py_READONLY, ""},
    {NULL}
};

static PyGetSetDef semlock_getset[] = {
    {"handle", semlock_handle, NULL, "the handle of the semaphore's shared section", NULL},
    {"name", semlock_name, NULL, "None: a semaphore on Nocturne has no name", NULL},
    {NULL}
};

static PyType_Slot semlock_slots[] = {
    {Py_tp_dealloc, semlock_dealloc},
    {Py_tp_traverse, semlock_traverse},
    {Py_tp_methods, semlock_methods},
    {Py_tp_members, semlock_members},
    {Py_tp_getset, semlock_getset},
    {Py_tp_new, semlock_new},
    {Py_tp_doc, (void *)PyDoc_STR("Semaphore/Mutex type")},
    {0, NULL}
};

static PyType_Spec semlock_spec = {
    .name = "_multiprocessing.SemLock",
    .basicsize = sizeof(SemLockObject),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = semlock_slots,
};

/* ---- Shared ---- */

typedef struct {
    PyObject_HEAD
    n_handle handle;
    void *mapping;
    Py_ssize_t size;
    size_t mapped;
} SharedObject;

static PyObject *
shared_new(PyTypeObject *type, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"size", "handle", NULL};
    Py_ssize_t size;
    long long handle_val = -1;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "n|L:Shared", keywords, &size, &handle_val)) {
        return NULL;
    }
    if (size <= 0) {
        PyErr_SetString(PyExc_ValueError, "size must be positive");
        return NULL;
    }
    uint64_t page_bytes = n_memory_page_bytes();
    size_t mapped = ((size_t)size + page_bytes - 1) & ~(size_t)(page_bytes - 1);
    n_handle handle = handle_val > 0 ? (n_handle)handle_val : 0;
    bool created = handle <= 0;
    if (created) {
        n_result r = section_create_memory(mapped, &handle);
        if (r < 0) {
            return raise_result(r);
        }
    }
    void *mapping = NULL;
    n_result r = n_section_map(handle, 0, 0, mapped, N_MEMORY_READ | N_MEMORY_WRITE, &mapping);
    if (r < 0) {
        if (created) {
            n_handle_close(handle);
        }
        return raise_result(r);
    }
    SharedObject *self = (SharedObject *)type->tp_alloc(type, 0);
    if (self == NULL) {
        n_memory_release(0, mapping, mapped);
        if (created) {
            n_handle_close(handle);
        }
        return NULL;
    }
    self->handle = handle;
    self->mapping = mapping;
    self->size = size;
    self->mapped = mapped;
    return (PyObject *)self;
}

static void
shared_dealloc(PyObject *op)
{
    SharedObject *self = (SharedObject *)op;
    PyTypeObject *tp = Py_TYPE(self);
    PyObject_GC_UnTrack(self);
    if (self->mapping != NULL) {
        n_memory_release(0, self->mapping, self->mapped);
    }
    if (self->handle > 0) {
        n_handle_close(self->handle);
    }
    tp->tp_free(self);
    Py_DECREF(tp);
}

static int
shared_traverse(PyObject *op, visitproc visit, void *arg)
{
    Py_VISIT(Py_TYPE(op));
    return 0;
}

static int
shared_getbuffer(PyObject *op, Py_buffer *view, int flags)
{
    SharedObject *self = (SharedObject *)op;
    return PyBuffer_FillInfo(view, op, self->mapping, self->size, 0, flags);
}

static PyObject *
shared_handle(PyObject *op, void *Py_UNUSED(closure))
{
    return PyLong_FromLongLong(((SharedObject *)op)->handle);
}

static PyObject *
shared_size(PyObject *op, void *Py_UNUSED(closure))
{
    return PyLong_FromSsize_t(((SharedObject *)op)->size);
}

static PyGetSetDef shared_getset[] = {
    {"handle", shared_handle, NULL, "the handle of the shared section", NULL},
    {"size", shared_size, NULL, "the bytes the buffer shows", NULL},
    {NULL}
};

static PyType_Slot shared_slots[] = {
    {Py_tp_dealloc, shared_dealloc},
    {Py_tp_traverse, shared_traverse},
    {Py_tp_getset, shared_getset},
    {Py_tp_new, shared_new},
    {Py_bf_getbuffer, shared_getbuffer},
    {Py_tp_doc, (void *)PyDoc_STR("Shared(size, handle=-1)\n--\n\nPages of shared memory as a writable buffer.")},
    {0, NULL}
};

static PyType_Spec shared_spec = {
    .name = "_multiprocessing.Shared",
    .basicsize = sizeof(SharedObject),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_HAVE_GC | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = shared_slots,
};

/* ---- チャンネル ---- */

static PyObject *
mp_channel_pair(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    n_handle one = 0, other = 0;
    n_result r = n_channel_create(_Py_nocturne_job(), &other, &one);
    if (r < 0) {
        return raise_result(r);
    }
    return Py_BuildValue("(LL)", (long long)one, (long long)other);
}

static PyObject *
mp_channel_send(PyObject *module, PyObject *args)
{
    long long ch_val;
    Py_buffer data;
    PyObject *handles = NULL;
    if (!PyArg_ParseTuple(args, "Ly*|O:channel_send", &ch_val, &data, &handles)) {
        return NULL;
    }
    n_handle channel = (n_handle)ch_val;
    PyObject *fast = NULL;
    Py_ssize_t count = 0;
    n_handle *attached = NULL;
    if (handles != NULL) {
        fast = PySequence_Fast(handles, "handles must be a sequence");
        if (fast == NULL) {
            PyBuffer_Release(&data);
            return NULL;
        }
        count = PySequence_Fast_GET_SIZE(fast);
        if (count > 0) {
            attached = PyMem_RawMalloc((size_t)count * sizeof *attached);
            if (attached == NULL) {
                Py_DECREF(fast);
                PyBuffer_Release(&data);
                return PyErr_NoMemory();
            }
            for (Py_ssize_t i = 0; i < count; i++) {
                long long h = PyLong_AsLongLong(PySequence_Fast_GET_ITEM(fast, i));
                if (h == -1 && PyErr_Occurred()) {
                    PyMem_RawFree(attached);
                    Py_DECREF(fast);
                    PyBuffer_Release(&data);
                    return NULL;
                }
                attached[i] = (n_handle)h;
            }
        }
    }
    struct n_frame_build b;
    uint64_t aligned = ((uint64_t)data.len + 7ull) & ~7ull;
    struct mp_msg_payload *p = n_frame_build_begin(&b, sizeof *p, aligned);
    if (p == NULL) {
        PyMem_RawFree(attached);
        Py_XDECREF(fast);
        PyBuffer_Release(&data);
        return PyErr_NoMemory();
    }
    p->data = n_frame_build_bytes(&b, data.buf, (uint64_t)data.len, (uint64_t)data.len);
    struct n_frame *frame = NULL;
    uint64_t frame_bytes = 0;
    n_result r = n_frame_build_end(&b, _PY_MP_MSG_SCHEMA, attached, (uint64_t)count, &frame, &frame_bytes);
    PyMem_RawFree(attached);
    Py_XDECREF(fast);
    PyBuffer_Release(&data);
    if (r < 0) {
        return raise_result(r);
    }
    for (;;) {
        Py_BEGIN_ALLOW_THREADS
        r = n_channel_send(channel, frame, frame_bytes);
        Py_END_ALLOW_THREADS
        if (r != -N_ERR_NO_MEMORY) {
            break;
        }
        int woke;
        Py_BEGIN_ALLOW_THREADS
        woke = _PyOS_NocturneWait(channel, N_CHANNEL_SENDABLE | N_EVENT_CLOSED, NULL, 0, N_CLOCK_NEVER);
        Py_END_ALLOW_THREADS
        if (woke < 0 && PyErr_CheckSignals() < 0) {
            n_free(frame);
            return NULL;
        }
    }
    n_free(frame);
    if (r < 0) {
        return raise_result(r);
    }
    Py_RETURN_NONE;
}

static int
channel_wait(n_handle channel)
{
    for (;;) {
        int woke;
        Py_BEGIN_ALLOW_THREADS
        woke = _PyOS_NocturneWait(channel, N_CHANNEL_RECEIVABLE | N_EVENT_CLOSED, NULL, 0, N_CLOCK_NEVER);
        Py_END_ALLOW_THREADS
        if (woke >= 0) {
            return 0;
        }
        if (PyErr_CheckSignals() < 0) {
            return -1;
        }
    }
}

static PyObject *
mp_channel_receive(PyObject *module, PyObject *args)
{
    long long ch_val;
    PyObject *maxsize_object = Py_None;
    if (!PyArg_ParseTuple(args, "L|O:channel_receive", &ch_val, &maxsize_object)) {
        return NULL;
    }
    n_handle channel = (n_handle)ch_val;
    Py_ssize_t maxsize = PY_SSIZE_T_MAX;
    if (maxsize_object != Py_None) {
        maxsize = PyLong_AsSsize_t(maxsize_object);
        if (maxsize == -1 && PyErr_Occurred()) {
            return NULL;
        }
    }
    struct n_frame *frame = NULL;
    uint64_t cap = 0;
    for (;;) {
        n_result r;
        Py_BEGIN_ALLOW_THREADS
        r = n_channel_take(channel, false, NULL, &frame, &cap);
        Py_END_ALLOW_THREADS
        if (r == -N_ERR_NOT_READY) {
            if (channel_wait(channel) < 0) {
                n_free(frame);
                return NULL;
            }
            continue;
        }
        if (r == -N_ERR_CLOSED) {
            n_free(frame);
            PyErr_SetNone(PyExc_EOFError);
            return NULL;
        }
        if (r < 0) {
            n_free(frame);
            return raise_result(r);
        }
        if (!n_frame_fits(frame, (uint64_t)r)) {
            n_free(frame);
            return raise_result(-N_ERR_CORRUPT);
        }
        PyObject *carried = PyList_New(0);
        if (carried == NULL) {
            n_frame_close(frame, (uint64_t)r);
            n_free(frame);
            return NULL;
        }
        const n_handle *hs = n_frame_handles(frame);
        for (uint64_t i = 0; i < frame->handle_count; i++) {
            PyObject *hobj = PyLong_FromLongLong(hs[i]);
            if (hobj == NULL || PyList_Append(carried, hobj) < 0) {
                Py_XDECREF(hobj);
                for (uint64_t k = i; k < frame->handle_count; k++) {
                    if (hs[k] > 0) n_handle_close(hs[k]);
                }
                for (Py_ssize_t j = 0; j < PyList_GET_SIZE(carried); j++) {
                    n_handle ch = (n_handle)PyLong_AsLongLong(PyList_GET_ITEM(carried, j));
                    if (ch > 0) n_handle_close(ch);
                }
                Py_DECREF(carried);
                n_free(frame);
                return NULL;
            }
            Py_DECREF(hobj);
        }

        const void *bytes_ptr = NULL;
        uint64_t bytes_len = 0;
        if (n_frame_is(frame, _PY_MP_MSG_SCHEMA) && frame->payload_bytes >= sizeof(struct mp_msg_payload)) {
            const struct mp_msg_payload *p = n_frame_payload(frame);
            if (n_frame_slice_fits(frame, p->data, 1)) {
                n_text t = n_frame_text(frame, p->data);
                bytes_ptr = t.utf8_ptr;
                bytes_len = t.byte_len;
            }
        }
        else if (n_frame_is(frame, N_COMMAND_TEXT_SCHEMA) && frame->payload_bytes >= sizeof(struct n_command_text)) {
            const struct n_command_text *t = n_frame_payload(frame);
            if (n_frame_slice_fits(frame, t->text, 1)) {
                n_text s = n_frame_text(frame, t->text);
                bytes_ptr = s.utf8_ptr;
                bytes_len = s.byte_len;
            }
        }
        if ((Py_ssize_t)bytes_len > maxsize) {
            n_free(frame);
            return Py_BuildValue("(ON)", Py_None, carried);
        }
        PyObject *data = PyBytes_FromStringAndSize((const char *)bytes_ptr, (Py_ssize_t)bytes_len);
        n_free(frame);
        if (data == NULL) {
            for (Py_ssize_t j = 0; j < PyList_GET_SIZE(carried); j++) {
                n_handle ch = (n_handle)PyLong_AsLongLong(PyList_GET_ITEM(carried, j));
                if (ch > 0) n_handle_close(ch);
            }
            Py_DECREF(carried);
            return NULL;
        }
        return Py_BuildValue("(NN)", data, carried);
    }
}

/* ---- wait ---- */

struct waited {
    PyObject *object;
    n_handle handle;
    int kind;                         /* _PY_FD_* または 0（汎用ハンドル） */
    uint64_t interest;
    bool ready;
};

static int
read_waited(bool descriptors, struct waited *out, Py_ssize_t n, PyObject *fast)
{
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *object = PySequence_Fast_GET_ITEM(fast, i);
        long long value = PyLong_AsLongLong(object);
        if (value == -1 && PyErr_Occurred()) {
            return -1;
        }
        struct waited w = {.object = object, .handle = (n_handle)value, .kind = 0,
                           .interest = N_CHANNEL_RECEIVABLE | N_EVENT_CLOSED, .ready = false};
        if (descriptors) {
            n_handle h = 0;
            int kind = 0;
            int ready = _Py_fd_poll((int)value, &h, &kind);
            if (ready < 0) {
                PyErr_SetFromErrno(PyExc_OSError);
                return -1;
            }
            w.handle = h;
            w.kind = kind;
            w.ready = (ready & (_PY_POLL_READ | _PY_POLL_CLOSED)) != 0;
            w.interest = (kind == _PY_FD_TCP || kind == _PY_FD_UDP)
                         ? (N_SOCKET_RECEIVABLE | N_EVENT_CLOSED)
                         : (N_CHANNEL_RECEIVABLE | N_EVENT_CLOSED);
        }
        else {
            if (_Py_nocturne_handle_type_is(w.handle, N_TYPE_PROCESS)) {
                w.interest = N_PROCESS_ENDED;
            }
            else if (_Py_nocturne_handle_type_is(w.handle, N_TYPE_TCP) ||
                     _Py_nocturne_handle_type_is(w.handle, N_TYPE_UDP)) {
                w.interest = N_SOCKET_RECEIVABLE | N_EVENT_CLOSED;
            }
            else if (_Py_nocturne_handle_type_is(w.handle, N_TYPE_CHANNEL)) {
                w.interest = N_CHANNEL_RECEIVABLE | N_EVENT_CLOSED;
            }
            else {
                raise_result(-N_ERR_NO_HANDLE);
                return -1;
            }
        }
        out[i] = w;
    }
    return 0;
}

static PyObject *
ready_objects(const struct waited *list, Py_ssize_t from, Py_ssize_t to)
{
    PyObject *result = PyList_New(0);
    for (Py_ssize_t i = from; result != NULL && i < to; i++) {
        if (list[i].ready && PyList_Append(result, list[i].object) < 0) {
            Py_CLEAR(result);
        }
    }
    return result;
}

static PyObject *
mp_wait(PyObject *module, PyObject *args)
{
    PyObject *handles_object, *descriptors_object, *timeout = Py_None;
    if (!PyArg_ParseTuple(args, "OO|O:wait", &handles_object, &descriptors_object, &timeout)) {
        return NULL;
    }
    uint64_t deadline;
    if (deadline_of(timeout, &deadline) < 0) {
        return NULL;
    }
    PyObject *result = NULL;
    PyObject *hfast = PySequence_Fast(handles_object, "handles must be a sequence");
    PyObject *dfast = hfast == NULL ? NULL : PySequence_Fast(descriptors_object, "descriptors must be a sequence");
    struct waited *list = NULL;
    struct n_completion *events = NULL;
    n_handle cq = 0;
    if (dfast == NULL) {
        goto done;
    }
    Py_ssize_t nh = PySequence_Fast_GET_SIZE(hfast), nd = PySequence_Fast_GET_SIZE(dfast);
    Py_ssize_t n = nh + nd;
    list = PyMem_New(struct waited, n > 0 ? n : 1);
    events = PyMem_New(struct n_completion, n + 2);
    if (list == NULL || events == NULL) {
        PyErr_NoMemory();
        goto done;
    }
    if (read_waited(false, list, nh, hfast) < 0 || read_waited(true, list + nh, nd, dfast) < 0) {
        goto done;
    }
    n_result created = _Py_nocturne_cq_create(&cq);
    if (created < 0) {
        cq = 0;
        raise_result(created);
        goto done;
    }
    bool ready_now = false;
    for (Py_ssize_t i = 0; i < n; i++) {
        if (list[i].ready) {
            ready_now = true;
        }
        if (list[i].handle <= 0) {
            continue;
        }
        n_result watched = n_handle_watch(list[i].handle, list[i].interest, cq, (uint64_t)i);
        if (watched < 0) {
            raise_result(watched);
            goto done;
        }
        if (_Py_nocturne_handle_ready_now(list[i].handle, list[i].kind, list[i].interest) != 0) {
            list[i].ready = true;
            ready_now = true;
        }
    }
    if (!ready_now) {
        for (;;) {
            n_result got;
            Py_BEGIN_ALLOW_THREADS
            got = _PyOS_NocturneWaitEvents(cq, events, (uint64_t)(n + 2), deadline);
            Py_END_ALLOW_THREADS
            if (got == -N_ERR_CANCELLED) {
                if (PyErr_CheckSignals() < 0) {
                    goto done;
                }
                continue;
            }
            if (got < 0) {
                raise_result(got);
                goto done;
            }
            for (n_result i = 0; i < got; i++) {
                if (events[i].key < (uint64_t)n && (events[i].info & list[events[i].key].interest)) {
                    list[events[i].key].ready = true;
                }
            }
            break;
        }
    }
    PyObject *ready_handles = ready_objects(list, 0, nh);
    PyObject *ready_descriptors = ready_handles == NULL ? NULL : ready_objects(list, nh, n);
    if (ready_descriptors != NULL) {
        result = Py_BuildValue("(NN)", ready_handles, ready_descriptors);
    }
    else {
        Py_XDECREF(ready_handles);
    }
done:
    if (cq > 0) {
        n_handle_close(cq);
    }
    PyMem_Free(list);
    PyMem_Free(events);
    Py_XDECREF(hfast);
    Py_XDECREF(dfast);
    return result;
}

static PyMethodDef mp_functions[] = {
    {"channel_pair", mp_channel_pair, METH_NOARGS, "channel_pair()\n--\n\nA new channel's two ends."},
    {"channel_send", mp_channel_send, METH_VARARGS,
     "channel_send(handle, data, handles=(), /)\n--\n\n"
     "Send data as one NFrame message with attached handles."},
    {"channel_receive", mp_channel_receive, METH_VARARGS,
     "channel_receive(handle, maxsize=None, /)\n--\n\n"
     "The next message and its attached handles: (data, handles).\n"
     "data is None for a message longer than maxsize, which is dropped."},
    {"wait", mp_wait, METH_VARARGS,
     "wait(handles, descriptors, timeout=None, /)\n--\n\n"
     "Wait until handles or descriptors are ready: (ready handles, ready descriptors)."},
    {NULL, NULL}
};

static int
mp_exec(PyObject *module)
{
    module_state *state = get_state(module);
    state->semlock_type = (PyTypeObject *)PyType_FromModuleAndSpec(module, &semlock_spec, NULL);
    if (state->semlock_type == NULL) {
        return -1;
    }
    PyObject *max = PyLong_FromLong(INT_MAX);
    if (max == NULL) {
        return -1;
    }
    int r = PyDict_SetItemString(state->semlock_type->tp_dict, "SEM_VALUE_MAX", max);
    Py_DECREF(max);
    if (r < 0 || PyModule_AddType(module, state->semlock_type) < 0) {
        return -1;
    }
    state->shared_type = (PyTypeObject *)PyType_FromModuleAndSpec(module, &shared_spec, NULL);
    if (state->shared_type == NULL || PyModule_AddType(module, state->shared_type) < 0) {
        return -1;
    }
    PyObject *flags = PyDict_New();
    if (flags == NULL || PyModule_Add(module, "flags", flags) < 0) {
        return -1;
    }
    return PyModule_AddIntConstant(module, "PAGESIZE", (long)n_memory_page_bytes());
}

static int
mp_traverse(PyObject *module, visitproc visit, void *arg)
{
    module_state *state = get_state(module);
    Py_VISIT(state->semlock_type);
    Py_VISIT(state->shared_type);
    return 0;
}

static int
mp_clear(PyObject *module)
{
    module_state *state = get_state(module);
    Py_CLEAR(state->semlock_type);
    Py_CLEAR(state->shared_type);
    return 0;
}

static void
mp_free(void *module)
{
    (void)mp_clear((PyObject *)module);
}

static PyModuleDef_Slot mp_slots[] = {
    {Py_mod_exec, mp_exec},
    {Py_mod_multiple_interpreters, Py_MOD_PER_INTERPRETER_GIL_SUPPORTED},
    {Py_mod_gil, Py_MOD_GIL_NOT_USED},
    {0, NULL}
};

static struct PyModuleDef mp_module = {
    PyModuleDef_HEAD_INIT,
    .m_name = "_multiprocessing",
    .m_doc = "multiprocessing's native half on Nocturne.",
    .m_size = sizeof(module_state),
    .m_methods = mp_functions,
    .m_slots = mp_slots,
    .m_traverse = mp_traverse,
    .m_clear = mp_clear,
    .m_free = mp_free,
};

PyMODINIT_FUNC
PyInit__multiprocessing(void)
{
    return PyModuleDef_Init(&mp_module);
}
