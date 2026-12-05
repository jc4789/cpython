/* select：Nocturne の上の Python の select モジュール。
   completion_queue（N_TYPE_COMPLETION_QUEUE）+ n_handle_watch（エッジ通知）+
   watch 直後の非ブロッキング現在状態確認で、取りこぼし無く複数記述子を待機する。 */
#include "Python.h"
#include "pycore_signal.h"        // _PyOS_NocturneWaitEvents()
#include "pycore_time.h"          // _PyTime_FromSecondsObject()
#include "descriptors.h"

#include <errno.h>
#include <nocturne/net.h>
#include <stdbool.h>
#include <stdlib.h>

struct entry {
    PyObject *object;             /* 呼び手の並びから借りる */
    int ready;                    /* _PY_POLL_* */
    int kind;                     /* _PY_FD_* */
    n_handle handle;              /* 0 は待つものが無い */
};

static uint64_t
poll_to_events(int kind, int poll_mask)
{
    uint64_t ev = 0;
    if (poll_mask & _PY_POLL_CLOSED) {
        ev |= N_EVENT_CLOSED;
    }
    if (kind == _PY_FD_CHANNEL) {
        if (poll_mask & _PY_POLL_READ) ev |= N_CHANNEL_RECEIVABLE;
        if (poll_mask & _PY_POLL_WRITE) ev |= N_CHANNEL_SENDABLE;
    }
    else if (kind == _PY_FD_TCP || kind == _PY_FD_UDP) {
        if (poll_mask & _PY_POLL_READ) ev |= N_SOCKET_RECEIVABLE;
        if (poll_mask & _PY_POLL_WRITE) ev |= N_SOCKET_SENDABLE;
    }
    return ev;
}

static int
events_to_poll(int kind, uint64_t ev)
{
    int p = 0;
    if (ev & N_EVENT_CLOSED) {
        p |= _PY_POLL_CLOSED | _PY_POLL_READ | _PY_POLL_WRITE;
    }
    if (kind == _PY_FD_CHANNEL) {
        if (ev & N_CHANNEL_RECEIVABLE) p |= _PY_POLL_READ;
        if (ev & N_CHANNEL_SENDABLE) p |= _PY_POLL_WRITE;
    }
    else if (kind == _PY_FD_TCP || kind == _PY_FD_UDP) {
        if (ev & N_SOCKET_RECEIVABLE) p |= _PY_POLL_READ;
        if (ev & N_SOCKET_SENDABLE) p |= _PY_POLL_WRITE;
    }
    return p;
}

static int
read_entries(PyObject *sequence, struct entry **out, Py_ssize_t *count, PyObject **fast)
{
    *fast = PySequence_Fast(sequence, "arguments 1-3 must be sequences");
    if (*fast == NULL) {
        return -1;
    }
    Py_ssize_t n = PySequence_Fast_GET_SIZE(*fast);
    struct entry *entries = PyMem_New(struct entry, n > 0 ? n : 1);
    if (entries == NULL) {
        PyErr_NoMemory();
        return -1;
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *object = PySequence_Fast_GET_ITEM(*fast, i);
        int fd = PyObject_AsFileDescriptor(object);
        if (fd < 0) {
            PyMem_Free(entries);
            return -1;
        }
        n_handle handle = 0;
        int kind = 0;
        int ready = _Py_fd_poll(fd, &handle, &kind);
        if (ready < 0) {
            PyMem_Free(entries);
            PyErr_SetFromErrno(PyExc_OSError);
            return -1;
        }
        entries[i] = (struct entry){.object = object, .ready = ready, .kind = kind, .handle = handle};
    }
    *out = entries;
    *count = n;
    return 0;
}

struct watched {
    n_handle handle;
    int kind;
    int poll_interest;
    int ready;
};

static int
by_handle(const void *a, const void *b)
{
    n_handle x = ((const struct watched *)a)->handle, y = ((const struct watched *)b)->handle;
    return x < y ? -1 : x > y;
}

static struct watched *
find_watched(struct watched *list, Py_ssize_t count, n_handle handle)
{
    struct watched key = {.handle = handle};
    return bsearch(&key, list, (size_t)count, sizeof *list, by_handle);
}

static PyObject *
ready_list(const struct entry *entries, Py_ssize_t count, struct watched *list,
           Py_ssize_t watched, int mask)
{
    PyObject *result = PyList_New(0);
    for (Py_ssize_t i = 0; result != NULL && i < count; i++) {
        int ready = entries[i].ready;
        if (entries[i].handle > 0) {
            struct watched *w = find_watched(list, watched, entries[i].handle);
            if (w != NULL) {
                ready |= w->ready;
            }
        }
        if ((ready & mask) && PyList_Append(result, entries[i].object) < 0) {
            Py_CLEAR(result);
        }
    }
    return result;
}

static PyObject *
select_select(PyObject *module, PyObject *args)
{
    PyObject *rlist, *wlist, *xlist, *timeout_object = Py_None;
    if (!PyArg_UnpackTuple(args, "select", 3, 4, &rlist, &wlist, &xlist, &timeout_object)) {
        return NULL;
    }
    uint64_t deadline = N_CLOCK_NEVER;
    if (timeout_object != Py_None) {
        PyTime_t timeout;
        if (_PyTime_FromSecondsObject(&timeout, timeout_object, _PyTime_ROUND_TIMEOUT) < 0) {
            if (PyErr_ExceptionMatches(PyExc_TypeError)) {
                PyErr_SetString(PyExc_TypeError, "timeout must be a float or None");
            }
            return NULL;
        }
        if (timeout < 0) {
            PyErr_SetString(PyExc_ValueError, "timeout must be non-negative");
            return NULL;
        }
        deadline = timeout == 0 ? 0 : n_clock_after((uint64_t)timeout);
    }

    PyObject *result = NULL;
    PyObject *rfast = NULL, *wfast = NULL, *xfast = NULL;
    struct entry *r = NULL, *w = NULL, *x = NULL;
    Py_ssize_t nr = 0, nw = 0, nx = 0;
    struct watched *list = NULL;
    struct n_completion *events = NULL;
    n_handle cq = 0;
    if (read_entries(rlist, &r, &nr, &rfast) < 0 || read_entries(wlist, &w, &nw, &wfast) < 0 ||
        read_entries(xlist, &x, &nx, &xfast) < 0) {
        goto done;
    }

    list = PyMem_New(struct watched, nr + nw + 1);
    events = PyMem_New(struct n_completion, nr + nw + 2);
    if (list == NULL || events == NULL) {
        PyErr_NoMemory();
        goto done;
    }
    Py_ssize_t count = 0;
    bool ready_now = false;
    for (Py_ssize_t i = 0; i < nr; i++) {
        ready_now |= (r[i].ready & (_PY_POLL_READ | _PY_POLL_CLOSED)) != 0;
        if (r[i].handle > 0) {
            list[count++] = (struct watched){.handle = r[i].handle, .kind = r[i].kind,
                                             .poll_interest = _PY_POLL_READ | _PY_POLL_CLOSED};
        }
    }
    for (Py_ssize_t i = 0; i < nw; i++) {
        ready_now |= (w[i].ready & (_PY_POLL_WRITE | _PY_POLL_CLOSED)) != 0;
        if (w[i].handle > 0) {
            list[count++] = (struct watched){.handle = w[i].handle, .kind = w[i].kind,
                                             .poll_interest = _PY_POLL_WRITE | _PY_POLL_CLOSED};
        }
    }
    qsort(list, (size_t)count, sizeof *list, by_handle);
    Py_ssize_t distinct = 0;
    for (Py_ssize_t i = 0; i < count; i++) {
        if (distinct > 0 && list[distinct - 1].handle == list[i].handle) {
            list[distinct - 1].poll_interest |= list[i].poll_interest;
        }
        else {
            list[distinct++] = list[i];
        }
    }

    n_result created = _Py_nocturne_cq_create((uint64_t)(distinct + 4), &cq);
    if (created < 0) {
        cq = 0;
        errno = (int)-created;
        PyErr_SetFromErrno(PyExc_OSError);
        goto done;
    }
    for (Py_ssize_t i = 0; i < distinct; i++) {
        uint64_t ev_mask = poll_to_events(list[i].kind, list[i].poll_interest);
        n_result watched = n_handle_watch(list[i].handle, ev_mask, cq, (uint64_t)i);
        if (watched < 0) {
            errno = (int)-watched;
            PyErr_SetFromErrno(PyExc_OSError);
            goto done;
        }
        /* エッジ通知取りこぼし防止：watch 直後に現在状態を非ブロッキング確認 */
        uint64_t now = _Py_nocturne_handle_ready_now(list[i].handle, list[i].kind, ev_mask);
        if (now != 0) {
            list[i].ready |= events_to_poll(list[i].kind, now);
            ready_now = true;
        }
    }

    uint64_t until = ready_now ? 0 : deadline;
    if (!ready_now) {
        for (;;) {
            n_result got;
            Py_BEGIN_ALLOW_THREADS
            got = _PyOS_NocturneWaitEvents(cq, events, (uint64_t)(distinct + 2), until);
            Py_END_ALLOW_THREADS
            if (got == -N_ERR_CANCELLED) {
                if (PyErr_CheckSignals() < 0) {
                    goto done;
                }
                continue;
            }
            if (got < 0) {
                errno = (int)-got;
                PyErr_SetFromErrno(PyExc_OSError);
                goto done;
            }
            for (n_result i = 0; i < got; i++) {
                if (events[i].key < (uint64_t)distinct) {
                    list[events[i].key].ready |= events_to_poll(list[events[i].key].kind, events[i].info);
                }
            }
            break;
        }
    }
    PyObject *readable = ready_list(r, nr, list, distinct, _PY_POLL_READ | _PY_POLL_CLOSED);
    PyObject *writable = readable == NULL ? NULL
                         : ready_list(w, nw, list, distinct, _PY_POLL_WRITE | _PY_POLL_CLOSED);
    if (writable != NULL) {
        result = Py_BuildValue("(NN[])", readable, writable);
    }
    else {
        Py_XDECREF(readable);
    }
done:
    if (cq > 0) {
        n_handle_close(cq);
    }
    PyMem_Free(list);
    PyMem_Free(events);
    PyMem_Free(r);
    PyMem_Free(w);
    PyMem_Free(x);
    Py_XDECREF(rfast);
    Py_XDECREF(wfast);
    Py_XDECREF(xfast);
    return result;
}

static PyMethodDef select_functions[] = {
    {"select", select_select, METH_VARARGS,
     "select(rlist, wlist, xlist, timeout=None, /)\n--\n\n"
     "Wait until one or more file descriptors are ready for some kind of I/O.\n\n"
     "The first three arguments are iterables of file descriptors to be waited for:\n"
     "rlist -- wait until ready for reading\n"
     "wlist -- wait until ready for writing\n"
     "xlist -- wait for an \"exceptional condition\"\n"
     "If only one kind of condition is required, pass [] for the other lists.\n\n"
     "A file descriptor is either a socket or file object, or a small integer\n"
     "gotten from a fileno() method call on one of those.\n\n"
     "The optional 4th argument specifies a timeout in seconds; it may be\n"
     "a floating-point number to specify fractions of seconds.  If it is absent\n"
     "or None, the call will never time out.\n\n"
     "The return value is a tuple of three lists corresponding to the first three\n"
     "arguments; each contains the subset of the corresponding file descriptors\n"
     "that are ready.  The system has no exceptional conditions: the third list\n"
     "is always empty."},
    {NULL, NULL}
};

static int
select_exec(PyObject *module)
{
    return PyModule_AddObjectRef(module, "error", PyExc_OSError);
}

static PyModuleDef_Slot select_slots[] = {
    {Py_mod_exec, select_exec},
    {Py_mod_multiple_interpreters, Py_MOD_PER_INTERPRETER_GIL_SUPPORTED},
    {Py_mod_gil, Py_MOD_GIL_NOT_USED},
    {0, NULL}
};

static struct PyModuleDef selectmodule = {
    PyModuleDef_HEAD_INIT,
    .m_name = "select",
    .m_doc = "This module supports asynchronous I/O on multiple file descriptors.",
    .m_size = 0,
    .m_methods = select_functions,
    .m_slots = select_slots,
};

PyMODINIT_FUNC
PyInit_select(void)
{
    return PyModuleDef_Init(&selectmodule);
}
