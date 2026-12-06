/* _nocturne: Nocturne の os モジュールネイティブ層（64 bit ABI）。
   Lib/os.py、Lib/nocturnepath.py、Lib/subprocess.py、Lib/multiprocessing/* が利用する。 */
#include "Python.h"
#include "pycore_call.h"          // _PyObject_CallNoArgs()
#include "pycore_fileutils.h"     // _Py_read(), _Py_write(), _Py_fstat_noraise()
#include "pycore_object.h"        // _PyObject_LookupSpecial()
#include "pycore_pylifecycle.h"   // _PyOS_URandom()
#include "pycore_pymem.h"         // _PyMem_RawStrdup()
#include "pycore_signal.h"        // _PyOS_NocturneWait()
#include "pycore_time.h"          // _PyTime_ObjectToTimespec()
#include "descriptors.h"
#include "cmd_io.h"

#include <errno.h>
#include <nocturne/core/job.h>
#include <nocturne/core/session.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4

static uint64_t
align8(uint64_t n)
{
    return (n + 7ull) & ~7ull;
}

static n_text
ntext_cstr(const char *s)
{
    return (n_text){(const uint8_t *)s, s ? strlen(s) : 0};
}

typedef struct {
    PyTypeObject *StatResultType;
    PyTypeObject *TerminalSizeType;
    PyTypeObject *AppEndType;
    PyTypeObject *DirEntryType;
    PyTypeObject *ScandirIteratorType;
} nocturne_state;

static struct PyModuleDef nocturnemodule;

static inline nocturne_state *
get_state(PyObject *module)
{
    void *state = PyModule_GetState(module);
    assert(state != NULL);
    return (nocturne_state *)state;
}

static nocturne_state *
type_state(PyObject *op)
{
    PyObject *module = PyType_GetModuleByDef(Py_TYPE(op), &nocturnemodule);
    return module == NULL ? NULL : get_state(module);
}

/* ---- 失敗 ---- */

static PyObject *
raise_result(n_result r, PyObject *filename)
{
    errno = (int)(r < 0 ? -r : r);
    return PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError, filename);
}

static PyObject *
raise_result2(n_result r, PyObject *filename, PyObject *filename2)
{
    errno = (int)(r < 0 ? -r : r);
    return PyErr_SetFromErrnoWithFilenameObjects(PyExc_OSError, filename, filename2);
}

static int
dir_fd_unavailable(PyObject *dir_fd)
{
    if (dir_fd != NULL && dir_fd != Py_None) {
        PyErr_SetString(PyExc_NotImplementedError, "dir_fd unavailable on this platform");
        return -1;
    }
    return 0;
}

/* ---- パス引数 ---- */

typedef struct {
    bool nullable;
    bool allow_fd;
    PyObject *object;
    PyObject *bytes;
    const char *narrow;
    int fd;
    bool is_bytes;
} path_arg;

#define PATH_ARG(nullable_, allow_fd_) \
    {.nullable = (nullable_), .allow_fd = (allow_fd_), .narrow = ".", .fd = -1}

static void
path_clear(path_arg *path)
{
    Py_CLEAR(path->object);
    Py_CLEAR(path->bytes);
}

PyObject *
PyOS_FSPath(PyObject *path)
{
    if (PyUnicode_Check(path) || PyBytes_Check(path)) {
        return Py_NewRef(path);
    }
    PyObject *func = _PyObject_LookupSpecial(path, &_Py_ID(__fspath__));
    if (func == NULL || func == Py_None) {
        Py_XDECREF(func);
        if (PyErr_Occurred()) {
            return NULL;
        }
        return PyErr_Format(PyExc_TypeError, "expected str, bytes or os.PathLike object, not %.200s",
                            _PyType_Name(Py_TYPE(path)));
    }
    PyObject *repr = _PyObject_CallNoArgs(func);
    Py_DECREF(func);
    if (repr == NULL) {
        return NULL;
    }
    if (!(PyUnicode_Check(repr) || PyBytes_Check(repr))) {
        PyErr_Format(PyExc_TypeError, "expected %.200s.__fspath__() to return str or bytes, not %.200s",
                     _PyType_Name(Py_TYPE(path)), _PyType_Name(Py_TYPE(repr)));
        Py_DECREF(repr);
        return NULL;
    }
    return repr;
}

static PyObject *
nocturne_fspath(PyObject *module, PyObject *path)
{
    return PyOS_FSPath(path);
}

static int
path_converter(PyObject *o, void *p)
{
    path_arg *path = p;
    if (o == NULL) {
        path_clear(path);
        return 1;
    }
    path->object = Py_NewRef(o);
    if (o == Py_None) {
        if (!path->nullable) {
            PyErr_SetString(PyExc_TypeError, "path should be string, bytes or os.PathLike, not NoneType");
            path_clear(path);
            return 0;
        }
        return Py_CLEANUP_SUPPORTED;
    }
    if (path->allow_fd && PyIndex_Check(o)) {
        int fd = PyLong_AsInt(o);
        if (fd == -1 && PyErr_Occurred()) {
            path_clear(path);
            return 0;
        }
        path->fd = fd;
        return Py_CLEANUP_SUPPORTED;
    }
    PyObject *fs = PyOS_FSPath(o);
    if (fs == NULL) {
        path_clear(path);
        return 0;
    }
    path->is_bytes = PyBytes_Check(fs);
    int ok = PyUnicode_FSConverter(fs, &path->bytes);
    Py_DECREF(fs);
    if (!ok) {
        path_clear(path);
        return 0;
    }
    path->narrow = PyBytes_AS_STRING(path->bytes);
    return Py_CLEANUP_SUPPORTED;
}

static int
path_complete(const path_arg *path, char out[_PY_PATH_MAX])
{
    if (_Py_complete_path(path->narrow, out) < 0) {
        PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError, path->object);
        return -1;
    }
    return 0;
}

static PyObject *
path_name(const path_arg *path, const char *name, size_t length)
{
    if (path->is_bytes) {
        return PyBytes_FromStringAndSize(name, (Py_ssize_t)length);
    }
    return PyUnicode_DecodeFSDefaultAndSize(name, (Py_ssize_t)length);
}

/* ---- stat_result / terminal_size ---- */

static PyStructSequence_Field stat_result_fields[] = {
    {"st_mode", "S_IFDIR for a node, S_IFREG for a file"},
    {"st_ino", "the entry's node_id on the volume"},
    {"st_dev", "0"},
    {"st_nlink", "1"},
    {"st_uid", "0"},
    {"st_gid", "0"},
    {"st_size", "total size, in bytes"},
    {NULL, "integer time of last modification"},
    {NULL, "integer time of last modification"},
    {NULL, "integer time of last modification"},
    {"st_atime", "time of last modification"},
    {"st_mtime", "time of last modification"},
    {"st_ctime", "time of last modification"},
    {"st_atime_ns", "time of last modification in nanoseconds"},
    {"st_mtime_ns", "time of last modification in nanoseconds"},
    {"st_ctime_ns", "time of last modification in nanoseconds"},
    {NULL}
};

static PyStructSequence_Desc stat_result_desc = {
    "os.stat_result",
    "stat_result: Result from stat, fstat, or lstat.",
    stat_result_fields,
    10
};

static PyStructSequence_Field terminal_size_fields[] = {
    {"columns", "width of the terminal window in characters"},
    {"lines", "height of the terminal window in characters"},
    {NULL}
};

static PyStructSequence_Desc terminal_size_desc = {
    "os.terminal_size",
    "A tuple of (columns, lines) for holding terminal window size",
    terminal_size_fields,
    2
};

static int
stat_set_time(PyObject *v, int index, int64_t seconds, int nanoseconds)
{
    __int128 total = (__int128)seconds * 1000000000 + nanoseconds;
    PyObject *integer = PyLong_FromLongLong(seconds);
    PyObject *real = PyFloat_FromDouble((double)seconds + nanoseconds * 1e-9);
    PyObject *ns = PyLong_FromNativeBytes(&total, sizeof total, -1);
    PyStructSequence_SET_ITEM(v, index, integer);
    PyStructSequence_SET_ITEM(v, index + 3, real);
    PyStructSequence_SET_ITEM(v, index + 6, ns);
    return integer && real && ns ? 0 : -1;
}

static PyObject *
stat_result_make(nocturne_state *state, const struct _Py_stat_struct *st)
{
    PyObject *v = PyStructSequence_New(state->StatResultType);
    if (v == NULL) {
        return NULL;
    }
    PyObject *items[] = {
        PyLong_FromUnsignedLong(st->st_mode),
        PyLong_FromUnsignedLongLong(st->st_ino),
        PyLong_FromUnsignedLongLong(st->st_dev),
        PyLong_FromLong(st->st_nlink),
        PyLong_FromUnsignedLong(st->st_uid),
        PyLong_FromUnsignedLong(st->st_gid),
        PyLong_FromLongLong(st->st_size),
    };
    bool failed = false;
    for (int i = 0; i < (int)Py_ARRAY_LENGTH(items); i++) {
        PyStructSequence_SET_ITEM(v, i, items[i]);
        failed |= items[i] == NULL;
    }
    failed |= stat_set_time(v, 7, st->st_atime, st->st_atime_nsec) < 0;
    failed |= stat_set_time(v, 8, st->st_mtime, st->st_mtime_nsec) < 0;
    failed |= stat_set_time(v, 9, st->st_ctime, st->st_ctime_nsec) < 0;
    if (failed) {
        Py_DECREF(v);
        return NULL;
    }
    return v;
}

static PyObject *
stat_result_of_entry(nocturne_state *state, const struct _Py_nocturne_entry *entry)
{
    struct _Py_stat_struct st;
    _Py_entry_stat(entry, &st);
    return stat_result_make(state, &st);
}

/* ---- 環境（プロセス内の os.environ と Python 親子間の引き継ぎ） ---- */

static struct {
    PyMutex lock;
    char **strings;
    size_t count;
} environment;

static int
environment_own(void)
{
    if (environment.strings != NULL) {
        return 0;
    }
    size_t count = _Py_nocturne_initial_env_count();
    char **strings = PyMem_RawCalloc(count + 1, sizeof *strings);
    if (strings == NULL) {
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        const char *kv = _Py_nocturne_initial_env_at(i);
        size_t len = kv ? strlen(kv) : 0;
        strings[i] = PyMem_RawMalloc(len + 1);
        if (strings[i] == NULL) {
            for (size_t k = 0; k < i; k++) PyMem_RawFree(strings[k]);
            PyMem_RawFree(strings);
            return -1;
        }
        if (len > 0) memcpy(strings[i], kv, len);
        strings[i][len] = '\0';
    }
    environment.strings = strings;
    environment.count = count;
    return 0;
}

static size_t
environment_find(const char *name, size_t length)
{
    size_t i = 0;
    while (i < environment.count
           && !(strncmp(environment.strings[i], name, length) == 0 && environment.strings[i][length] == '=')) {
        i++;
    }
    return i;
}

static PyObject *
environment_snapshot(void)
{
    PyObject *list = PyList_New(0);
    if (list == NULL) {
        return NULL;
    }
    PyMutex_Lock(&environment.lock);
    if (environment_own() < 0) {
        PyMutex_Unlock(&environment.lock);
        Py_DECREF(list);
        return PyErr_NoMemory();
    }
    char *const *strings = environment.strings;
    for (size_t i = 0; strings[i] != NULL; i++) {
        PyObject *b = PyBytes_FromString(strings[i]);
        if (b == NULL || PyList_Append(list, b) < 0) {
            Py_XDECREF(b);
            Py_CLEAR(list);
            break;
        }
        Py_DECREF(b);
    }
    PyMutex_Unlock(&environment.lock);
    return list;
}

static int
environment_check_name(const char *name)
{
    if (name[0] == '\0' || strchr(name, '=') != NULL) {
        PyErr_SetString(PyExc_ValueError, "illegal environment variable name");
        return -1;
    }
    return 0;
}

static PyObject *
nocturne_putenv(PyObject *module, PyObject *args)
{
    PyObject *name = NULL, *value = NULL;
    if (!PyArg_ParseTuple(args, "O&O&:putenv", PyUnicode_FSConverter, &name, PyUnicode_FSConverter, &value)) {
        Py_XDECREF(name);
        return NULL;
    }
    PyObject *result = NULL;
    const char *n = PyBytes_AS_STRING(name), *v = PyBytes_AS_STRING(value);
    if (environment_check_name(n) < 0) {
        goto done;
    }
    size_t nlen = strlen(n), vlen = strlen(v);
    char *string = PyMem_RawMalloc(nlen + vlen + 2);
    if (string == NULL) {
        PyErr_NoMemory();
        goto done;
    }
    memcpy(string, n, nlen);
    string[nlen] = '=';
    memcpy(string + nlen + 1, v, vlen + 1);
    PyMutex_Lock(&environment.lock);
    if (environment_own() < 0) {
        PyMutex_Unlock(&environment.lock);
        PyMem_RawFree(string);
        PyErr_NoMemory();
        goto done;
    }
    size_t i = environment_find(n, nlen);
    if (i < environment.count) {
        char *old = environment.strings[i];
        environment.strings[i] = string;
        PyMem_RawFree(old);
    }
    else {
        char **grown = PyMem_RawMalloc((environment.count + 2) * sizeof *grown);
        if (grown == NULL) {
            PyMutex_Unlock(&environment.lock);
            PyMem_RawFree(string);
            PyErr_NoMemory();
            goto done;
        }
        memcpy(grown, environment.strings, environment.count * sizeof *grown);
        grown[environment.count] = string;
        grown[environment.count + 1] = NULL;
        char **old = environment.strings;
        environment.strings = grown;
        environment.count++;
        PyMem_RawFree(old);
    }
    PyMutex_Unlock(&environment.lock);
    result = Py_None;
done:
    Py_DECREF(name);
    Py_DECREF(value);
    return Py_XNewRef(result);
}

static PyObject *
nocturne_unsetenv(PyObject *module, PyObject *arg)
{
    PyObject *name;
    if (!PyUnicode_FSConverter(arg, &name)) {
        return NULL;
    }
    const char *n = PyBytes_AS_STRING(name);
    if (environment_check_name(n) < 0) {
        Py_DECREF(name);
        return NULL;
    }
    size_t nlen = strlen(n);
    PyMutex_Lock(&environment.lock);
    if (environment_own() < 0) {
        PyMutex_Unlock(&environment.lock);
        Py_DECREF(name);
        return PyErr_NoMemory();
    }
    size_t i = environment_find(n, nlen);
    if (i < environment.count) {
        PyMem_RawFree(environment.strings[i]);
        memmove(environment.strings + i, environment.strings + i + 1,
                (environment.count - i) * sizeof *environment.strings);
        environment.count--;
    }
    PyMutex_Unlock(&environment.lock);
    Py_DECREF(name);
    Py_RETURN_NONE;
}

static PyObject *
environ_dict(void)
{
    PyObject *dict = PyDict_New();
    PyObject *strings = environment_snapshot();
    if (dict == NULL || strings == NULL) {
        Py_XDECREF(dict);
        Py_XDECREF(strings);
        return NULL;
    }
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(strings); i++) {
        const char *s = PyBytes_AS_STRING(PyList_GET_ITEM(strings, i));
        const char *eq = strchr(s, '=');
        if (eq == NULL || eq == s) {
            continue;
        }
        PyObject *k = PyBytes_FromStringAndSize(s, eq - s);
        PyObject *v = PyBytes_FromString(eq + 1);
        int r = k && v ? PyDict_SetDefaultRef(dict, k, v, NULL) : -1;
        Py_XDECREF(k);
        Py_XDECREF(v);
        if (r < 0) {
            Py_DECREF(strings);
            Py_DECREF(dict);
            return NULL;
        }
    }
    Py_DECREF(strings);
    return dict;
}

/* ---- ストア項目操作 ---- */

static PyObject *
nocturne_stat_impl(PyObject *module, path_arg *path)
{
    struct _Py_stat_struct st;
    int r;
    Py_BEGIN_ALLOW_THREADS
    r = path->fd >= 0 ? _Py_fstat_noraise(path->fd, &st) : _Py_path_stat(path->narrow, &st);
    Py_END_ALLOW_THREADS
    if (r < 0) {
        return PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError, path->object);
    }
    return stat_result_make(get_state(module), &st);
}

static PyObject *
nocturne_stat(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "dir_fd", "follow_symlinks", NULL};
    path_arg path = PATH_ARG(false, true);
    PyObject *dir_fd = NULL;
    int follow = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&|$Op:stat", keywords, path_converter, &path, &dir_fd,
                                     &follow)) {
        return NULL;
    }
    PyObject *result = dir_fd_unavailable(dir_fd) < 0 ? NULL : nocturne_stat_impl(module, &path);
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_lstat(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "dir_fd", NULL};
    path_arg path = PATH_ARG(false, false);
    PyObject *dir_fd = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&|$O:lstat", keywords, path_converter, &path, &dir_fd)) {
        return NULL;
    }
    PyObject *result = dir_fd_unavailable(dir_fd) < 0 ? NULL : nocturne_stat_impl(module, &path);
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_fstat(PyObject *module, PyObject *arg)
{
    int fd = PyLong_AsInt(arg);
    if (fd == -1 && PyErr_Occurred()) {
        return NULL;
    }
    struct _Py_stat_struct st;
    if (_Py_fstat(fd, &st) < 0) {
        return NULL;
    }
    return stat_result_make(get_state(module), &st);
}

static PyObject *
nocturne_listdir(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", NULL};
    path_arg path = PATH_ARG(true, false);
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "|O&:listdir", keywords, path_converter, &path)) {
        return NULL;
    }
    PyObject *result = NULL;
    char folder[_PY_PATH_MAX];
    struct _Py_nocturne_entry *entries = NULL;
    n_result count = 0;
    if (path_complete(&path, folder) < 0) {
        goto done;
    }
    Py_BEGIN_ALLOW_THREADS
    count = _Py_folder_list(folder, &entries);
    Py_END_ALLOW_THREADS
    if (count < 0) {
        raise_result(count, path.object);
        goto done;
    }
    result = PyList_New(count);
    for (n_result i = 0; result != NULL && i < count; i++) {
        PyObject *name = path_name(&path, entries[i].name, strlen(entries[i].name));
        if (name == NULL) {
            Py_CLEAR(result);
            break;
        }
        PyList_SET_ITEM(result, i, name);
    }
    PyMem_RawFree(entries);
done:
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_mkdir(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "mode", "dir_fd", NULL};
    path_arg path = PATH_ARG(false, false);
    int mode = 0777;
    PyObject *dir_fd = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&|i$O:mkdir", keywords, path_converter, &path, &mode,
                                     &dir_fd)) {
        return NULL;
    }
    PyObject *result = NULL;
    char full[_PY_PATH_MAX];
    if (dir_fd_unavailable(dir_fd) == 0 && path_complete(&path, full) == 0) {
        n_result r;
        Py_BEGIN_ALLOW_THREADS
        n_handle h = 0;
        r = _Py_nocturne_store_create(full, N_STORE_ACCESS_READ | N_STORE_ACCESS_WRITE,
                                      N_STORE_OPEN_CREATE | N_STORE_OPEN_NEW, "node_general", &h);
        if (r >= 0 && h > 0) {
            n_handle_close(h);
        }
        Py_END_ALLOW_THREADS
        result = r < 0 ? raise_result(r, path.object) : Py_NewRef(Py_None);
    }
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_make_node(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "node_type", "exist_ok", NULL};
    path_arg path = PATH_ARG(false, false);
    const char *node_type = NULL;
    int exist_ok = 0;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&s|p:make_node", keywords,
                                     path_converter, &path, &node_type, &exist_ok)) {
        return NULL;
    }
    PyObject *result = NULL;
    char full[_PY_PATH_MAX];
    if (path_complete(&path, full) == 0) {
        n_result r;
        uint64_t open_flags = N_STORE_OPEN_CREATE | (exist_ok ? 0 : N_STORE_OPEN_NEW);
        Py_BEGIN_ALLOW_THREADS
        n_handle h = 0;
        r = _Py_nocturne_store_create(full, N_STORE_ACCESS_READ | N_STORE_ACCESS_WRITE,
                                      open_flags, node_type, &h);
        if (r >= 0 && h > 0) {
            n_handle_close(h);
        }
        Py_END_ALLOW_THREADS
        result = r < 0 ? raise_result(r, path.object) : Py_NewRef(Py_None);
    }
    path_clear(&path);
    return result;
}

static PyObject *
remove_entry(PyObject *args, PyObject *kwargs, const char *format, bool expect_file)
{
    static char *keywords[] = {"path", "dir_fd", NULL};
    path_arg path = PATH_ARG(false, false);
    PyObject *dir_fd = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, format, keywords, path_converter, &path, &dir_fd)) {
        return NULL;
    }
    PyObject *result = NULL;
    char full[_PY_PATH_MAX];
    if (dir_fd_unavailable(dir_fd) == 0 && path_complete(&path, full) == 0) {
        struct _Py_nocturne_entry entry;
        n_result r;
        Py_BEGIN_ALLOW_THREADS
        r = _Py_entry_info(full, &entry);
        if (r >= 0) {
            if (expect_file && !entry.is_file) {
                r = -EISDIR;
            }
            else if (!expect_file && entry.is_file) {
                r = -ENOTDIR;
            }
            else {
                if (!expect_file) {
                    struct _Py_nocturne_entry *kids = NULL;
                    n_result kc = _Py_folder_list(full, &kids);
                    PyMem_RawFree(kids);
                    if (kc > 0) {
                        r = -ENOTEMPTY;
                    }
                    else if (kc < 0) {
                        r = kc;
                    }
                }
                if (r >= 0) {
                    n_handle parent = 0;
                    char leaf[256];
                    r = _Py_nocturne_store_open_parent(full, N_STORE_ACCESS_WRITE, &parent, leaf);
                    if (r >= 0) {
                        struct n_store_name req = {.name = ntext_cstr(leaf)};
                        r = n_handle_call(parent, N_STORE_REMOVE, &req, sizeof req);
                        n_handle_close(parent);
                    }
                }
            }
        }
        Py_END_ALLOW_THREADS
        result = r < 0 ? raise_result(r, path.object) : Py_NewRef(Py_None);
    }
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_rmdir(PyObject *module, PyObject *args, PyObject *kwargs)
{
    return remove_entry(args, kwargs, "O&|$O:rmdir", false);
}

static PyObject *
nocturne_remove(PyObject *module, PyObject *args, PyObject *kwargs)
{
    return remove_entry(args, kwargs, "O&|$O:remove", true);
}

static PyObject *
nocturne_unlink(PyObject *module, PyObject *args, PyObject *kwargs)
{
    return remove_entry(args, kwargs, "O&|$O:unlink", true);
}

static PyObject *
move_entry(PyObject *args, PyObject *kwargs, const char *format, bool replace)
{
    static char *keywords[] = {"src", "dst", "src_dir_fd", "dst_dir_fd", NULL};
    path_arg src = PATH_ARG(false, false), dst = PATH_ARG(false, false);
    PyObject *src_dir_fd = NULL, *dst_dir_fd = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, format, keywords, path_converter, &src, path_converter, &dst,
                                     &src_dir_fd, &dst_dir_fd)) {
        return NULL;
    }
    PyObject *result = NULL;
    char from[_PY_PATH_MAX], to[_PY_PATH_MAX];
    if (dir_fd_unavailable(src_dir_fd) == 0 && dir_fd_unavailable(dst_dir_fd) == 0
        && path_complete(&src, from) == 0 && path_complete(&dst, to) == 0) {
        n_result r;
        Py_BEGIN_ALLOW_THREADS
        n_handle sp = 0, dp = 0;
        char sleaf[256], dleaf[256];
        r = _Py_nocturne_store_open_parent(from, N_STORE_ACCESS_WRITE, &sp, sleaf);
        if (r >= 0) {
            r = _Py_nocturne_store_open_parent(to, N_STORE_ACCESS_WRITE, &dp, dleaf);
            if (r >= 0) {
                struct n_store_move req = {
                    .name = ntext_cstr(sleaf),
                    .to = dp,
                    .to_name = ntext_cstr(dleaf),
                };
                r = n_handle_call(sp, replace ? N_STORE_REPLACE : N_STORE_MOVE, &req, sizeof req);
                n_handle_close(dp);
            }
            n_handle_close(sp);
        }
        Py_END_ALLOW_THREADS
        result = r < 0 ? raise_result2(r, src.object, dst.object) : Py_NewRef(Py_None);
    }
    path_clear(&src);
    path_clear(&dst);
    return result;
}

static PyObject *
nocturne_rename(PyObject *module, PyObject *args, PyObject *kwargs)
{
    return move_entry(args, kwargs, "O&O&|$OO:rename", false);
}

static PyObject *
nocturne_replace(PyObject *module, PyObject *args, PyObject *kwargs)
{
    return move_entry(args, kwargs, "O&O&|$OO:replace", true);
}

static PyObject *
nocturne_getcwd(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    char folder[_PY_PATH_MAX];
    n_result r = _Py_nocturne_getcwd(folder);
    if (r < 0) {
        return raise_result(r, NULL);
    }
    return PyUnicode_DecodeFSDefault(folder);
}

static PyObject *
nocturne_getcwdb(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    char folder[_PY_PATH_MAX];
    n_result r = _Py_nocturne_getcwd(folder);
    if (r < 0) {
        return raise_result(r, NULL);
    }
    return PyBytes_FromString(folder);
}

static PyObject *
nocturne_chdir(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", NULL};
    path_arg path = PATH_ARG(false, false);
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&:chdir", keywords, path_converter, &path)) {
        return NULL;
    }
    PyObject *result = NULL;
    n_result r;
    Py_BEGIN_ALLOW_THREADS
    r = _Py_nocturne_chdir(path.narrow);
    Py_END_ALLOW_THREADS
    result = r < 0 ? raise_result(r, path.object) : Py_NewRef(Py_None);
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_access(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "mode", "dir_fd", "effective_ids", "follow_symlinks", NULL};
    path_arg path = PATH_ARG(false, false);
    int mode, effective_ids = 0, follow = 1;
    PyObject *dir_fd = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&i|$Opp:access", keywords, path_converter, &path, &mode,
                                     &dir_fd, &effective_ids, &follow)) {
        return NULL;
    }
    PyObject *result = NULL;
    if (dir_fd_unavailable(dir_fd) == 0) {
        if (effective_ids) {
            PyErr_SetString(PyExc_NotImplementedError, "effective_ids unavailable on this platform");
        }
        else {
            struct _Py_stat_struct st;
            int r;
            Py_BEGIN_ALLOW_THREADS
            r = _Py_path_stat(path.narrow, &st);
            Py_END_ALLOW_THREADS
            result = PyBool_FromLong(r == 0);
        }
    }
    path_clear(&path);
    return result;
}

static int
utime_modified(PyObject *times, PyObject *ns, int64_t *wall)
{
    if (times != NULL && times != Py_None && ns != NULL) {
        PyErr_SetString(PyExc_ValueError, "utime: you may specify either 'times' or 'ns' but not both");
        return -1;
    }
    if (ns != NULL) {
        if (!PyTuple_Check(ns) || PyTuple_GET_SIZE(ns) != 2) {
            PyErr_SetString(PyExc_TypeError, "utime: 'ns' must be a tuple of two ints");
            return -1;
        }
        long long value = PyLong_AsLongLong(PyTuple_GET_ITEM(ns, 1));
        if (value == -1 && PyErr_Occurred()) {
            return -1;
        }
        *wall = value;
        return 0;
    }
    if (times != NULL && times != Py_None) {
        if (!PyTuple_Check(times) || PyTuple_GET_SIZE(times) != 2) {
            PyErr_SetString(PyExc_TypeError, "utime: 'times' must be either a tuple of two numbers or None");
            return -1;
        }
        time_t seconds;
        long nanoseconds;
        if (_PyTime_ObjectToTimespec(PyTuple_GET_ITEM(times, 1), &seconds, &nanoseconds, _PyTime_ROUND_FLOOR) < 0) {
            return -1;
        }
        *wall = (int64_t)seconds * 1000000000 + nanoseconds;
        return 0;
    }
    *wall = n_clock_wall();
    return 0;
}

static PyObject *
nocturne_utime(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "times", "ns", "dir_fd", "follow_symlinks", NULL};
    path_arg path = PATH_ARG(false, false);
    PyObject *times = NULL, *ns = NULL, *dir_fd = NULL;
    int follow = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&|O$OOp:utime", keywords, path_converter, &path, &times, &ns,
                                     &dir_fd, &follow)) {
        return NULL;
    }
    PyObject *result = NULL;
    char full[_PY_PATH_MAX];
    int64_t wall;
    if (dir_fd_unavailable(dir_fd) == 0 && utime_modified(times, ns, &wall) == 0 && path_complete(&path, full) == 0) {
        n_result r;
        Py_BEGIN_ALLOW_THREADS
        n_handle h = 0;
        r = _Py_nocturne_store_open(full, N_STORE_ACCESS_WRITE, &h);
        if (r >= 0) {
            r = n_handle_call(h, N_STORE_SET_MODIFIED, &wall, sizeof wall);
            n_handle_close(h);
        }
        Py_END_ALLOW_THREADS
        result = r < 0 ? raise_result(r, path.object) : Py_NewRef(Py_None);
    }
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_truncate(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "length", NULL};
    path_arg path = PATH_ARG(false, true);
    long long length;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&L:truncate", keywords, path_converter, &path, &length)) {
        return NULL;
    }
    PyObject *result = NULL;
    char full[_PY_PATH_MAX];
    if (length < 0) {
        errno = EINVAL;
        PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError, path.object);
    }
    else if (path.fd >= 0) {
        int r;
        Py_BEGIN_ALLOW_THREADS
        r = _Py_fd_truncate(path.fd, length);
        Py_END_ALLOW_THREADS
        result = r < 0 ? PyErr_SetFromErrno(PyExc_OSError) : Py_NewRef(Py_None);
    }
    else if (path_complete(&path, full) == 0) {
        n_result r;
        Py_BEGIN_ALLOW_THREADS
        n_handle h = 0;
        r = _Py_nocturne_store_open(full, N_STORE_ACCESS_WRITE, &h);
        if (r >= 0) {
            r = cmd_store_set_size(h, (uint64_t)length);
            n_handle_close(h);
        }
        Py_END_ALLOW_THREADS
        result = r < 0 ? raise_result(r, path.object) : Py_NewRef(Py_None);
    }
    path_clear(&path);
    return result;
}

/* ---- 記述子 ---- */

static int
fd_argument(PyObject *arg, int *fd)
{
    *fd = PyLong_AsInt(arg);
    return *fd == -1 && PyErr_Occurred() ? -1 : 0;
}

static int
handle_argument(PyObject *arg, n_handle *h)
{
    long long v = PyLong_AsLongLong(arg);
    if (v == -1 && PyErr_Occurred()) {
        return -1;
    }
    *h = (n_handle)v;
    return 0;
}

static PyObject *
nocturne_open(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", "flags", "mode", "dir_fd", NULL};
    path_arg path = PATH_ARG(false, false);
    int flags, mode = 0777;
    PyObject *dir_fd = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&i|i$O:open", keywords, path_converter, &path, &flags, &mode,
                                     &dir_fd)) {
        return NULL;
    }
    PyObject *result = NULL;
    if (dir_fd_unavailable(dir_fd) == 0
        && PySys_Audit("open", "OOi", path.object, Py_None, flags) == 0) {
        int fd;
        Py_BEGIN_ALLOW_THREADS
        fd = _Py_fd_open(path.narrow, flags);
        Py_END_ALLOW_THREADS
        result = fd < 0 ? PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError, path.object) : PyLong_FromLong(fd);
    }
    path_clear(&path);
    return result;
}

static PyObject *
nocturne_close(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"fd", NULL};
    int fd;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "i:close", keywords, &fd)) {
        return NULL;
    }
    int r;
    Py_BEGIN_ALLOW_THREADS
    r = _Py_fd_close(fd);
    Py_END_ALLOW_THREADS
    return r < 0 ? PyErr_SetFromErrno(PyExc_OSError) : Py_NewRef(Py_None);
}

static PyObject *
nocturne_closerange(PyObject *module, PyObject *args)
{
    int low, high;
    if (!PyArg_ParseTuple(args, "ii:closerange", &low, &high)) {
        return NULL;
    }
    if (high > low) {
        Py_BEGIN_ALLOW_THREADS
        _Py_fd_close_range(low < 0 ? 0 : low, high - 1);
        Py_END_ALLOW_THREADS
    }
    Py_RETURN_NONE;
}

static PyObject *
nocturne_read(PyObject *module, PyObject *args)
{
    int fd;
    Py_ssize_t length;
    if (!PyArg_ParseTuple(args, "in:read", &fd, &length)) {
        return NULL;
    }
    if (length < 0) {
        errno = EINVAL;
        return PyErr_SetFromErrno(PyExc_OSError);
    }
    PyBytesWriter *writer = PyBytesWriter_Create(length);
    if (writer == NULL) {
        return NULL;
    }
    Py_ssize_t n = _Py_read(fd, PyBytesWriter_GetData(writer), (size_t)length);
    if (n < 0) {
        PyBytesWriter_Discard(writer);
        return NULL;
    }
    return PyBytesWriter_FinishWithSize(writer, n);
}

static PyObject *
nocturne_readinto(PyObject *module, PyObject *args)
{
    int fd;
    Py_buffer buffer;
    if (!PyArg_ParseTuple(args, "iw*:readinto", &fd, &buffer)) {
        return NULL;
    }
    Py_ssize_t n = _Py_read(fd, buffer.buf, (size_t)buffer.len);
    PyBuffer_Release(&buffer);
    return n < 0 ? NULL : PyLong_FromSsize_t(n);
}

static PyObject *
nocturne_write(PyObject *module, PyObject *args)
{
    int fd;
    Py_buffer data;
    if (!PyArg_ParseTuple(args, "iy*:write", &fd, &data)) {
        return NULL;
    }
    Py_ssize_t n = _Py_write(fd, data.buf, (size_t)data.len);
    PyBuffer_Release(&data);
    return n < 0 ? NULL : PyLong_FromSsize_t(n);
}

static PyObject *
nocturne_lseek(PyObject *module, PyObject *args)
{
    int fd, how;
    long long position;
    if (!PyArg_ParseTuple(args, "iLi:lseek", &fd, &position, &how)) {
        return NULL;
    }
    long long r;
    Py_BEGIN_ALLOW_THREADS
    r = _Py_fd_seek(fd, position, how);
    Py_END_ALLOW_THREADS
    return r < 0 ? PyErr_SetFromErrno(PyExc_OSError) : PyLong_FromLongLong(r);
}

static PyObject *
nocturne_ftruncate(PyObject *module, PyObject *args)
{
    int fd;
    long long length;
    if (!PyArg_ParseTuple(args, "iL:ftruncate", &fd, &length)) {
        return NULL;
    }
    int r;
    Py_BEGIN_ALLOW_THREADS
    r = _Py_fd_truncate(fd, length);
    Py_END_ALLOW_THREADS
    return r < 0 ? PyErr_SetFromErrno(PyExc_OSError) : Py_NewRef(Py_None);
}

static PyObject *
nocturne_fsync(PyObject *module, PyObject *arg)
{
    int fd = PyObject_AsFileDescriptor(arg);
    if (fd < 0) {
        return NULL;
    }
    int r;
    Py_BEGIN_ALLOW_THREADS
    r = _Py_fd_sync(fd);
    Py_END_ALLOW_THREADS
    return r < 0 ? PyErr_SetFromErrno(PyExc_OSError) : Py_NewRef(Py_None);
}

static PyObject *
nocturne_isatty(PyObject *module, PyObject *arg)
{
    int fd;
    if (fd_argument(arg, &fd) < 0) {
        return NULL;
    }
    return PyBool_FromLong(_Py_isatty(fd) == 1);
}

static PyObject *
nocturne_dup(PyObject *module, PyObject *arg)
{
    int fd;
    if (fd_argument(arg, &fd) < 0) {
        return NULL;
    }
    int copy = _Py_dup(fd);
    return copy < 0 ? NULL : PyLong_FromLong(copy);
}

static PyObject *
nocturne_dup2(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"fd", "fd2", "inheritable", NULL};
    int fd, fd2, inheritable = 1;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "ii|p:dup2", keywords, &fd, &fd2, &inheritable)) {
        return NULL;
    }
    int r;
    Py_BEGIN_ALLOW_THREADS
    r = _Py_fd_dup2(fd, fd2);
    Py_END_ALLOW_THREADS
    return r < 0 ? PyErr_SetFromErrno(PyExc_OSError) : PyLong_FromLong(r);
}

static PyObject *
nocturne_pipe(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    n_handle read_end = 0, write_end = 0;
    n_result r = n_channel_create(_Py_nocturne_job(), &write_end, &read_end);
    if (r < 0) {
        return raise_result(r, NULL);
    }
    int read_fd = _Py_fd_adopt(read_end, 1, 0);
    if (read_fd < 0) {
        n_handle_close(read_end);
        n_handle_close(write_end);
        return PyErr_SetFromErrno(PyExc_OSError);
    }
    int write_fd = _Py_fd_adopt(write_end, 0, 1);
    if (write_fd < 0) {
        n_handle_close(write_end);
        _Py_fd_close(read_fd);
        return PyErr_SetFromErrno(PyExc_OSError);
    }
    return Py_BuildValue("(ii)", read_fd, write_fd);
}

static PyObject *
nocturne_get_blocking(PyObject *module, PyObject *arg)
{
    int fd;
    if (fd_argument(arg, &fd) < 0) {
        return NULL;
    }
    int blocking = _Py_get_blocking(fd);
    return blocking < 0 ? NULL : PyBool_FromLong(blocking);
}

static PyObject *
nocturne_set_blocking(PyObject *module, PyObject *args)
{
    int fd, blocking;
    if (!PyArg_ParseTuple(args, "ip:set_blocking", &fd, &blocking)) {
        return NULL;
    }
    return _Py_set_blocking(fd, blocking) < 0 ? NULL : Py_NewRef(Py_None);
}

static PyObject *
nocturne_device_encoding(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"fd", NULL};
    int fd;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "i:device_encoding", keywords, &fd)) {
        return NULL;
    }
    return _Py_device_encoding(fd);
}

static PyObject *
nocturne_get_terminal_size(PyObject *module, PyObject *args)
{
    int fd = 1;
    if (!PyArg_ParseTuple(args, "|i:get_terminal_size", &fd)) {
        return NULL;
    }
    int tty = _Py_fd_isatty(fd);
    if (tty <= 0) {
        errno = tty < 0 ? errno : ENOTTY;
        return PyErr_SetFromErrno(PyExc_OSError);
    }
    PyObject *v = PyStructSequence_New(get_state(module)->TerminalSizeType);
    if (v == NULL) {
        return NULL;
    }
    PyObject *columns = PyLong_FromLong(100);
    PyObject *lines = PyLong_FromLong(32);
    PyStructSequence_SET_ITEM(v, 0, columns);
    PyStructSequence_SET_ITEM(v, 1, lines);
    if (columns == NULL || lines == NULL) {
        Py_DECREF(v);
        return NULL;
    }
    return v;
}

/* ---- scandir ---- */

typedef struct {
    PyObject_HEAD
    PyObject *name;
    PyObject *path;
    PyObject *stat;
    struct _Py_nocturne_entry entry;
} DirEntry;

static void
DirEntry_dealloc(PyObject *op)
{
    DirEntry *self = (DirEntry *)op;
    PyTypeObject *type = Py_TYPE(op);
    Py_XDECREF(self->name);
    Py_XDECREF(self->path);
    Py_XDECREF(self->stat);
    type->tp_free(op);
    Py_DECREF(type);
}

static PyObject *
DirEntry_repr(PyObject *op)
{
    return PyUnicode_FromFormat("<DirEntry %R>", ((DirEntry *)op)->name);
}

static PyObject *
DirEntry_fspath(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    return Py_NewRef(((DirEntry *)op)->path);
}

static int
DirEntry_follow(PyObject *args, PyObject *kwargs, const char *format)
{
    static char *keywords[] = {"follow_symlinks", NULL};
    int follow = 1;
    return PyArg_ParseTupleAndKeywords(args, kwargs, format, keywords, &follow) ? 0 : -1;
}

static PyObject *
DirEntry_is_dir(PyObject *op, PyObject *args, PyObject *kwargs)
{
    if (DirEntry_follow(args, kwargs, "|$p:is_dir") < 0) {
        return NULL;
    }
    return PyBool_FromLong(!((DirEntry *)op)->entry.is_file);
}

static PyObject *
DirEntry_is_file(PyObject *op, PyObject *args, PyObject *kwargs)
{
    if (DirEntry_follow(args, kwargs, "|$p:is_file") < 0) {
        return NULL;
    }
    return PyBool_FromLong(((DirEntry *)op)->entry.is_file);
}

static PyObject *
DirEntry_is_symlink(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    Py_RETURN_FALSE;
}

static PyObject *
DirEntry_is_junction(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    Py_RETURN_FALSE;
}

static PyObject *
DirEntry_stat(PyObject *op, PyObject *args, PyObject *kwargs)
{
    DirEntry *self = (DirEntry *)op;
    if (DirEntry_follow(args, kwargs, "|$p:stat") < 0) {
        return NULL;
    }
    if (self->stat == NULL) {
        nocturne_state *state = type_state(op);
        if (state == NULL) {
            return NULL;
        }
        self->stat = stat_result_of_entry(state, &self->entry);
    }
    return Py_XNewRef(self->stat);
}

static PyObject *
DirEntry_inode(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    return PyLong_FromUnsignedLongLong(((DirEntry *)op)->entry.id);
}

static PyMemberDef DirEntry_members[] = {
    {"name", Py_T_OBJECT_EX, offsetof(DirEntry, name), Py_READONLY, "the entry's name"},
    {"path", Py_T_OBJECT_EX, offsetof(DirEntry, path), Py_READONLY, "the entry's path"},
    {NULL}
};

static PyMethodDef DirEntry_methods[] = {
    {"is_dir", _PyCFunction_CAST(DirEntry_is_dir), METH_VARARGS | METH_KEYWORDS, "Return True if the entry is a node."},
    {"is_file", _PyCFunction_CAST(DirEntry_is_file), METH_VARARGS | METH_KEYWORDS,
     "Return True if the entry is a file."},
    {"is_symlink", DirEntry_is_symlink, METH_NOARGS, "Return False: Nocturne has no symlinks."},
    {"is_junction", DirEntry_is_junction, METH_NOARGS, "Return False: Nocturne has no junctions."},
    {"stat", _PyCFunction_CAST(DirEntry_stat), METH_VARARGS | METH_KEYWORDS, "Return stat_result for the entry."},
    {"inode", DirEntry_inode, METH_NOARGS, "Return the entry's node_id."},
    {"__fspath__", DirEntry_fspath, METH_NOARGS, "Return the file system path representation of the object."},
    {"__class_getitem__", Py_GenericAlias, METH_O | METH_CLASS, "See PEP 585"},
    {NULL}
};

static PyType_Slot DirEntry_slots[] = {
    {Py_tp_dealloc, DirEntry_dealloc},
    {Py_tp_repr, DirEntry_repr},
    {Py_tp_methods, DirEntry_methods},
    {Py_tp_members, DirEntry_members},
    {0, 0}
};

static PyType_Spec DirEntry_spec = {
    .name = "_nocturne.DirEntry",
    .basicsize = sizeof(DirEntry),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_DISALLOW_INSTANTIATION | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = DirEntry_slots,
};

typedef struct {
    PyObject_HEAD
    path_arg path;
    struct _Py_nocturne_entry *entries;
    Py_ssize_t at, count;
} ScandirIterator;

static void
ScandirIterator_close_impl(ScandirIterator *it)
{
    PyMem_RawFree(it->entries);
    it->entries = NULL;
    it->at = it->count = 0;
}

static void
ScandirIterator_dealloc(PyObject *op)
{
    ScandirIterator *it = (ScandirIterator *)op;
    PyTypeObject *type = Py_TYPE(op);
    ScandirIterator_close_impl(it);
    path_clear(&it->path);
    type->tp_free(op);
    Py_DECREF(type);
}

static PyObject *
ScandirIterator_entry_path(ScandirIterator *it, const char *name)
{
    const char *folder = it->path.narrow;
    size_t flen = strlen(folder), nlen = strlen(name);
    bool separator = flen > 0 && folder[flen - 1] != '\\' && folder[flen - 1] != '/'
                     && !(flen == 2 && folder[1] == ':');
    char *joined = PyMem_Malloc(flen + nlen + 2);
    if (joined == NULL) {
        return PyErr_NoMemory();
    }
    memcpy(joined, folder, flen);
    size_t at = flen;
    if (separator) {
        joined[at++] = '\\';
    }
    memcpy(joined + at, name, nlen);
    PyObject *path = path_name(&it->path, joined, at + nlen);
    PyMem_Free(joined);
    return path;
}

static PyObject *
ScandirIterator_iternext(PyObject *op)
{
    ScandirIterator *it = (ScandirIterator *)op;
    if (it->at >= it->count) {
        ScandirIterator_close_impl(it);
        return NULL;
    }
    const struct _Py_nocturne_entry *e = &it->entries[it->at++];
    nocturne_state *state = type_state(op);
    if (state == NULL) {
        return NULL;
    }
    DirEntry *entry = PyObject_New(DirEntry, state->DirEntryType);
    if (entry == NULL) {
        return NULL;
    }
    entry->stat = NULL;
    entry->entry = *e;
    entry->name = path_name(&it->path, e->name, strlen(e->name));
    entry->path = entry->name ? ScandirIterator_entry_path(it, e->name) : NULL;
    if (entry->path == NULL) {
        Py_DECREF(entry);
        return NULL;
    }
    return (PyObject *)entry;
}

static PyObject *
ScandirIterator_close(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    ScandirIterator_close_impl((ScandirIterator *)op);
    Py_RETURN_NONE;
}

static PyObject *
ScandirIterator_enter(PyObject *op, PyObject *Py_UNUSED(ignored))
{
    return Py_NewRef(op);
}

static PyObject *
ScandirIterator_exit(PyObject *op, PyObject *Py_UNUSED(args))
{
    ScandirIterator_close_impl((ScandirIterator *)op);
    Py_RETURN_NONE;
}

static PyMethodDef ScandirIterator_methods[] = {
    {"__enter__", ScandirIterator_enter, METH_NOARGS},
    {"__exit__", ScandirIterator_exit, METH_VARARGS},
    {"close", ScandirIterator_close, METH_NOARGS},
    {NULL}
};

static PyType_Slot ScandirIterator_slots[] = {
    {Py_tp_dealloc, ScandirIterator_dealloc},
    {Py_tp_iter, PyObject_SelfIter},
    {Py_tp_iternext, ScandirIterator_iternext},
    {Py_tp_methods, ScandirIterator_methods},
    {0, 0}
};

static PyType_Spec ScandirIterator_spec = {
    .name = "_nocturne.ScandirIterator",
    .basicsize = sizeof(ScandirIterator),
    .flags = Py_TPFLAGS_DEFAULT | Py_TPFLAGS_DISALLOW_INSTANTIATION | Py_TPFLAGS_IMMUTABLETYPE,
    .slots = ScandirIterator_slots,
};

static PyObject *
nocturne_scandir(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"path", NULL};
    nocturne_state *state = get_state(module);
    ScandirIterator *it = PyObject_New(ScandirIterator, state->ScandirIteratorType);
    if (it == NULL) {
        return NULL;
    }
    it->path = (path_arg)PATH_ARG(true, false);
    it->entries = NULL;
    it->at = it->count = 0;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "|O&:scandir", keywords, path_converter, &it->path)) {
        Py_DECREF(it);
        return NULL;
    }
    char folder[_PY_PATH_MAX];
    if (path_complete(&it->path, folder) < 0) {
        Py_DECREF(it);
        return NULL;
    }
    n_result count;
    Py_BEGIN_ALLOW_THREADS
    count = _Py_folder_list(folder, &it->entries);
    Py_END_ALLOW_THREADS
    if (count < 0) {
        raise_result(count, it->path.object);
        Py_DECREF(it);
        return NULL;
    }
    it->count = (Py_ssize_t)count;
    return (PyObject *)it;
}

/* ---- プロセス起動・待機（N_COMMAND_START_SCHEMA / _PY_START_SCHEMA） ---- */

static const char **
string_array(PyObject *seq, const char *what, PyObject **keep, uint32_t *count)
{
    PyObject *fast = PySequence_Fast(seq, what);
    if (fast == NULL) {
        return NULL;
    }
    Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    PyObject *list = PyList_New(n);
    const char **array = PyMem_Calloc((size_t)n + 1, sizeof *array);
    if (list == NULL || array == NULL) {
        goto fail;
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        PyObject *b;
        if (!PyUnicode_FSConverter(PySequence_Fast_GET_ITEM(fast, i), &b)) {
            goto fail;
        }
        PyList_SET_ITEM(list, i, b);
        array[i] = PyBytes_AS_STRING(b);
    }
    Py_DECREF(fast);
    *keep = list;
    *count = (uint32_t)n;
    return array;
fail:
    if (array == NULL && !PyErr_Occurred()) {
        PyErr_NoMemory();
    }
    Py_DECREF(fast);
    Py_XDECREF(list);
    PyMem_Free(array);
    return NULL;
}

static n_handle *
handle_array(PyObject *seq, uint32_t *count)
{
    PyObject *fast = PySequence_Fast(seq, "handles must be a sequence");
    if (fast == NULL) {
        return NULL;
    }
    Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
    n_handle *array = PyMem_Malloc(((size_t)n + 1) * sizeof *array);
    if (array == NULL) {
        Py_DECREF(fast);
        PyErr_NoMemory();
        return NULL;
    }
    for (Py_ssize_t i = 0; i < n; i++) {
        long long h = PyLong_AsLongLong(PySequence_Fast_GET_ITEM(fast, i));
        if (h == -1 && PyErr_Occurred()) {
            Py_DECREF(fast);
            PyMem_Free(array);
            return NULL;
        }
        array[i] = (n_handle)h;
    }
    Py_DECREF(fast);
    *count = (uint32_t)n;
    return array;
}

/* 一般コマンドの stdout / stderr 分離・ファイルリダイレクト用の中継スレッド。 */
struct out_relay {
    n_handle rx;
    n_handle out_h;
    int out_kind;
    n_handle err_h;
    int err_kind;
};

static void
relay_deliver(n_handle dst, int dst_kind, const struct n_frame *f, uint64_t fbytes, bool is_err)
{
    if (dst <= 0) {
        return;
    }
    if (dst_kind == _PY_FD_CHANNEL) {
        (void)cmd_channel_send_wait(dst, f, fbytes);
        return;
    }
    if (dst_kind == _PY_FD_FILE) {
        if (n_frame_is(f, N_COMMAND_TEXT_SCHEMA) && f->payload_bytes >= sizeof(struct n_command_text)) {
            const struct n_command_text *t = n_frame_payload(f);
            if (n_frame_slice_fits(f, t->text, 1)) {
                n_text s = n_frame_text(f, t->text);
                if (s.byte_len > 0) (void)cmd_store_append(dst, s.utf8_ptr, s.byte_len);
                if ((t->flags & N_COMMAND_TEXT_NO_NEWLINE) == 0) {
                    static const char nl = '\n';
                    (void)cmd_store_append(dst, &nl, 1);
                }
            }
        }
        else if (n_frame_is(f, N_COMMAND_ERROR_SCHEMA) && f->payload_bytes >= sizeof(struct n_command_error)) {
            const struct n_command_error *e = n_frame_payload(f);
            if (n_frame_slice_fits(f, e->message, 1)) {
                n_text s = n_frame_text(f, e->message);
                if (s.byte_len > 0) (void)cmd_store_append(dst, s.utf8_ptr, s.byte_len);
                if (s.byte_len == 0 || s.utf8_ptr[s.byte_len - 1] != '\n') {
                    static const char nl = '\n';
                    (void)cmd_store_append(dst, &nl, 1);
                }
            }
        }
        (void)is_err;
    }
}

static void
out_relay_thread(void *ctx, n_handle self)
{
    (void)self;
    struct out_relay *rel = (struct out_relay *)ctx;
    struct n_frame *f = NULL;
    uint64_t cap = 0;
    for (;;) {
        n_result r = n_channel_take(rel->rx, true, NULL, &f, &cap);
        if (r < 0) {
            break;
        }
        if (n_frame_fits(f, (uint64_t)r)) {
            if (!n_frame_is(f, N_COMMAND_DONE_SCHEMA)) {
                bool is_err = false;
                if (n_frame_is(f, N_COMMAND_ERROR_SCHEMA)) {
                    is_err = true;
                }
                else if (n_frame_is(f, N_COMMAND_TEXT_SCHEMA) &&
                         f->payload_bytes >= sizeof(struct n_command_text)) {
                    const struct n_command_text *t = n_frame_payload(f);
                    is_err = (t->flags & N_COMMAND_TEXT_ERROR) != 0;
                }
                if (is_err) {
                    relay_deliver(rel->err_h, rel->err_kind, f, (uint64_t)r, true);
                }
                else {
                    relay_deliver(rel->out_h, rel->out_kind, f, (uint64_t)r, false);
                }
            }
            n_frame_close(f, (uint64_t)r);
        }
    }
    n_free(f);
    n_handle_close(rel->rx);
    if (rel->out_h > 0) n_handle_close(rel->out_h);
    if (rel->err_h > 0 && rel->err_h != rel->out_h) n_handle_close(rel->err_h);
    free(rel);
}

/* ファイル入力を一般コマンドの in チャンネルへ流す中継スレッド。 */
struct in_relay {
    n_handle file_h;
    n_handle tx;
};

static void
in_relay_thread(void *ctx, n_handle self)
{
    (void)self;
    struct in_relay *rel = (struct in_relay *)ctx;
    uint8_t buf[16384];
    uint64_t off = 0;
    for (;;) {
        n_result got = cmd_store_read_at(rel->file_h, off, buf, sizeof buf);
        if (got <= 0) {
            break;
        }
        off += (uint64_t)got;
        if (_Py_nocturne_channel_send_text(rel->tx, buf, (size_t)got, false) < 0) {
            break;
        }
    }
    n_handle_close(rel->file_h);
    n_handle_close(rel->tx);
    free(rel);
}

static n_handle
dup_for_child(n_handle h)
{
    if (h <= 0) {
        return 0;
    }
    struct n_frame *f = NULL;
    uint64_t acc = N_ACCESS_COMMON;
    if (cmd_handle_query(h, N_TEXT(N_QUERY_TYPE), sizeof(struct n_type_answer), &f) >= 0) {
        if (n_frame_is(f, N_TYPE_SCHEMA)) {
            const struct n_type_answer *a = n_frame_payload(f);
            acc = a->access;
        }
        n_free(f);
    }
    n_handle dup = 0;
    if (n_handle_duplicate(h, acc, &dup) < 0) {
        return 0;
    }
    return dup;
}

static n_result
launch_app(const char *program, const char **arguments, uint32_t argument_count,
           const char **environment_strings, uint32_t environment_count,
           const int standard[3], const char *folder,
           const n_handle *given, uint32_t given_count, n_handle *proc_out)
{
    *proc_out = 0;
    n_handle prog_node = 0;
    char prog_leaf[256];
    n_result r = _Py_nocturne_store_open_parent(program, N_STORE_ACCESS_READ | N_STORE_ACCESS_LAUNCH,
                                                &prog_node, prog_leaf);
    if (r < 0) {
        return r;
    }

    /* 自分自身（python.NOS）か、引き継ぎハンドルがある場合は _PY_START_SCHEMA を使う */
    bool is_python_child = (given_count > 0);
    if (!is_python_child) {
        const struct n_startup_frame *sf = n_process_startup();
        if (sf != NULL && sf->program > 0) {
            struct n_store_info pi, si;
            if (cmd_store_info(prog_node, &pi, NULL, 0, NULL, 0) >= 0 &&
                cmd_store_info(sf->program, &si, NULL, 0, NULL, 0) >= 0 &&
                pi.volume_id == si.volume_id && pi.node_id == si.node_id) {
                is_python_child = true;
            }
        }
    }

    n_handle cwd_h = 0;
    r = _Py_nocturne_store_open(folder, N_STORE_ACCESS_READ | N_STORE_ACCESS_WRITE, &cwd_h);
    if (r < 0) {
        r = _Py_nocturne_store_open(folder, N_STORE_ACCESS_READ, &cwd_h);
    }
    if (r < 0) {
        n_handle_close(prog_node);
        return r;
    }

    n_handle std_h[3] = {0, 0, 0};
    int std_kind[3] = {0, 0, 0};
    for (int i = 0; i < 3; i++) {
        if (standard[i] >= 0) {
            std_h[i] = _Py_fd_handle(standard[i]);
            std_kind[i] = _Py_fd_kind(standard[i]);
            if (std_h[i] <= 0) {
                n_handle_close(cwd_h);
                n_handle_close(prog_node);
                return -N_ERR_NO_HANDLE;
            }
        }
    }

    /* 一般コマンド向けに必要なら出力・入力中継チャンネルを用意 */
    n_handle child_in = std_h[0];
    n_handle child_out = std_h[1];
    n_handle child_err = std_h[2];
    n_handle owned_temp[4] = {0, 0, 0, 0};
    int owned_temp_count = 0;
    struct out_relay *out_rel = NULL;
    struct in_relay *in_rel = NULL;

    if (!is_python_child) {
        bool need_out_relay = false;
        if ((std_h[1] > 0 && std_kind[1] != _PY_FD_CHANNEL) ||
            (std_h[2] > 0 && std_kind[2] != _PY_FD_CHANNEL) ||
            (std_h[1] != std_h[2] && (std_h[1] > 0 || std_h[2] > 0))) {
            need_out_relay = true;
        }
        if (need_out_relay) {
            n_handle rtx = 0, rrx = 0;
            r = n_channel_create(_Py_nocturne_job(), &rtx, &rrx);
            if (r < 0) {
                n_handle_close(cwd_h);
                n_handle_close(prog_node);
                return r;
            }
            out_rel = calloc(1, sizeof *out_rel);
            if (out_rel == NULL) {
                n_handle_close(rtx);
                n_handle_close(rrx);
                n_handle_close(cwd_h);
                n_handle_close(prog_node);
                return -N_ERR_NO_MEMORY;
            }
            out_rel->rx = rrx;
            out_rel->out_h = dup_for_child(std_h[1]);
            out_rel->out_kind = std_kind[1];
            out_rel->err_h = (std_h[2] == std_h[1]) ? out_rel->out_h : dup_for_child(std_h[2]);
            out_rel->err_kind = std_kind[2];
            child_out = rtx;
            owned_temp[owned_temp_count++] = rtx;
        }
        if (std_h[0] > 0 && std_kind[0] == _PY_FD_FILE) {
            n_handle itx = 0, irx = 0;
            if (n_channel_create(_Py_nocturne_job(), &itx, &irx) >= 0) {
                in_rel = calloc(1, sizeof *in_rel);
                if (in_rel != NULL) {
                    in_rel->file_h = dup_for_child(std_h[0]);
                    in_rel->tx = itx;
                    child_in = irx;
                    owned_temp[owned_temp_count++] = irx;
                }
                else {
                    n_handle_close(itx);
                    n_handle_close(irx);
                }
            }
        }
    }

    /* 起動フレームへ添付するハンドル配列を組み立てる（1 始まり添付番号） */
    uint64_t max_handles = 6 + (uint64_t)given_count;
    n_handle *handles = PyMem_RawCalloc(max_handles, sizeof *handles);
    if (handles == NULL) {
        r = -N_ERR_NO_MEMORY;
        goto cleanup;
    }
    uint64_t hcount = 0;
    uint64_t cwd_idx = 0, out_idx = 0, err_idx = 0, in_idx = 0, ctrl_idx = 0, vol_idx = 0;
    handles[hcount++] = cwd_h;
    cwd_idx = hcount;
    if (child_out > 0) {
        handles[hcount++] = child_out;
        out_idx = hcount;
    }
    if (is_python_child && child_err > 0 && child_err != child_out) {
        handles[hcount++] = child_err;
        err_idx = hcount;
    }
    if (child_in > 0) {
        handles[hcount++] = child_in;
        in_idx = hcount;
    }
    n_handle ctrl_h = _Py_nocturne_ctrl();
    if (ctrl_h > 0) {
        handles[hcount++] = ctrl_h;
        ctrl_idx = hcount;
    }
    n_handle vol_h = _Py_nocturne_volume();
    if (vol_h > 0) {
        handles[hcount++] = vol_h;
        vol_idx = hcount;
    }
    uint64_t given_offset = hcount;
    for (uint32_t i = 0; i < given_count; i++) {
        handles[hcount++] = given[i];
    }

    /* arguments[0] はプログラム名、arguments[1..] がコマンド引数 */
    uint32_t pass_argc = argument_count > 1 ? argument_count - 1 : 0;
    const char *const *pass_argv = argument_count > 1 ? arguments + 1 : NULL;

    uint64_t extra = align8((uint64_t)pass_argc * sizeof(struct n_command_arg)) + align8(strlen(folder));
    for (uint32_t i = 0; i < pass_argc; i++) {
        extra += align8(strlen(pass_argv[i]));
    }
    if (is_python_child && environment_count > 0) {
        extra += align8((uint64_t)environment_count * sizeof(struct n_frame_slice));
        for (uint32_t i = 0; i < environment_count; i++) {
            extra += align8(strlen(environment_strings[i]));
        }
    }

    struct n_frame_build b;
    struct n_frame *start_frame = NULL;
    uint64_t start_bytes = 0;
    if (is_python_child) {
        struct _py_start_frame *s = n_frame_build_begin(&b, sizeof *s, extra);
        if (s == NULL) {
            r = -N_ERR_NO_MEMORY;
            goto cleanup;
        }
        s->flags = 0;
        s->cwd = cwd_idx;
        s->cwd_path = n_frame_build_text(&b, ntext_cstr(folder));
        s->out = out_idx;
        s->err = err_idx;
        s->in = in_idx;
        s->ctrl = ctrl_idx;
        s->volume = vol_idx;
        s->given_offset = given_offset;
        s->given_count = given_count;
        if (pass_argc > 0) {
            struct n_command_arg *ca =
                n_frame_build_room(&b, (uint64_t)pass_argc * sizeof *ca, pass_argc, &s->args);
            for (uint32_t i = 0; i < pass_argc; i++) {
                ca[i].kind = N_COMMAND_ARG_TEXT;
                ca[i].text = n_frame_build_text(&b, ntext_cstr(pass_argv[i]));
            }
        }
        if (environment_count > 0) {
            struct n_frame_slice *es =
                n_frame_build_room(&b, (uint64_t)environment_count * sizeof *es, environment_count, &s->env);
            for (uint32_t i = 0; i < environment_count; i++) {
                es[i] = n_frame_build_text(&b, ntext_cstr(environment_strings[i]));
            }
        }
        r = n_frame_build_end(&b, _PY_START_SCHEMA, NULL, 0, &start_frame, &start_bytes);
    }
    else {
        struct n_command_start *s = n_frame_build_begin(&b, sizeof *s, extra);
        if (s == NULL) {
            r = -N_ERR_NO_MEMORY;
            goto cleanup;
        }
        s->flags = child_in > 0 ? N_COMMAND_START_PIPE_IN : 0;
        s->cwd = cwd_idx;
        s->cwd_path = n_frame_build_text(&b, ntext_cstr(folder));
        s->out = out_idx;
        s->in = in_idx;
        s->ctrl = ctrl_idx;
        s->volume = vol_idx;
        if (pass_argc > 0) {
            struct n_command_arg *ca =
                n_frame_build_room(&b, (uint64_t)pass_argc * sizeof *ca, pass_argc, &s->args);
            for (uint32_t i = 0; i < pass_argc; i++) {
                ca[i].kind = N_COMMAND_ARG_TEXT;
                ca[i].text = n_frame_build_text(&b, ntext_cstr(pass_argv[i]));
            }
        }
        r = n_frame_build_end(&b, N_COMMAND_START_SCHEMA, NULL, 0, &start_frame, &start_bytes);
    }
    if (r < 0) {
        goto cleanup;
    }

    struct n_launch launch = {
        .bytes = sizeof launch,
        .program = prog_node,
        .job = _Py_nocturne_job(),
        .frame = start_frame,
        .frame_bytes = start_bytes,
        .handles = handles,
        .handle_count = hcount,
        .failure = NULL,
        .failure_bytes = 0,
        .image = ntext_cstr(prog_leaf),
    };
    r = n_process_launch(&launch, proc_out);
    n_free(start_frame);

    if (r >= 0) {
        if (out_rel != NULL) {
            n_handle th = 0;
            if (n_thread_create(_Py_nocturne_job(), out_relay_thread, out_rel, 0, &th) >= 0) {
                n_handle_close(th);
                out_rel = NULL;
            }
        }
        if (in_rel != NULL) {
            n_handle th = 0;
            if (n_thread_create(_Py_nocturne_job(), in_relay_thread, in_rel, 0, &th) >= 0) {
                n_handle_close(th);
                in_rel = NULL;
            }
        }
    }

cleanup:
    for (int i = 0; i < owned_temp_count; i++) {
        if (owned_temp[i] > 0) n_handle_close(owned_temp[i]);
    }
    if (out_rel != NULL) {
        if (out_rel->rx > 0) n_handle_close(out_rel->rx);
        if (out_rel->out_h > 0) n_handle_close(out_rel->out_h);
        if (out_rel->err_h > 0 && out_rel->err_h != out_rel->out_h) n_handle_close(out_rel->err_h);
        free(out_rel);
    }
    if (in_rel != NULL) {
        if (in_rel->file_h > 0) n_handle_close(in_rel->file_h);
        if (in_rel->tx > 0) n_handle_close(in_rel->tx);
        free(in_rel);
    }
    PyMem_RawFree(handles);
    n_handle_close(cwd_h);
    n_handle_close(prog_node);
    return r;
}

enum wait_outcome {
    WAIT_ENDED,
    WAIT_DEADLINE,
    WAIT_INTERRUPTED,
    WAIT_FAILED,
};

static n_result
query_process_end(n_handle proc, struct n_process_end *out)
{
    struct n_frame *f = NULL;
    n_result r = cmd_handle_query(proc, N_TEXT(N_PROCESS_QUERY_END), sizeof(struct n_process_end), &f);
    if (r < 0) {
        return r;
    }
    if (!n_frame_is(f, N_PROCESS_END_SCHEMA)) {
        n_free(f);
        return -N_ERR_CORRUPT;
    }
    memcpy(out, n_frame_payload(f), sizeof *out);
    n_free(f);
    return 0;
}

static enum wait_outcome
wait_app(n_handle proc, uint64_t deadline, struct n_process_end *end, n_result *error)
{
    for (;;) {
        n_result r = query_process_end(proc, end);
        if (r >= 0) {
            return WAIT_ENDED;
        }
        if (r != -N_ERR_NOT_READY) {
            *error = r;
            return WAIT_FAILED;
        }
        if (deadline == 0 || (deadline != N_CLOCK_NEVER && n_clock_monotonic() >= deadline)) {
            return WAIT_DEADLINE;
        }
        int woke = _PyOS_NocturneWait(proc, N_PROCESS_ENDED, NULL, 0, deadline);
        if (woke < 0) {
            return WAIT_INTERRUPTED;
        }
        if (woke == 0) {
            if (query_process_end(proc, end) >= 0) {
                return WAIT_ENDED;
            }
            return WAIT_DEADLINE;
        }
    }
}

static uint64_t
query_process_number(n_handle proc)
{
    struct n_frame *f = NULL;
    if (cmd_handle_query(proc, N_TEXT(N_PROCESS_QUERY_INFO), sizeof(struct n_process_info), &f) < 0) {
        return 0;
    }
    uint64_t num = 0;
    if (n_frame_is(f, N_PROCESS_INFO_SCHEMA)) {
        const struct n_process_info *info = n_frame_payload(f);
        num = info->number;
    }
    n_free(f);
    return num;
}

static PyObject *
nocturne__launch(PyObject *module, PyObject *args)
{
    path_arg program = PATH_ARG(false, false), folder = PATH_ARG(true, false);
    PyObject *arguments, *environment_object, *handles_object = NULL;
    int standard[3];
    if (!PyArg_ParseTuple(args, "O&OO(iii)O&|O:_launch", path_converter, &program, &arguments, &environment_object,
                          &standard[0], &standard[1], &standard[2], path_converter, &folder, &handles_object)) {
        return NULL;
    }
    PyObject *result = NULL, *keep_arguments = NULL, *keep_environment = NULL;
    const char **argv = NULL, **envp = NULL;
    n_handle *given = NULL;
    uint32_t argc = 0, envc = 0, given_count = 0;
    if (handles_object != NULL) {
        given = handle_array(handles_object, &given_count);
        if (given == NULL) {
            goto done;
        }
    }
    char path[_PY_PATH_MAX], cwd[_PY_PATH_MAX];
    if (path_complete(&program, path) < 0 || path_complete(&folder, cwd) < 0) {
        goto done;
    }
    argv = string_array(arguments, "arguments must be a sequence", &keep_arguments, &argc);
    if (argv == NULL) {
        goto done;
    }
    if (environment_object == Py_None) {
        environment_object = environment_snapshot();
        if (environment_object == NULL) {
            goto done;
        }
        envp = string_array(environment_object, "environment must be a sequence", &keep_environment, &envc);
        Py_DECREF(environment_object);
    }
    else {
        envp = string_array(environment_object, "environment must be a sequence", &keep_environment, &envc);
    }
    if (envp == NULL) {
        goto done;
    }
    n_handle proc = 0;
    n_result lr;
    Py_BEGIN_ALLOW_THREADS
    lr = launch_app(path, argv, argc, envp, envc, standard, cwd, given, given_count, &proc);
    Py_END_ALLOW_THREADS
    if (lr < 0) {
        raise_result(lr, program.object);
    }
    else {
        uint64_t id = query_process_number(proc);
        result = Py_BuildValue("(LL)", (long long)proc, (long long)id);
        if (result == NULL) {
            n_handle_close(proc);
        }
    }
done:
    PyMem_Free(given);
    PyMem_Free(argv);
    PyMem_Free(envp);
    Py_XDECREF(keep_arguments);
    Py_XDECREF(keep_environment);
    path_clear(&program);
    path_clear(&folder);
    return result;
}

static int
returncode_of(const struct n_process_end *end)
{
    switch (end->kind) {
    case N_PROCESS_EXITED:
        return (int)end->code;
    case N_PROCESS_ABORTED:
        return -SIGABRT;
    case N_PROCESS_FAULTED:
        switch (end->exception) {
        case 0: case 4: case 16: case 19:
            return -SIGFPE;
        case 1: case 3: case 6: case 7:
            return -SIGILL;
        default:
            return -SIGSEGV;
        }
    case N_PROCESS_FOREIGN_CALL:
        return -SIGILL;
    case N_PROCESS_EXHAUSTED:
        return -SIGSEGV;
    default:
        return -SIGTERM;
    }
}

/* ---- app_end ---- */

static PyStructSequence_Field app_end_fields[] = {
    {"kind", "how the process ended"},
    {"returncode", "subprocess returncode"},
    {"code", "exit code (exited)"},
    {"thread", "thread number"},
    {"instruction", "instruction address"},
    {"cpu", "CPU index"},
    {"address", "fault/exhausted address"},
    {"vector", "CPU exception vector"},
    {"error", "CPU exception error code"},
    {"resource", "exhausted resource name"},
    {"call", "foreign call number"},
    {"reason", "stop reason"},
    {"stopped_by", "node_id of stopping program"},
    {"stopped_by_program", "empty on current ABI"},
    {"text", "human-readable summary"},
    {NULL}
};
#define APP_END_FIELDS 15

static PyStructSequence_Desc app_end_desc = {
    "os.app_end",
    "app_end: how a Nocturne process ended (struct n_process_end).",
    app_end_fields,
    2
};

static PyObject *
app_end_make(nocturne_state *state, const struct n_process_end *end)
{
    const char *kind_str = "unknown";
    switch (end->kind) {
    case N_PROCESS_EXITED: kind_str = "exited"; break;
    case N_PROCESS_ABORTED: kind_str = "aborted"; break;
    case N_PROCESS_FAULTED: kind_str = "fault"; break;
    case N_PROCESS_EXHAUSTED: kind_str = "resource"; break;
    case N_PROCESS_FOREIGN_CALL: kind_str = "foreign_call"; break;
    case N_PROCESS_STOPPED: kind_str = "stopped"; break;
    default: break;
    }
    PyObject *items[APP_END_FIELDS] = {NULL};
    int failed = 0;
#define PUT(i, value) (failed |= (items[i] = (value)) == NULL)
    char text[256];
    snprintf(text, sizeof text, "%s (code=%lld)", kind_str, (long long)returncode_of(end));
    PUT(0, PyUnicode_FromString(kind_str));
    PUT(1, PyLong_FromLong(returncode_of(end)));
    switch (end->kind) {
    case N_PROCESS_EXITED:
        PUT(2, PyLong_FromLongLong(end->code));
        break;
    case N_PROCESS_ABORTED:
        PUT(3, PyLong_FromUnsignedLongLong(end->thread));
        PUT(4, PyLong_FromUnsignedLongLong(end->address));
        break;
    case N_PROCESS_FAULTED:
        PUT(3, PyLong_FromUnsignedLongLong(end->thread));
        PUT(4, PyLong_FromUnsignedLongLong(end->pc));
        PUT(5, PyLong_FromUnsignedLongLong(end->cpu));
        PUT(6, PyLong_FromUnsignedLongLong(end->address));
        PUT(7, PyLong_FromUnsignedLongLong(end->exception));
        PUT(8, PyLong_FromUnsignedLongLong(end->error));
        break;
    case N_PROCESS_EXHAUSTED:
        PUT(3, PyLong_FromUnsignedLongLong(end->thread));
        PUT(4, PyLong_FromUnsignedLongLong(end->pc));
        PUT(5, PyLong_FromUnsignedLongLong(end->cpu));
        PUT(6, PyLong_FromUnsignedLongLong(end->address));
        PUT(9, PyUnicode_FromString(end->resource == N_RESOURCE_STACK ? "stack" : "memory"));
        break;
    case N_PROCESS_FOREIGN_CALL:
        PUT(3, PyLong_FromUnsignedLongLong(end->thread));
        PUT(4, PyLong_FromUnsignedLongLong(end->pc));
        PUT(5, PyLong_FromUnsignedLongLong(end->cpu));
        PUT(10, PyLong_FromUnsignedLongLong(end->call));
        break;
    case N_PROCESS_STOPPED: {
        const char *rs = end->stop == N_STOP_TERMINATED ? "asked"
                         : end->stop == N_STOP_JOB ? "job"
                         : end->stop == N_STOP_POWER ? "power" : "unknown";
        PUT(11, PyUnicode_FromString(rs));
        PUT(12, PyLong_FromUnsignedLongLong(end->by_node));
        PUT(13, PyUnicode_FromString(""));
        break;
    }
    default:
        break;
    }
    PUT(14, PyUnicode_FromString(text));
#undef PUT
    PyObject *v = failed ? NULL : PyStructSequence_New(state->AppEndType);
    for (int i = 0; i < APP_END_FIELDS; i++) {
        if (v == NULL) {
            Py_XDECREF(items[i]);
        }
        else {
            PyStructSequence_SET_ITEM(v, i, items[i] != NULL ? items[i] : Py_NewRef(Py_None));
        }
    }
    return v;
}

static PyObject *
nocturne__wait(PyObject *module, PyObject *args)
{
    long long app_val;
    PyObject *timeout = Py_None;
    if (!PyArg_ParseTuple(args, "L|O:_wait", &app_val, &timeout)) {
        return NULL;
    }
    n_handle proc = (n_handle)app_val;
    uint64_t deadline = N_CLOCK_NEVER;
    if (timeout != Py_None) {
        PyTime_t ns;
        if (_PyTime_FromSecondsObject(&ns, timeout, _PyTime_ROUND_TIMEOUT) < 0) {
            return NULL;
        }
        deadline = ns <= 0 ? 0 : n_clock_after((uint64_t)ns);
    }
    for (;;) {
        struct n_process_end end;
        memset(&end, 0, sizeof end);
        n_result error = 0;
        enum wait_outcome outcome;
        Py_BEGIN_ALLOW_THREADS
        outcome = wait_app(proc, deadline, &end, &error);
        Py_END_ALLOW_THREADS
        switch (outcome) {
        case WAIT_ENDED:
            return app_end_make(get_state(module), &end);
        case WAIT_DEADLINE:
            Py_RETURN_NONE;
        case WAIT_FAILED:
            return raise_result(error, NULL);
        case WAIT_INTERRUPTED:
            if (PyErr_CheckSignals() < 0) {
                return NULL;
            }
            break;
        }
    }
}

static PyObject *
nocturne__stop(PyObject *module, PyObject *arg)
{
    n_handle proc;
    if (handle_argument(arg, &proc) < 0) {
        return NULL;
    }
    n_result r = n_handle_call(proc, N_PROCESS_TERMINATE, NULL, 0);
    return r < 0 ? raise_result(r, NULL) : Py_NewRef(Py_None);
}

static PyObject *
nocturne__handle_close(PyObject *module, PyObject *arg)
{
    n_handle h;
    if (handle_argument(arg, &h) < 0) {
        return NULL;
    }
    if (h <= 0) {
        Py_RETURN_NONE;
    }
    n_result r = n_handle_close(h);
    return r < 0 ? raise_result(r, NULL) : Py_NewRef(Py_None);
}

static PyObject *
nocturne__inherited_handle(PyObject *module, PyObject *arg)
{
    long long idx = PyLong_AsLongLong(arg);
    if (idx == -1 && PyErr_Occurred()) {
        return NULL;
    }
    if (idx < 0) {
        return raise_result(-N_ERR_NO_HANDLE, NULL);
    }
    n_handle h = _Py_nocturne_inherited_handle((uint64_t)idx);
    if (h <= 0) {
        return raise_result(-N_ERR_NO_HANDLE, NULL);
    }
    return PyLong_FromLongLong(h);
}

static uint64_t
self_pid(void)
{
    static uint64_t cached = 0;
    if (cached == 0) {
        const struct n_startup_frame *sf = n_process_startup();
        if (sf != NULL && sf->process > 0) {
            cached = query_process_number(sf->process);
        }
    }
    return cached;
}

static PyObject *
nocturne__app_open(PyObject *module, PyObject *arg)
{
    long long id = PyLong_AsLongLong(arg);
    if (id == -1 && PyErr_Occurred()) {
        return NULL;
    }
    const struct n_startup_frame *sf = n_process_startup();
    if (sf != NULL && sf->process > 0 && (uint64_t)id == self_pid()) {
        n_handle dup = 0;
        n_result r = n_handle_duplicate(sf->process, N_ACCESS_QUERY | N_ACCESS_WATCH | N_ACCESS_TRANSFER, &dup);
        return r < 0 ? raise_result(r, NULL) : PyLong_FromLongLong(dup);
    }
    return raise_result(-N_ERR_NOT_FOUND, NULL);
}

static PyObject *
nocturne__fd_adopt(PyObject *module, PyObject *args)
{
    long long h;
    int readable, writable;
    if (!PyArg_ParseTuple(args, "Lpp:_fd_adopt", &h, &readable, &writable)) {
        return NULL;
    }
    int fd = _Py_fd_adopt((n_handle)h, readable, writable);
    return fd < 0 ? PyErr_SetFromErrno(PyExc_OSError) : PyLong_FromLong(fd);
}

static PyObject *
nocturne__fd_handle(PyObject *module, PyObject *arg)
{
    int fd;
    if (fd_argument(arg, &fd) < 0) {
        return NULL;
    }
    n_handle h = _Py_fd_handle(fd);
    return h <= 0 ? PyErr_SetFromErrno(PyExc_OSError) : PyLong_FromLongLong(h);
}

static PyObject *
nocturne__find_program(PyObject *module, PyObject *arg)
{
    path_arg name = PATH_ARG(false, false);
    if (!path_converter(arg, &name)) {
        return NULL;
    }
    char path[_PY_PATH_MAX];
    n_result found;
    Py_BEGIN_ALLOW_THREADS
    found = _Py_nocturne_find_program(name.narrow, path);
    Py_END_ALLOW_THREADS
    bool fits = found >= 0 && (size_t)found < sizeof path;
    PyObject *result = fits ? path_name(&name, path, (size_t)found) : Py_NewRef(Py_None);
    path_clear(&name);
    return result;
}

static PyObject *
nocturne_system(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"command", NULL};
    PyObject *command;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O&:system", keywords, PyUnicode_FSConverter, &command)) {
        return NULL;
    }
    PyObject *result = NULL, *strings = NULL, *keep = NULL;
    const char **envp = NULL;
    uint32_t envc = 0;
    char sh[_PY_PATH_MAX], folder[_PY_PATH_MAX];
    if (PySys_Audit("os.system", "(O)", command) < 0) {
        goto done;
    }
    n_result found = _Py_nocturne_find_program("sh", sh);
    if (found < 0) {
        errno = ENOENT;
        PyErr_SetFromErrnoWithFilename(PyExc_OSError, "sh");
        goto done;
    }
    if (_Py_nocturne_getcwd(folder) < 0) {
        PyErr_SetFromErrno(PyExc_OSError);
        goto done;
    }
    strings = environment_snapshot();
    if (strings == NULL) {
        goto done;
    }
    envp = string_array(strings, "environment", &keep, &envc);
    if (envp == NULL) {
        goto done;
    }
    const char *argv[] = {"sh", "-c", PyBytes_AS_STRING(command), NULL};
    const int standard[3] = {0, 1, 2};
    struct n_process_end end;
    memset(&end, 0, sizeof end);
    n_result error = 0;
    enum wait_outcome outcome = WAIT_FAILED;
    Py_BEGIN_ALLOW_THREADS
    n_handle proc = 0;
    n_result lr = launch_app(sh, argv, 3, envp, envc, standard, folder, NULL, 0, &proc);
    if (lr < 0) {
        error = lr;
    }
    else {
        outcome = wait_app(proc, N_CLOCK_NEVER, &end, &error);
        if (outcome == WAIT_INTERRUPTED) {
            (void)n_handle_call(proc, N_PROCESS_TERMINATE, NULL, 0);
            (void)wait_app(proc, n_clock_after(5 * N_NS_PER_S), &end, &error);
        }
        n_handle_close(proc);
    }
    Py_END_ALLOW_THREADS
    switch (outcome) {
    case WAIT_ENDED:
    case WAIT_DEADLINE:
        result = PyLong_FromLong(returncode_of(&end));
        break;
    case WAIT_INTERRUPTED:
        if (PyErr_CheckSignals() == 0) {
            result = PyLong_FromLong(returncode_of(&end));
        }
        break;
    case WAIT_FAILED:
        raise_result(error, NULL);
        break;
    }
done:
    PyMem_Free(envp);
    Py_XDECREF(keep);
    Py_XDECREF(strings);
    Py_DECREF(command);
    return result;
}

static PyObject *
nocturne_getpid(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    return PyLong_FromUnsignedLongLong(self_pid());
}

static PyObject *
nocturne_getppid(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    return PyLong_FromLong(0);
}

static PyObject *
nocturne_getlogin(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    struct n_account *acc = NULL;
    n_result r;
    Py_BEGIN_ALLOW_THREADS
    r = n_accounts_query(0, N_TEXT(N_ACCOUNTS_QUERY_SELF), sizeof *acc, &acc);
    Py_END_ALLOW_THREADS
    if (r <= 0 || acc == NULL) {
        n_free(acc);
        return raise_result(r < 0 ? r : -N_ERR_NOT_FOUND, NULL);
    }
    PyObject *name = PyUnicode_DecodeFSDefaultAndSize((const char *)acc[0].name.utf8_ptr,
                                                      (Py_ssize_t)acc[0].name.byte_len);
    n_free(acc);
    return name;
}

static PyObject *
nocturne__user_folder(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    char folder[_PY_PATH_MAX];
    n_result r = _Py_nocturne_user_folder(folder);
    if (r < 0) {
        return raise_result(r, NULL);
    }
    return PyUnicode_DecodeFSDefault(folder);
}

static PyObject *
nocturne__temp_folder(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    char folder[_PY_PATH_MAX];
    n_result r = _Py_nocturne_temp_folder(folder);
    if (r < 0) {
        return raise_result(r, NULL);
    }
    return PyUnicode_DecodeFSDefault(folder);
}

static PyObject *
nocturne_cpu_count(PyObject *module, PyObject *Py_UNUSED(ignored))
{
    struct n_frame *f = NULL;
    n_handle job = _Py_nocturne_job();
    if (job <= 0 || cmd_handle_query(job, N_TEXT(N_JOB_QUERY_CPUS), sizeof(struct n_job_cpus), &f) < 0) {
        Py_RETURN_NONE;
    }
    uint64_t cpus = 0;
    if (n_frame_is(f, N_JOB_CPUS_SCHEMA)) {
        const struct n_job_cpus *c = n_frame_payload(f);
        cpus = c->usable ? c->usable : c->online;
    }
    n_free(f);
    if (cpus == 0) {
        Py_RETURN_NONE;
    }
    return PyLong_FromUnsignedLongLong(cpus);
}

static PyObject *
nocturne_urandom(PyObject *module, PyObject *arg)
{
    Py_ssize_t size = PyLong_AsSsize_t(arg);
    if (size == -1 && PyErr_Occurred()) {
        return NULL;
    }
    if (size < 0) {
        return PyErr_Format(PyExc_ValueError, "negative argument not allowed");
    }
    PyBytesWriter *writer = PyBytesWriter_Create(size);
    if (writer == NULL) {
        return NULL;
    }
    if (_PyOS_URandom(PyBytesWriter_GetData(writer), size) < 0) {
        PyBytesWriter_Discard(writer);
        return NULL;
    }
    return PyBytesWriter_Finish(writer);
}

static PyObject *
nocturne_strerror(PyObject *module, PyObject *arg)
{
    int code = PyLong_AsInt(arg);
    if (code == -1 && PyErr_Occurred()) {
        return NULL;
    }
    return _Py_strerror(code);
}

static PyObject *
nocturne__exit(PyObject *module, PyObject *args, PyObject *kwargs)
{
    static char *keywords[] = {"status", NULL};
    int status;
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "i:_exit", keywords, &status)) {
        return NULL;
    }
    _Exit(status);
}

/* ---- モジュール定義 ---- */

#define KEYWORDS(f) _PyCFunction_CAST(f), METH_VARARGS | METH_KEYWORDS

static PyMethodDef nocturne_methods[] = {
    {"fspath", nocturne_fspath, METH_O, "fspath(path)\n--\n\nReturn the str or bytes representation of a path-like object."},
    {"stat", KEYWORDS(nocturne_stat), "stat(path, *, dir_fd=None, follow_symlinks=True)\n--\n\nPerform stat on path or fd."},
    {"lstat", KEYWORDS(nocturne_lstat), "lstat(path, *, dir_fd=None)\n--\n\nSame as stat."},
    {"fstat", nocturne_fstat, METH_O, "fstat(fd, /)\n--\n\nPerform stat on fd."},
    {"listdir", KEYWORDS(nocturne_listdir), "listdir(path=None)\n--\n\nReturn a list of the names in the node."},
    {"scandir", KEYWORDS(nocturne_scandir), "scandir(path=None)\n--\n\nReturn an iterator of DirEntry objects."},
    {"mkdir", KEYWORDS(nocturne_mkdir), "mkdir(path, mode=0o777, *, dir_fd=None)\n--\n\nCreate a node."},
    {"rmdir", KEYWORDS(nocturne_rmdir), "rmdir(path, *, dir_fd=None)\n--\n\nRemove an empty node."},
    {"remove", KEYWORDS(nocturne_remove), "remove(path, *, dir_fd=None)\n--\n\nRemove a file."},
    {"unlink", KEYWORDS(nocturne_unlink), "unlink(path, *, dir_fd=None)\n--\n\nRemove a file."},
    {"rename", KEYWORDS(nocturne_rename), "rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None)\n--\n\nRename an entry."},
    {"replace", KEYWORDS(nocturne_replace), "replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None)\n--\n\nReplace an entry."},
    {"getcwd", nocturne_getcwd, METH_NOARGS, "getcwd()\n--\n\nReturn the current folder."},
    {"getcwdb", nocturne_getcwdb, METH_NOARGS, "getcwdb()\n--\n\nReturn the current folder as bytes."},
    {"chdir", KEYWORDS(nocturne_chdir), "chdir(path)\n--\n\nChange the current folder."},
    {"access", KEYWORDS(nocturne_access), "access(path, mode, *, dir_fd=None, effective_ids=False, follow_symlinks=True)\n--\n\nCheck entry existence."},
    {"utime", KEYWORDS(nocturne_utime), "utime(path, times=None, *, ns=<unrepresentable>, dir_fd=None, follow_symlinks=True)\n--\n\nSet modified time."},
    {"truncate", KEYWORDS(nocturne_truncate), "truncate(path, length)\n--\n\nTruncate a file."},
    {"open", KEYWORDS(nocturne_open), "open(path, flags, mode=0o777, *, dir_fd=None)\n--\n\nOpen a file descriptor."},
    {"close", KEYWORDS(nocturne_close), "close(fd)\n--\n\nClose a descriptor."},
    {"closerange", nocturne_closerange, METH_VARARGS, "closerange(fd_low, fd_high, /)\n--\n\nClose descriptors in [fd_low, fd_high)."},
    {"read", nocturne_read, METH_VARARGS, "read(fd, length, /)\n--\n\nRead from a descriptor."},
    {"readinto", nocturne_readinto, METH_VARARGS, "readinto(fd, buffer, /)\n--\n\nRead into a buffer."},
    {"write", nocturne_write, METH_VARARGS, "write(fd, data, /)\n--\n\nWrite to a descriptor."},
    {"lseek", nocturne_lseek, METH_VARARGS, "lseek(fd, position, whence, /)\n--\n\nSeek a file descriptor."},
    {"ftruncate", nocturne_ftruncate, METH_VARARGS, "ftruncate(fd, length, /)\n--\n\nTruncate an open file."},
    {"fsync", nocturne_fsync, METH_O, "fsync(fd)\n--\n\nCommit a file to storage."},
    {"isatty", nocturne_isatty, METH_O, "isatty(fd, /)\n--\n\nReturn True if interactive."},
    {"dup", nocturne_dup, METH_O, "dup(fd, /)\n--\n\nDuplicate a descriptor."},
    {"dup2", KEYWORDS(nocturne_dup2), "dup2(fd, fd2, inheritable=True)\n--\n\nDuplicate fd to fd2."},
    {"pipe", nocturne_pipe, METH_NOARGS, "pipe()\n--\n\nReturn descriptors of a new channel pair."},
    {"get_blocking", nocturne_get_blocking, METH_O, "get_blocking(fd, /)\n--\n\nGet blocking mode."},
    {"set_blocking", nocturne_set_blocking, METH_VARARGS, "set_blocking(fd, blocking, /)\n--\n\nSet blocking mode."},
    {"device_encoding", KEYWORDS(nocturne_device_encoding), "device_encoding(fd)\n--\n\nReturn encoding for interactive fd."},
    {"get_terminal_size", nocturne_get_terminal_size, METH_VARARGS, "get_terminal_size(fd=<unrepresentable>, /)\n--\n\nReturn terminal size."},
    {"putenv", nocturne_putenv, METH_VARARGS, "putenv(name, value, /)\n--\n\nSet environment variable."},
    {"unsetenv", nocturne_unsetenv, METH_O, "unsetenv(name, /)\n--\n\nUnset environment variable."},
    {"system", KEYWORDS(nocturne_system), "system(command)\n--\n\nRun command with sh -c."},
    {"getpid", nocturne_getpid, METH_NOARGS, "getpid()\n--\n\nReturn this process number."},
    {"getppid", nocturne_getppid, METH_NOARGS, "getppid()\n--\n\nReturn 0."},
    {"getlogin", nocturne_getlogin, METH_NOARGS, "getlogin()\n--\n\nReturn current user name."},
    {"cpu_count", nocturne_cpu_count, METH_NOARGS, "cpu_count()\n--\n\nReturn usable CPU count."},
    {"urandom", nocturne_urandom, METH_O, "urandom(size, /)\n--\n\nReturn random bytes."},
    {"strerror", nocturne_strerror, METH_O, "strerror(code, /)\n--\n\nTranslate error code to string."},
    {"_exit", KEYWORDS(nocturne__exit), "_exit(status)\n--\n\nExit immediately."},
    {"_launch", nocturne__launch, METH_VARARGS, "_launch(program, arguments, environment, standard, folder, handles=(), /)\n--\n\nLaunch process."},
    {"_wait", nocturne__wait, METH_VARARGS, "_wait(proc, timeout=None, /)\n--\n\nWait for process end."},
    {"_stop", nocturne__stop, METH_O, "_stop(proc, /)\n--\n\nTerminate process."},
    {"_handle_close", nocturne__handle_close, METH_O, "_handle_close(handle, /)\n--\n\nClose handle."},
    {"_inherited_handle", nocturne__inherited_handle, METH_O, "_inherited_handle(index, /)\n--\n\nTake inherited handle from startup frame."},
    {"_app_open", nocturne__app_open, METH_O, "_app_open(id, /)\n--\n\nDuplicate process handle for self."},
    {"_fd_adopt", nocturne__fd_adopt, METH_VARARGS, "_fd_adopt(handle, readable, writable, /)\n--\n\nAdopt handle as descriptor."},
    {"_fd_handle", nocturne__fd_handle, METH_O, "_fd_handle(fd, /)\n--\n\nGet handle of descriptor."},
    {"_find_program", nocturne__find_program, METH_O, "_find_program(name, /)\n--\n\nFind program path."},
    {"_user_folder", nocturne__user_folder, METH_NOARGS, "_user_folder()\n--\n\nReturn user folder."},
    {"_temp_folder", nocturne__temp_folder, METH_NOARGS, "_temp_folder()\n--\n\nReturn temporary folder."},
    {"make_node", KEYWORDS(nocturne_make_node), "make_node(path, node_type, exist_ok=False)\n--\n\nCreate a typed Nocturne store node."},
    {NULL, NULL}
};

static int
add_int(PyObject *module, const char *name, long value)
{
    return PyModule_AddIntConstant(module, name, value);
}

static int
nocturne_exec(PyObject *module)
{
    nocturne_state *state = get_state(module);
    for (int i = 7; i <= 9; i++) {
        stat_result_fields[i].name = PyStructSequence_UnnamedField;
    }
    state->StatResultType = PyStructSequence_NewType(&stat_result_desc);
    state->TerminalSizeType = PyStructSequence_NewType(&terminal_size_desc);
    state->AppEndType = PyStructSequence_NewType(&app_end_desc);
    state->DirEntryType = (PyTypeObject *)PyType_FromModuleAndSpec(module, &DirEntry_spec, NULL);
    state->ScandirIteratorType = (PyTypeObject *)PyType_FromModuleAndSpec(module, &ScandirIterator_spec, NULL);
    if (state->StatResultType == NULL || state->TerminalSizeType == NULL || state->AppEndType == NULL
        || state->DirEntryType == NULL || state->ScandirIteratorType == NULL) {
        return -1;
    }
    if (PyModule_AddType(module, state->StatResultType) < 0
        || PyModule_AddType(module, state->TerminalSizeType) < 0
        || PyModule_AddType(module, state->AppEndType) < 0
        || PyModule_AddType(module, state->DirEntryType) < 0) {
        return -1;
    }
    if (add_int(module, "O_RDONLY", O_RDONLY) < 0 || add_int(module, "O_WRONLY", O_WRONLY) < 0
        || add_int(module, "O_RDWR", O_RDWR) < 0 || add_int(module, "O_APPEND", O_APPEND) < 0
        || add_int(module, "O_CREAT", O_CREAT) < 0 || add_int(module, "O_TRUNC", O_TRUNC) < 0
        || add_int(module, "O_EXCL", O_EXCL) < 0 || add_int(module, "F_OK", F_OK) < 0
        || add_int(module, "R_OK", R_OK) < 0 || add_int(module, "W_OK", W_OK) < 0
        || add_int(module, "X_OK", X_OK) < 0) {
        return -1;
    }
    PyObject *env = environ_dict();
    if (env == NULL || PyModule_Add(module, "environ", env) < 0) {
        return -1;
    }
    static const char *const have_functions[] = {
        "HAVE_FSTAT",
        "HAVE_FTRUNCATE",
        "HAVE_TRUNCATE",
    };
    PyObject *have = PyList_New((Py_ssize_t)Py_ARRAY_LENGTH(have_functions));
    if (have == NULL) {
        return -1;
    }
    for (size_t i = 0; i < Py_ARRAY_LENGTH(have_functions); i++) {
        PyObject *s = PyUnicode_FromString(have_functions[i]);
        if (s == NULL) {
            Py_DECREF(have);
            return -1;
        }
        PyList_SET_ITEM(have, (Py_ssize_t)i, s);
    }
    if (PyModule_Add(module, "_have_functions", have) < 0) {
        return -1;
    }
    return 0;
}

static int
nocturne_traverse(PyObject *module, visitproc visit, void *arg)
{
    nocturne_state *state = get_state(module);
    Py_VISIT(state->StatResultType);
    Py_VISIT(state->TerminalSizeType);
    Py_VISIT(state->AppEndType);
    Py_VISIT(state->DirEntryType);
    Py_VISIT(state->ScandirIteratorType);
    return 0;
}

static int
nocturne_clear(PyObject *module)
{
    nocturne_state *state = get_state(module);
    Py_CLEAR(state->StatResultType);
    Py_CLEAR(state->TerminalSizeType);
    Py_CLEAR(state->AppEndType);
    Py_CLEAR(state->DirEntryType);
    Py_CLEAR(state->ScandirIteratorType);
    return 0;
}

static void
nocturne_free(void *module)
{
    (void)nocturne_clear((PyObject *)module);
}

static PyModuleDef_Slot nocturne_slots[] = {
    {Py_mod_exec, nocturne_exec},
    {Py_mod_multiple_interpreters, Py_MOD_PER_INTERPRETER_GIL_SUPPORTED},
    {Py_mod_gil, Py_MOD_GIL_NOT_USED},
    {0, NULL}
};

static struct PyModuleDef nocturnemodule = {
    PyModuleDef_HEAD_INIT,
    .m_name = "_nocturne",
    .m_doc = "Nocturne native OS interface for Python.",
    .m_size = sizeof(nocturne_state),
    .m_methods = nocturne_methods,
    .m_slots = nocturne_slots,
    .m_traverse = nocturne_traverse,
    .m_clear = nocturne_clear,
    .m_free = nocturne_free,
};

PyMODINIT_FUNC
PyInit__nocturne(void)
{
    return PyModuleDef_Init(&nocturnemodule);
}
