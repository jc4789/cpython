/* Nocturne の拡張モジュール（真の .NLIB 動的リンク：core/image.h の n_library_load / n_image_symbol）。
   拡張モジュールは .NLIB として読み込まれ、プロセスの終わりまで保持される。 */

#include "Python.h"
#include "pycore_importdl.h"
#include "descriptors.h"

#include <nocturne/core/image.h>
#include <nocturne/core/store.h>

const char *_PyImport_DynLoadFiletab[] = {
    "." _Py_NOCTURNE_SOABI ".NLIB",
    ".NLIB",
    NULL,
};

static PyObject *
message(const char *format, ...)
{
    char text[1024];
    va_list arguments;
    va_start(arguments, format);
    PyOS_vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    return PyUnicode_DecodeUTF8(text, (Py_ssize_t)strlen(text), "surrogateescape");
}

static PyObject *
link_failure_text(const char *pathname, n_result r, const struct n_frame *frame, uint64_t bytes)
{
    char why[512];
    if (frame != NULL && bytes >= sizeof(struct n_frame) &&
        n_frame_fits(frame, bytes) && n_frame_is(frame, N_LINK_FAILURE_SCHEMA) &&
        frame->payload_bytes >= sizeof(struct n_link_failure)) {
        const struct n_link_failure *f = n_frame_payload(frame);
        n_text lib = n_frame_slice_fits(frame, f->library, 1) ? n_frame_text(frame, f->library) : (n_text){0};
        n_text sym = n_frame_slice_fits(frame, f->symbol, 1) ? n_frame_text(frame, f->symbol) : (n_text){0};
        const char *reason_str = "動的リンクに失敗しました";
        switch (f->reason) {
        case N_LINK_LIBRARY: reason_str = "依存ライブラリーが見つかりません"; break;
        case N_LINK_SYMBOL: reason_str = "必要なシンボルが見つかりません"; break;
        case N_LINK_SHAPE: reason_str = "シンボルの形が一致しません"; break;
        case N_LINK_AMBIGUOUS: reason_str = "シンボルが複数一致します"; break;
        case N_LINK_CYCLE: reason_str = "ライブラリー依存が循環しています"; break;
        case N_LINK_KIND: reason_str = "イメージ形式が不正です"; break;
        case N_LINK_RUNTIME: reason_str = "core.NLIB の結び付けに失敗しました"; break;
        default: break;
        }
        return message("%s を読み込めない：%s（library=%.*s symbol=%.*s）",
                       pathname, reason_str,
                       (int)lib.byte_len, lib.utf8_ptr ? (const char *)lib.utf8_ptr : "",
                       (int)sym.byte_len, sym.utf8_ptr ? (const char *)sym.utf8_ptr : "");
    }
    return message("%s を読み込めない：%s", pathname, _Py_result_text(r, why, sizeof why));
}

static int
set_import_error(PyObject *text, const char *shortname, const char *pathname)
{
    if (text == NULL) {
        return -1;
    }
    PyObject *name = PyUnicode_FromString(shortname);
    PyObject *path = name != NULL ? PyUnicode_DecodeFSDefault(pathname) : NULL;
    if (path != NULL) {
        PyErr_SetImportError(text, name, path);
    }
    Py_XDECREF(path);
    Py_XDECREF(name);
    Py_DECREF(text);
    return -1;
}

dl_funcptr
_PyImport_FindSharedFuncptr(const char *prefix, const char *shortname, const char *pathname, FILE *fp)
{
    (void)fp;
    n_handle file = 0;
    n_result r = _Py_nocturne_store_open(pathname, N_STORE_ACCESS_READ | N_STORE_ACCESS_LOAD, &file);
    if (r < 0) {
        char why[256];
        set_import_error(message("%s を開けない：%s", pathname, _Py_result_text(r, why, sizeof why)),
                         shortname, pathname);
        return NULL;
    }
    alignas(8) uint8_t failure_buf[1024];
    memset(failure_buf, 0, sizeof failure_buf);
    const struct n_image *image = NULL;
    Py_BEGIN_ALLOW_THREADS
    r = n_library_load(0, file, (struct n_frame *)failure_buf, sizeof failure_buf, &image);
    Py_END_ALLOW_THREADS
    n_handle_close(file);
    if (r < 0 || image == NULL) {
        set_import_error(link_failure_text(pathname, r, (const struct n_frame *)failure_buf, sizeof failure_buf),
                         shortname, pathname);
        return NULL;
    }
    char funcname[258];
    PyOS_snprintf(funcname, sizeof(funcname), "%.20s_%.200s", prefix, shortname);
    void *address = NULL;
    r = n_image_symbol(image, (n_text){(const uint8_t *)funcname, strlen(funcname)}, NULL, 0, &address);
    return (r < 0 || address == NULL) ? NULL : (dl_funcptr)address;
}
