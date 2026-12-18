/* Nocturne の上の Python のファイル記述子・ストア操作・構造化 I/O・プロセス内シグナル実装。
   64 bit n_handle（0 が無効、> 0 が有効）と core.NLIB / net.NLIB / installer.NLIB / cmd_io のみで構成する。 */
#define _PY_NOCTURNE_RAW_STDIO
#define _PY_NOCTURNE_SIGNAL_IMPL

#include "Python.h"
#include "pycore_signal.h"        // _PyOS_NocturneWait()
#include "descriptors.h"
#include "cmd_io.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <nocturne/installer.h>
#include <nocturne/net.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

/* ==== 1. プロセス内シグナル表（Nocturne/signal.h） ==== */

static _Atomic(uintptr_t) sig_table[NSIG];

_py_nocturne_sighandler_t
_Py_nocturne_signal(int sig, _py_nocturne_sighandler_t func)
{
    if (sig <= 0 || sig >= NSIG) {
        errno = EINVAL;
        return SIG_ERR;
    }
    uintptr_t prev = atomic_exchange_explicit(&sig_table[sig], (uintptr_t)func, memory_order_acq_rel);
    return (_py_nocturne_sighandler_t)prev;
}

int
_Py_nocturne_raise(int sig)
{
    if (sig <= 0 || sig >= NSIG) {
        errno = EINVAL;
        return -1;
    }
    _py_nocturne_sighandler_t h =
        (_py_nocturne_sighandler_t)atomic_load_explicit(&sig_table[sig], memory_order_acquire);
    if (h == SIG_IGN) {
        return 0;
    }
    if (h == SIG_DFL) {
        if (sig == SIGABRT) {
            abort();
        }
        _Exit(128 + sig);
    }
    h(sig);
    return 0;
}

/* ==== 2. errno 説明文 ==== */

const char *
_Py_result_text(n_result r, char *buf, size_t size)
{
    if (buf == NULL || size == 0) {
        return "";
    }
    n_result n = n_result_text(r, (uint8_t *)buf, size - 1);
    if (n < 0) {
        snprintf(buf, size, "error %lld", (long long)r);
        return buf;
    }
    buf[(size_t)n < size - 1 ? (size_t)n : size - 1] = '\0';
    return buf;
}

const char *
_Py_nocturne_errno_text(int code, char *buf, size_t cap)
{
    if (code >= 1 && code <= 21) {
        return _Py_result_text((n_result)code, buf, cap);
    }
    const char *msg = NULL;
    switch (code) {
    case 0: msg = "成功"; break;
    case EPERM: msg = "操作が許可されていません"; break;
    case ESRCH: msg = "プロセスが見つかりません"; break;
    case ECHILD: msg = "子プロセスがありません"; break;
    case EISDIR: msg = "フォルダーです"; break;
    case ENOTDIR: msg = "フォルダーではありません"; break;
    case ESPIPE: msg = "シークできない対象です"; break;
    case ENAMETOOLONG: msg = "名前が長すぎます"; break;
    case EXDEV: msg = "異なるボリューム間の移動はできません"; break;
    case ENOTTY: msg = "端末ではありません"; break;
    case EPROTO: msg = "プロトコルエラー"; break;
    case EMSGSIZE: msg = "メッセージが大きすぎます"; break;
    case ENOTSOCK: msg = "ソケットではありません"; break;
    case EDESTADDRREQ: msg = "宛先アドレスが必要です"; break;
    case EPROTOTYPE: msg = "ソケット種別がプロトコルと一致しません"; break;
    case ENOPROTOOPT: msg = "プロトコルオプションが未対応です"; break;
    case EPROTONOSUPPORT: msg = "プロトコルが未対応です"; break;
    case EOPNOTSUPP: msg = "操作が未対応です"; break;
    case EAFNOSUPPORT: msg = "アドレス族が未対応です"; break;
    case EADDRINUSE: msg = "アドレスは使用中です"; break;
    case EADDRNOTAVAIL: msg = "アドレスを割り当てられません"; break;
    case ENETDOWN: msg = "ネットワークが停止しています"; break;
    case ENETUNREACH: msg = "ネットワークに到達できません"; break;
    case ECONNABORTED: msg = "接続が中断されました"; break;
    case ECONNRESET: msg = "相手から接続が切断されました"; break;
    case ENOBUFS: msg = "バッファー領域が不足しています"; break;
    case EISCONN: msg = "すでに接続されています"; break;
    case ENOTCONN: msg = "接続されていません"; break;
    case ESHUTDOWN: msg = "送信側が閉じられています"; break;
    case ECONNREFUSED: msg = "接続が拒否されました"; break;
    case EHOSTDOWN: msg = "ホストが停止しています"; break;
    case EHOSTUNREACH: msg = "ホストに到達できません"; break;
    case EALREADY: msg = "操作はすでに進行中です"; break;
    case EINPROGRESS: msg = "操作が進行中です"; break;
    case ECANCELED: msg = "操作が取り消されました"; break;
    case EMFILE: msg = "開いている記述子が多すぎます"; break;
    case EFBIG: msg = "ファイルが大きすぎます"; break;
    case EROFS: msg = "読み取り専用のボリュームです"; break;
    case ENODEV: msg = "デバイスがありません"; break;
    case ENXIO: msg = "デバイスまたはアドレスがありません"; break;
    case E2BIG: msg = "引数リストが長すぎます"; break;
    case ENOEXEC: msg = "実行形式が不正です"; break;
    case EDEADLK: msg = "デッドロックを回避しました"; break;
    case ELOOP: msg = "リンクの階層が深すぎます"; break;
    case EOVERFLOW: msg = "値がデータ型の範囲を超えました"; break;
    case ENODATA: msg = "データがありません"; break;
    default:
        snprintf(buf, cap, "不明なエラー %d", code);
        return buf;
    }
    snprintf(buf, cap, "%s", msg);
    return buf;
}

static int
fail(n_result r)
{
    errno = (int)(r < 0 ? -r : r);
    return -1;
}

/* ==== 3. 起動文脈・プロセス環境・ストア文脈 ==== */

static struct {
    PyMutex lock;
    struct cmd_ctx ctx;
    bool initialized;
    n_handle err_channel;
    n_handle owned_cwd;      /* chdir で新しく開いた cwd（閉じる対象） */
    n_handle cached_net;
    char **initial_env;
    size_t initial_env_count;
    n_handle *given_handles;
    uint64_t given_count;
    char **py_argv;
    int py_argc;
} proc_ctx;

static char *
dup_cstr(const char *s, size_t len)
{
    char *p = malloc(len + 1);
    if (p == NULL) {
        return NULL;
    }
    if (len > 0) {
        memcpy(p, s, len);
    }
    p[len] = '\0';
    return p;
}

n_result
_Py_nocturne_handle_query(n_handle h, n_text name, uint64_t min_payload, struct n_frame **out)
{
    return cmd_handle_query(h, name, min_payload, out);
}

bool
_Py_nocturne_handle_type_is(n_handle h, const char *type)
{
    return cmd_handle_type_is(h, type);
}

n_result
_Py_nocturne_cq_create(uint64_t entries, n_handle *cq_out)
{
    if (entries < 8) {
        entries = 8;
    }
    N_FRAME_OF(struct n_completion_queue_create) req = {
        n_frame_head(N_COMPLETION_QUEUE_CREATE_SCHEMA, sizeof(struct n_completion_queue_create), 0),
        {entries, 0},
    };
    struct n_frames fr = {&req.head, sizeof req, NULL, 0};
    return n_object_create(N_TEXT(N_TYPE_COMPLETION_QUEUE), _Py_nocturne_job(), &fr, cq_out);
}

n_handle
_Py_nocturne_job(void)
{
    const struct n_startup_frame *sf = proc_ctx.ctx.sf ? proc_ctx.ctx.sf : n_process_startup();
    return sf ? sf->job : 0;
}

n_handle
_Py_nocturne_ctrl(void)
{
    return proc_ctx.ctx.ctrl;
}

n_handle
_Py_nocturne_volume(void)
{
    return proc_ctx.ctx.volume;
}

n_handle
_Py_nocturne_cwd_handle(void)
{
    PyMutex_Lock(&proc_ctx.lock);
    n_handle h = proc_ctx.ctx.cwd;
    PyMutex_Unlock(&proc_ctx.lock);
    return h;
}

n_handle
_Py_nocturne_net_handle(void)
{
    PyMutex_Lock(&proc_ctx.lock);
    n_handle h = proc_ctx.cached_net;
    if (h <= 0) {
        n_handle opened = 0;
        if (n_net_open(0, &opened) >= 0 && opened > 0) {
            proc_ctx.cached_net = opened;
            h = opened;
        }
    }
    PyMutex_Unlock(&proc_ctx.lock);
    return h;
}

n_handle
_Py_nocturne_inherited_handle(uint64_t index)
{
    PyMutex_Lock(&proc_ctx.lock);
    n_handle h = 0;
    if (index < proc_ctx.given_count) {
        h = proc_ctx.given_handles[index];
        proc_ctx.given_handles[index] = 0;
    }
    PyMutex_Unlock(&proc_ctx.lock);
    return h;
}

size_t
_Py_nocturne_initial_env_count(void)
{
    return proc_ctx.initial_env_count;
}

const char *
_Py_nocturne_initial_env_at(size_t index)
{
    if (index >= proc_ctx.initial_env_count) {
        return NULL;
    }
    return proc_ctx.initial_env[index];
}

n_result
_Py_nocturne_program_path(char out[_PY_PATH_MAX])
{
    const struct n_startup_frame *sf = proc_ctx.ctx.sf ? proc_ctx.ctx.sf : n_process_startup();
    if (sf == NULL || sf->program <= 0) {
        snprintf(out, _PY_PATH_MAX, "C:\\Programs\\Python\\python.NOS");
        return (n_result)strlen(out);
    }
    char *dir = NULL;
    if (cmd_store_path(sf->program, &dir) < 0 || dir == NULL || dir[0] == '\0') {
        free(dir);
        snprintf(out, _PY_PATH_MAX, "C:\\Programs\\Python\\python.NOS");
        return (n_result)strlen(out);
    }
    /* N_PROCESS_QUERY_IMAGES の先頭イメージのファイル名を可能なら取得し、無ければ python.NOS */
    const char *leaf = "python.NOS";
    char found_name[256] = {0};
    struct n_frame *f = NULL;
    if (sf->process > 0 &&
        cmd_handle_query(sf->process, N_TEXT(N_PROCESS_QUERY_IMAGES), sizeof(struct n_process_image), &f) >= 0) {
        if (n_frame_is(f, N_PROCESS_IMAGES_SCHEMA)) {
            uint64_t count = f->payload_bytes / sizeof(struct n_process_image);
            const struct n_process_image *imgs = n_frame_payload(f);
            if (count > 0 && imgs[0].node_id != 0) {
                n_handle img_h = 0;
                if (cmd_store_open_id(sf->program, imgs[0].node_id, N_STORE_ACCESS_READ, &img_h) >= 0) {
                    struct n_store_info info;
                    if (cmd_store_info(img_h, &info, NULL, 0, found_name, sizeof found_name) >= 0 &&
                        found_name[0] != '\0') {
                        leaf = found_name;
                    }
                    n_handle_close(img_h);
                }
            }
        }
        n_free(f);
    }
    size_t dlen = strlen(dir);
    while (dlen > 3 && dir[dlen - 1] == '\\') {
        dir[--dlen] = '\0';
    }
    int n;
    if (dlen > 0 && dir[dlen - 1] == '\\') {
        n = snprintf(out, _PY_PATH_MAX, "%s%s", dir, leaf);
    }
    else {
        n = snprintf(out, _PY_PATH_MAX, "%s\\%s", dir, leaf);
    }
    free(dir);
    if (n < 0 || (size_t)n >= _PY_PATH_MAX) {
        return -N_ERR_TOO_LARGE;
    }
    return (n_result)n;
}

static void
bootstrap_from_py_start(const struct n_startup_frame *sf)
{
    const struct n_frame *f = sf->frame;
    const struct _py_start_frame *s = n_frame_payload(f);
    proc_ctx.ctx.sf = sf;
    proc_ctx.ctx.flags = s->flags;
    proc_ctx.ctx.cwd = cmd_attached(sf, s->cwd);
    proc_ctx.ctx.out = cmd_attached(sf, s->out);
    proc_ctx.err_channel = s->err ? cmd_attached(sf, s->err) : proc_ctx.ctx.out;
    proc_ctx.ctx.in = cmd_attached(sf, s->in);
    proc_ctx.ctx.ctrl = cmd_attached(sf, s->ctrl);
    proc_ctx.ctx.volume = cmd_attached(sf, s->volume);
    if (n_frame_slice_fits(f, s->cwd_path, 1)) {
        n_text cp = n_frame_text(f, s->cwd_path);
        proc_ctx.ctx.cwd_str = dup_cstr((const char *)cp.utf8_ptr, cp.byte_len);
    }
    if (proc_ctx.ctx.cwd_str == NULL || proc_ctx.ctx.cwd_str[0] == '\0') {
        free(proc_ctx.ctx.cwd_str);
        proc_ctx.ctx.cwd_str = NULL;
        if (proc_ctx.ctx.cwd > 0 && cmd_store_path(proc_ctx.ctx.cwd, &proc_ctx.ctx.cwd_str) >= 0) {
            /* ok */
        }
        else {
            proc_ctx.ctx.cwd_str = dup_cstr("C:\\", 3);
        }
    }
    proc_ctx.ctx.cwd_path = ntext_cstr(proc_ctx.ctx.cwd_str);

    const struct n_command_arg *raw = n_frame_array(f, s->args, sizeof *raw);
    if (raw != NULL && s->args.count > 0) {
        proc_ctx.ctx.args = calloc(s->args.count, sizeof *proc_ctx.ctx.args);
        proc_ctx.ctx.argv = calloc(s->args.count + 1, sizeof *proc_ctx.ctx.argv);
        if (proc_ctx.ctx.args != NULL && proc_ctx.ctx.argv != NULL) {
            proc_ctx.ctx.argc = s->args.count;
            for (uint64_t i = 0; i < s->args.count; i++) {
                struct cmd_arg *a = &proc_ctx.ctx.args[i];
                a->kind = raw[i].kind;
                if (n_frame_slice_fits(f, raw[i].name, 1)) a->name = n_frame_text(f, raw[i].name);
                if (n_frame_slice_fits(f, raw[i].text, 1)) a->text = n_frame_text(f, raw[i].text);
                a->number = raw[i].number;
                a->handle = cmd_attached(sf, raw[i].handle);
                a->flags = raw[i].flags;
                proc_ctx.ctx.argv[i] = dup_cstr((const char *)a->text.utf8_ptr, a->text.byte_len);
            }
        }
    }

    const struct n_frame_slice *env_slices = n_frame_array(f, s->env, sizeof *env_slices);
    if (env_slices != NULL && s->env.count > 0) {
        proc_ctx.initial_env = calloc(s->env.count, sizeof *proc_ctx.initial_env);
        if (proc_ctx.initial_env != NULL) {
            size_t n = 0;
            for (uint64_t i = 0; i < s->env.count; i++) {
                if (n_frame_slice_fits(f, env_slices[i], 1)) {
                    n_text kv = n_frame_text(f, env_slices[i]);
                    char *copy = dup_cstr((const char *)kv.utf8_ptr, kv.byte_len);
                    if (copy != NULL) {
                        proc_ctx.initial_env[n++] = copy;
                    }
                }
            }
            proc_ctx.initial_env_count = n;
        }
    }

    if (s->given_count > 0 && s->given_offset <= sf->handle_count &&
        s->given_count <= sf->handle_count - s->given_offset) {
        proc_ctx.given_handles = calloc(s->given_count, sizeof *proc_ctx.given_handles);
        if (proc_ctx.given_handles != NULL) {
            memcpy(proc_ctx.given_handles, sf->handles + s->given_offset,
                   s->given_count * sizeof *proc_ctx.given_handles);
            proc_ctx.given_count = s->given_count;
        }
    }
}

void
_Py_nocturne_bootstrap(const struct n_startup_frame *sf, int *out_argc, char ***out_argv)
{
    if (proc_ctx.initialized) {
        *out_argc = proc_ctx.py_argc;
        *out_argv = proc_ctx.py_argv;
        return;
    }
    proc_ctx.initialized = true;
    if (sf != NULL && sf->frame != NULL && n_frame_fits(sf->frame, sf->frame_bytes) &&
        n_frame_is(sf->frame, _PY_START_SCHEMA) &&
        sf->frame->payload_bytes >= sizeof(struct _py_start_frame)) {
        bootstrap_from_py_start(sf);
    }
    else {
        (void)cmd_init(&proc_ctx.ctx, sf);
        proc_ctx.err_channel = proc_ctx.ctx.out;
    }

    char prog[_PY_PATH_MAX];
    if (_Py_nocturne_program_path(prog) < 0) {
        snprintf(prog, sizeof prog, "C:\\Programs\\Python\\python.NOS");
    }

    size_t argc = (size_t)proc_ctx.ctx.argc + 1;
    char **argv = calloc(argc + 1, sizeof *argv);
    if (argv != NULL) {
        argv[0] = dup_cstr(prog, strlen(prog));
        for (uint64_t i = 0; i < proc_ctx.ctx.argc; i++) {
            const char *s = proc_ctx.ctx.argv && proc_ctx.ctx.argv[i] ? proc_ctx.ctx.argv[i] : "";
            argv[i + 1] = dup_cstr(s, strlen(s));
        }
        argv[argc] = NULL;
    }
    proc_ctx.py_argc = argv ? (int)argc : 0;
    proc_ctx.py_argv = argv;
    *out_argc = proc_ctx.py_argc;
    *out_argv = proc_ctx.py_argv;
}

void
_Py_nocturne_shutdown(int status)
{
    if (proc_ctx.ctx.out > 0 && !proc_ctx.ctx.done_sent) {
        if (_Py_nocturne_handle_type_is(proc_ctx.ctx.out, N_TYPE_CHANNEL)) {
            (void)cmd_send_done(&proc_ctx.ctx, (int64_t)status);
        }
        else {
            proc_ctx.ctx.done_sent = true;
        }
    }
    if (proc_ctx.owned_cwd > 0) {
        n_handle_close(proc_ctx.owned_cwd);
        proc_ctx.owned_cwd = 0;
    }
    if (proc_ctx.cached_net > 0) {
        n_handle_close(proc_ctx.cached_net);
        proc_ctx.cached_net = 0;
    }
}

/* ==== 4. パス・ストア操作 ==== */

n_result
_Py_nocturne_getcwd(char out[_PY_PATH_MAX])
{
    PyMutex_Lock(&proc_ctx.lock);
    const char *cwd = proc_ctx.ctx.cwd_str ? proc_ctx.ctx.cwd_str : "C:\\";
    size_t len = strlen(cwd);
    if (len >= _PY_PATH_MAX) {
        PyMutex_Unlock(&proc_ctx.lock);
        return -ENAMETOOLONG;
    }
    memcpy(out, cwd, len + 1);
    PyMutex_Unlock(&proc_ctx.lock);
    return (n_result)len;
}

int
_Py_complete_path(const char *name, char out[_PY_PATH_MAX])
{
    char cwd[_PY_PATH_MAX];
    if (_Py_nocturne_getcwd(cwd) < 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    char *full = NULL;
    n_result r = cmd_path_normalize(cwd, name ? name : ".", &full);
    if (r < 0) {
        return fail(r);
    }
    size_t len = strlen(full);
    if (len >= _PY_PATH_MAX) {
        free(full);
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, full, len + 1);
    free(full);
    return (int)len;
}

static n_result
store_open_locked(const char *path, uint64_t access, n_handle *out)
{
    n_handle h = 0;
    bool owned = false;
    n_result r = cmd_store_open(&proc_ctx.ctx, path, access, &h, &owned);
    if (r < 0) {
        return r;
    }
    if (!owned) {
        n_handle dup = 0;
        struct n_store_info info;
        uint64_t cur_access = access;
        if (cmd_store_info(h, &info, NULL, 0, NULL, 0) >= 0) {
            cur_access = info.access;
        }
        r = n_handle_duplicate(h, cur_access, &dup);
        if (r < 0) {
            return r;
        }
        *out = dup;
        return 0;
    }
    *out = h;
    return 0;
}

n_result
_Py_nocturne_store_open(const char *path, uint64_t access, n_handle *out)
{
    PyMutex_Lock(&proc_ctx.lock);
    n_result r = store_open_locked(path, access, out);
    PyMutex_Unlock(&proc_ctx.lock);
    return r;
}

n_result
_Py_nocturne_store_create(const char *path, uint64_t access, uint64_t open_flags,
                          const char *type_name, n_handle *out)
{
    PyMutex_Lock(&proc_ctx.lock);
    n_result r = cmd_store_create(&proc_ctx.ctx, path, access, open_flags, type_name, out);
    PyMutex_Unlock(&proc_ctx.lock);
    return r;
}

n_result
_Py_nocturne_store_open_parent(const char *path, uint64_t access, n_handle *parent_out, char leaf[256])
{
    PyMutex_Lock(&proc_ctx.lock);
    n_handle p = 0;
    bool owned = false;
    char *leaf_alloc = NULL;
    n_result r = cmd_store_open_parent(&proc_ctx.ctx, path, access, &p, &owned, &leaf_alloc);
    if (r >= 0) {
        size_t len = strlen(leaf_alloc);
        if (len >= 256) {
            if (owned) n_handle_close(p);
            free(leaf_alloc);
            PyMutex_Unlock(&proc_ctx.lock);
            return -ENAMETOOLONG;
        }
        memcpy(leaf, leaf_alloc, len + 1);
        free(leaf_alloc);
        if (!owned) {
            struct n_store_info info;
            uint64_t cur_access = access;
            if (cmd_store_info(p, &info, NULL, 0, NULL, 0) >= 0) {
                cur_access = info.access;
            }
            n_handle dup = 0;
            r = n_handle_duplicate(p, cur_access, &dup);
            if (r >= 0) {
                *parent_out = dup;
            }
        }
        else {
            *parent_out = p;
        }
    }
    PyMutex_Unlock(&proc_ctx.lock);
    return r;
}

n_result
_Py_nocturne_store_info(n_handle h, struct _Py_nocturne_entry *out)
{
    memset(out, 0, sizeof *out);
    struct n_store_info info;
    n_result r = cmd_store_info(h, &info, out->type, sizeof out->type, out->name, sizeof out->name);
    if (r < 0) {
        return r;
    }
    out->id = info.node_id;
    out->size = info.size;
    out->created = info.created;
    out->modified = info.modified;
    out->is_file = strcmp(out->type, N_TYPE_FILE) == 0;
    return 0;
}

n_result
_Py_nocturne_chdir(const char *path)
{
    char full[_PY_PATH_MAX];
    if (_Py_complete_path(path, full) < 0) {
        return -(n_result)errno;
    }
    n_handle h = 0;
    n_result r = _Py_nocturne_store_open(full, N_STORE_ACCESS_READ, &h);
    if (r < 0) {
        return r;
    }
    struct _Py_nocturne_entry info;
    r = _Py_nocturne_store_info(h, &info);
    if (r < 0) {
        n_handle_close(h);
        return r;
    }
    if (info.is_file) {
        n_handle_close(h);
        return -ENOTDIR;
    }
    char *copy = dup_cstr(full, strlen(full));
    if (copy == NULL) {
        n_handle_close(h);
        return -N_ERR_NO_MEMORY;
    }
    PyMutex_Lock(&proc_ctx.lock);
    if (proc_ctx.owned_cwd > 0) {
        n_handle_close(proc_ctx.owned_cwd);
    }
    free(proc_ctx.ctx.cwd_str);
    proc_ctx.owned_cwd = h;
    proc_ctx.ctx.cwd = h;
    proc_ctx.ctx.cwd_str = copy;
    proc_ctx.ctx.cwd_path = ntext_cstr(copy);
    PyMutex_Unlock(&proc_ctx.lock);
    return 0;
}

n_result
_Py_entry_info(const char *path, struct _Py_nocturne_entry *entry)
{
    n_handle h = 0;
    n_result r = _Py_nocturne_store_open(path, N_STORE_ACCESS_READ, &h);
    if (r < 0) {
        return r;
    }
    r = _Py_nocturne_store_info(h, entry);
    n_handle_close(h);
    return r;
}

n_result
_Py_folder_list(const char *folder, struct _Py_nocturne_entry **entries)
{
    *entries = NULL;
    n_handle dir = 0;
    n_result r = _Py_nocturne_store_open(folder, N_STORE_ACCESS_READ, &dir);
    if (r < 0) {
        return r;
    }
    struct _Py_nocturne_entry dinfo;
    if (_Py_nocturne_store_info(dir, &dinfo) >= 0 && dinfo.is_file) {
        n_handle_close(dir);
        return -ENOTDIR;
    }
    struct cmd_store_item *items = NULL;
    uint64_t count = 0;
    r = cmd_store_list(dir, &items, &count);
    n_handle_close(dir);
    if (r < 0) {
        return r;
    }
    struct _Py_nocturne_entry *list = PyMem_RawCalloc(count ? count : 1, sizeof *list);
    if (list == NULL) {
        cmd_store_items_free(items, count);
        return -N_ERR_NO_MEMORY;
    }
    for (uint64_t i = 0; i < count; i++) {
        list[i].id = items[i].node_id;
        list[i].size = items[i].size;
        list[i].created = items[i].created;
        list[i].modified = items[i].modified;
        list[i].is_file = items[i].is_file;
        snprintf(list[i].name, sizeof list[i].name, "%s", items[i].name ? items[i].name : "");
        snprintf(list[i].type, sizeof list[i].type, "%s", items[i].type ? items[i].type : "");
    }
    cmd_store_items_free(items, count);
    *entries = list;
    return (n_result)count;
}

void
_Py_entry_stat(const struct _Py_nocturne_entry *entry, struct _Py_stat_struct *status)
{
    memset(status, 0, sizeof *status);
    status->st_ino = entry->id;
    status->st_mode = entry->is_file ? (S_IFREG | 0666) : (S_IFDIR | 0777);
    status->st_nlink = 1;
    status->st_size = (int64_t)entry->size;
    int64_t sec = entry->modified / (int64_t)N_NS_PER_S;
    int64_t nsec = entry->modified % (int64_t)N_NS_PER_S;
    if (nsec < 0) {
        sec -= 1;
        nsec += (int64_t)N_NS_PER_S;
    }
    status->st_mtime = sec;
    status->st_mtime_nsec = (int)nsec;
    status->st_atime = status->st_ctime = status->st_mtime;
    status->st_atime_nsec = status->st_ctime_nsec = status->st_mtime_nsec;
}

int
_Py_path_stat(const char *name, struct _Py_stat_struct *status)
{
    char path[_PY_PATH_MAX];
    if (_Py_complete_path(name, path) < 0) {
        return -1;
    }
    struct _Py_nocturne_entry entry;
    n_result r = _Py_entry_info(path, &entry);
    if (r < 0) {
        return fail(r);
    }
    _Py_entry_stat(&entry, status);
    return 0;
}

static bool
file_exists_at(const char *path)
{
    struct _Py_nocturne_entry e;
    return _Py_entry_info(path, &e) >= 0 && e.is_file;
}

static bool
has_nos_ext(const char *name)
{
    size_t len = strlen(name);
    return len >= 4 && cmd_ascii_casecmp(name + len - 4, ".NOS") == 0;
}

static n_result
try_program_stem(const char *stem, char out[_PY_PATH_MAX])
{
    /* 1. 自身のプログラムフォルダー直下 */
    char self_path[_PY_PATH_MAX];
    if (_Py_nocturne_program_path(self_path) >= 0) {
        char *slash = strrchr(self_path, '\\');
        if (slash != NULL) {
            *slash = '\0';
            int n = snprintf(out, _PY_PATH_MAX, "%s\\%s.NOS", self_path, stem);
            if (n > 0 && (size_t)n < _PY_PATH_MAX && file_exists_at(out)) {
                return (n_result)n;
            }
        }
    }

    /* 2. プログラム索引サービス（installer.NLIB の n_programs_find） */
    struct n_program_entry *entries = NULL;
    n_result count = n_programs_find(0, N_TEXT("command"), ntext_cstr(stem), sizeof *entries, &entries);
    if (count > 0 && entries != NULL) {
        n_handle vol = _Py_nocturne_volume();
        for (n_result i = 0; i < count; i++) {
            if (vol > 0 && entries[i].node_id != 0) {
                n_handle pnode = 0;
                if (cmd_store_open_id(vol, entries[i].node_id, N_STORE_ACCESS_READ, &pnode) >= 0) {
                    char *dir = NULL;
                    if (cmd_store_path(pnode, &dir) >= 0 && dir != NULL) {
                        int n = snprintf(out, _PY_PATH_MAX, "%s\\%s.NOS", dir, stem);
                        if (n > 0 && (size_t)n < _PY_PATH_MAX && file_exists_at(out)) {
                            free(dir);
                            n_handle_close(pnode);
                            n_free(entries);
                            return (n_result)n;
                        }
                        /* 宣言から [command.<stem>].image を引く */
                        struct cmd_store_item *items = NULL;
                        uint64_t ic = 0;
                        if (cmd_store_list(pnode, &items, &ic) >= 0) {
                            for (uint64_t j = 0; j < ic; j++) {
                                if (!items[j].is_file || !has_nos_ext(items[j].name)) {
                                    continue;
                                }
                                n_handle img = 0;
                                if (n_handle_open(pnode, ntext_cstr(items[j].name), N_STORE_ACCESS_READ, NULL, &img) < 0) {
                                    continue;
                                }
                                alignas(8) uint8_t dbuf[4096];
                                n_result dr = n_declaration_read(img, 0, (struct n_frame *)dbuf, sizeof dbuf);
                                n_handle_close(img);
                                if (dr > 0 && n_frame_fits((const struct n_frame *)dbuf, (uint64_t)dr)) {
                                    const struct n_frame *df = (const struct n_frame *)dbuf;
                                    n_result ctab = n_declaration_find(df, 0, N_TEXT("command"));
                                    n_result sub = ctab >= 0 ? n_declaration_find(df, (uint64_t)ctab, ntext_cstr(stem)) : -1;
                                    if (sub >= 0) {
                                        const struct n_declaration *decl = n_frame_payload(df);
                                        const struct n_declaration_value *vals = n_frame_array(df, decl->values, sizeof *vals);
                                        n_result im = n_declaration_find(df, (uint64_t)sub, N_TEXT("image"));
                                        const char *chosen = items[j].name;
                                        char img_name[256] = {0};
                                        if (im >= 0 && vals != NULL && vals[im].kind == N_DECLARATION_TEXT &&
                                            n_frame_slice_fits(df, vals[im].text, 1)) {
                                            n_text t = n_frame_text(df, vals[im].text);
                                            if (t.byte_len > 0 && t.byte_len < sizeof img_name) {
                                                memcpy(img_name, t.utf8_ptr, t.byte_len);
                                                img_name[t.byte_len] = '\0';
                                                chosen = img_name;
                                            }
                                        }
                                        int n2 = snprintf(out, _PY_PATH_MAX, "%s\\%s", dir, chosen);
                                        if (n2 > 0 && (size_t)n2 < _PY_PATH_MAX && file_exists_at(out)) {
                                            cmd_store_items_free(items, ic);
                                            free(dir);
                                            n_handle_close(pnode);
                                            n_free(entries);
                                            return (n_result)n2;
                                        }
                                    }
                                }
                            }
                            cmd_store_items_free(items, ic);
                        }
                        free(dir);
                    }
                    n_handle_close(pnode);
                }
            }
        }
        n_free(entries);
    }

    /* 3. システム固定コマンド・SDK フォルダー */
    static const char *const fixed_dirs[] = {
        "C:\\Nocturne\\Programs\\Commands",
        "C:\\Nocturne\\SDK",
        "C:\\Nocturne\\System",
    };
    for (size_t i = 0; i < sizeof fixed_dirs / sizeof fixed_dirs[0]; i++) {
        int n = snprintf(out, _PY_PATH_MAX, "%s\\%s.NOS", fixed_dirs[i], stem);
        if (n > 0 && (size_t)n < _PY_PATH_MAX && file_exists_at(out)) {
            return (n_result)n;
        }
    }

    /* 4. C:\Programs 配下（<dir>\<stem>.NOS と <dir>\bin\<stem>.NOS） */
    struct _Py_nocturne_entry *progs = NULL;
    n_result pcount = _Py_folder_list("C:\\Programs", &progs);
    if (pcount > 0 && progs != NULL) {
        for (n_result i = 0; i < pcount; i++) {
            if (progs[i].is_file) {
                continue;
            }
            int n = snprintf(out, _PY_PATH_MAX, "C:\\Programs\\%s\\%s.NOS", progs[i].name, stem);
            if (n > 0 && (size_t)n < _PY_PATH_MAX && file_exists_at(out)) {
                PyMem_RawFree(progs);
                return (n_result)n;
            }
            n = snprintf(out, _PY_PATH_MAX, "C:\\Programs\\%s\\bin\\%s.NOS", progs[i].name, stem);
            if (n > 0 && (size_t)n < _PY_PATH_MAX && file_exists_at(out)) {
                PyMem_RawFree(progs);
                return (n_result)n;
            }
        }
        PyMem_RawFree(progs);
    }
    return -N_ERR_NOT_FOUND;
}

n_result
_Py_nocturne_find_program(const char *name, char out[_PY_PATH_MAX])
{
    if (name == NULL || name[0] == '\0') {
        return -N_ERR_NOT_FOUND;
    }
    if (strchr(name, '\\') != NULL || strchr(name, '/') != NULL || strchr(name, ':') != NULL) {
        if (_Py_complete_path(name, out) < 0) {
            return -(n_result)errno;
        }
        if (file_exists_at(out)) {
            return (n_result)strlen(out);
        }
        if (!has_nos_ext(out)) {
            size_t len = strlen(out);
            if (len + 4 < _PY_PATH_MAX) {
                memcpy(out + len, ".NOS", 5);
                if (file_exists_at(out)) {
                    return (n_result)(len + 4);
                }
            }
        }
        return -N_ERR_NOT_FOUND;
    }
    char stem[256];
    size_t len = strlen(name);
    if (has_nos_ext(name)) {
        len -= 4;
    }
    if (len == 0 || len >= sizeof stem) {
        return -N_ERR_INVALID;
    }
    memcpy(stem, name, len);
    stem[len] = '\0';
    n_result r = try_program_stem(stem, out);
    if (r >= 0) {
        return r;
    }
    if (cmd_ascii_casecmp(stem, "python3") == 0) {
        return try_program_stem("python", out);
    }
    return -N_ERR_NOT_FOUND;
}

n_result
_Py_nocturne_user_folder(char out[_PY_PATH_MAX])
{
    struct n_account *acc = NULL;
    n_result n = n_accounts_query(0, N_TEXT(N_ACCOUNTS_QUERY_SELF), sizeof *acc, &acc);
    if (n > 0 && acc != NULL && acc[0].name.byte_len > 0) {
        int len = snprintf(out, _PY_PATH_MAX, "C:\\Users\\%.*s",
                           (int)acc[0].name.byte_len, (const char *)acc[0].name.utf8_ptr);
        n_free(acc);
        if (len > 0 && (size_t)len < _PY_PATH_MAX) {
            return (n_result)len;
        }
    }
    else {
        n_free(acc);
    }
    int len = snprintf(out, _PY_PATH_MAX, "C:\\Users\\User");
    return (n_result)len;
}

n_result
_Py_nocturne_temp_folder(char out[_PY_PATH_MAX])
{
    char user[_PY_PATH_MAX];
    if (_Py_nocturne_user_folder(user) >= 0) {
        int len = snprintf(out, _PY_PATH_MAX, "%s\\Temp", user);
        if (len > 0 && (size_t)len < _PY_PATH_MAX) {
            struct _Py_nocturne_entry e;
            if (_Py_entry_info(out, &e) >= 0 && !e.is_file) {
                return (n_result)len;
            }
            n_handle h = 0;
            if (_Py_nocturne_store_create(out, N_STORE_ACCESS_READ | N_STORE_ACCESS_WRITE,
                                          N_STORE_OPEN_CREATE, "node_temp", &h) >= 0) {
                n_handle_close(h);
                return (n_result)len;
            }
        }
    }
    int len = snprintf(out, _PY_PATH_MAX, "C:\\Temp");
    struct _Py_nocturne_entry e;
    if (_Py_entry_info(out, &e) < 0) {
        n_handle h = 0;
        if (_Py_nocturne_store_create(out, N_STORE_ACCESS_READ | N_STORE_ACCESS_WRITE,
                                      N_STORE_OPEN_CREATE, "node_temp", &h) >= 0) {
            n_handle_close(h);
        }
    }
    return (n_result)len;
}

n_result
_Py_nocturne_certificates_folder(char out[_PY_PATH_MAX])
{
    int len = snprintf(out, _PY_PATH_MAX, "C:\\Nocturne\\Certificates");
    return (n_result)len;
}

/* ==== 5. チャンネル構造化テキスト送信・TCP 同期送受信・現在状態確認 ==== */

n_result
_Py_nocturne_channel_send_text(n_handle ch, const void *buf, size_t len, bool is_error)
{
    if (ch <= 0) {
        return 0;
    }
    struct n_frame_build b;
    struct n_command_text *t = n_frame_build_begin(&b, sizeof *t, align8((uint64_t)len));
    if (t == NULL) {
        return -N_ERR_NO_MEMORY;
    }
    t->flags = (is_error ? N_COMMAND_TEXT_ERROR : 0) | N_COMMAND_TEXT_NO_NEWLINE;
    t->text = n_frame_build_bytes(&b, buf, (uint64_t)len, (uint64_t)len);
    struct n_frame *frame = NULL;
    uint64_t bytes = 0;
    n_result r = n_frame_build_end(&b, N_COMMAND_TEXT_SCHEMA, NULL, 0, &frame, &bytes);
    if (r < 0) {
        return r;
    }
    for (;;) {
        r = n_channel_send(ch, frame, bytes);
        if (r != -N_ERR_NO_MEMORY) {
            break;
        }
        int woke = _PyOS_NocturneWait(ch, N_CHANNEL_SENDABLE | N_EVENT_CLOSED, NULL, 0, N_CLOCK_NEVER);
        if (woke < 0) {
            r = -N_ERR_CANCELLED;
            break;
        }
    }
    n_free(frame);
    return r;
}

uint64_t
_Py_nocturne_handle_ready_now(n_handle h, int kind, uint64_t interest)
{
    if (h <= 0 || interest == 0) {
        return 0;
    }
    if (kind == 0) {
        if (_Py_nocturne_handle_type_is(h, N_TYPE_CHANNEL)) kind = _PY_FD_CHANNEL;
        else if (_Py_nocturne_handle_type_is(h, N_TYPE_TCP)) kind = _PY_FD_TCP;
        else if (_Py_nocturne_handle_type_is(h, N_TYPE_UDP)) kind = _PY_FD_UDP;
        else if (_Py_nocturne_handle_type_is(h, N_TYPE_PROCESS)) {
            if (interest & N_PROCESS_ENDED) {
                struct n_frame *f = NULL;
                if (cmd_handle_query(h, N_TEXT(N_PROCESS_QUERY_END), sizeof(struct n_process_end), &f) >= 0) {
                    n_free(f);
                    return N_PROCESS_ENDED;
                }
            }
            return 0;
        }
        else {
            return 0;
        }
    }
    uint64_t ready = 0;
    if (kind == _PY_FD_CHANNEL) {
        if (interest & (N_CHANNEL_RECEIVABLE | N_EVENT_CLOSED)) {
            n_result r = n_channel_receive(h, NULL, 0, N_CHANNEL_PEEK);
            if (r >= 0 || r == -N_ERR_TOO_LARGE) {
                ready |= N_CHANNEL_RECEIVABLE;
            }
            else if (r == -N_ERR_CLOSED) {
                ready |= N_EVENT_CLOSED;
            }
        }
        if (interest & N_CHANNEL_SENDABLE) {
            ready |= N_CHANNEL_SENDABLE;
        }
        return ready & interest;
    }
    if (kind == _PY_FD_TCP) {
        struct n_net_tcp_status st;
        memset(&st, 0, sizeof st);
        if (n_handle_call(h, N_TCP_STATUS, &st, sizeof st) >= 0) {
            if (st.state == N_TCP_CLOSED) {
                ready |= N_EVENT_CLOSED | N_SOCKET_RECEIVABLE | N_SOCKET_SENDABLE;
            }
            else if (st.state == N_TCP_CLOSE_WAIT) {
                ready |= N_SOCKET_RECEIVABLE;
                if (st.send_window > 0) ready |= N_SOCKET_SENDABLE;
            }
            else if (st.state == N_TCP_ESTABLISHED) {
                if (st.readable > 0) ready |= N_SOCKET_RECEIVABLE;
                ready |= N_SOCKET_SENDABLE;
            }
        }
        return ready & interest;
    }
    if (kind == _PY_FD_UDP) {
        if (interest & N_SOCKET_SENDABLE) {
            ready |= N_SOCKET_SENDABLE;
        }
        return ready & interest;
    }
    return 0;
}

n_result
_Py_nocturne_tcp_recv_until(n_handle h, void *buf, size_t len, uint64_t deadline)
{
    for (;;) {
        struct n_net_tcp_receive req = {.data = buf, .bytes = len};
        n_result r = n_handle_call(h, N_TCP_RECEIVE, &req, sizeof req);
        if (r != -N_ERR_NOT_READY || deadline == 0) {
            return r;
        }
        int woke = _PyOS_NocturneWait(h, N_SOCKET_RECEIVABLE | N_EVENT_CLOSED, NULL, 0, deadline);
        if (woke < 0) {
            return -N_ERR_CANCELLED;
        }
        if (woke == 0) {
            return -N_ERR_TIMEOUT;
        }
    }
}

n_result
_Py_nocturne_tcp_send_until(n_handle h, const void *buf, size_t len, uint64_t deadline)
{
    for (;;) {
        struct n_net_tcp_send req = {.data = buf, .bytes = len, .flags = 0};
        n_result r = n_handle_call(h, N_TCP_SEND, &req, sizeof req);
        if (r != -N_ERR_NOT_READY || deadline == 0) {
            return r;
        }
        int woke = _PyOS_NocturneWait(h, N_SOCKET_SENDABLE | N_EVENT_CLOSED, NULL, 0, deadline);
        if (woke < 0) {
            return -N_ERR_CANCELLED;
        }
        if (woke == 0) {
            return -N_ERR_TIMEOUT;
        }
    }
}

/* ==== 6. ファイル記述子表 ==== */

struct open_file {
    n_handle handle;              /* 64 bit ハンドル。0 は未接続ソケット */
    int kind;                     /* _PY_FD_* */
    bool readable;
    bool writable;
    bool append;
    bool blocking;
    bool is_stderr;
    bool interactive;
    uint32_t refs;
    PyMutex lock;
    uint64_t position;
    char *pending;
    size_t pending_at, pending_end;
};

static struct {
    PyMutex lock;
    struct open_file **files;
    int count;
    bool standard;
} table;

static struct open_file *
open_file_make(n_handle handle, int kind)
{
    struct open_file *f = PyMem_RawCalloc(1, sizeof *f);
    if (f == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    f->handle = handle;
    f->kind = kind;
    f->blocking = true;
    f->refs = 1;
    return f;
}

static void
open_file_put(struct open_file *f)
{
    if (__atomic_sub_fetch(&f->refs, 1, __ATOMIC_ACQ_REL) != 0) {
        return;
    }
    if (f->handle > 0) {
        n_handle_close(f->handle);
    }
    PyMem_RawFree(f->pending);
    PyMem_RawFree(f);
}

static int
table_reserve(int count)
{
    if (count <= table.count) {
        return 0;
    }
    int grown = table.count ? table.count : 16;
    while (grown < count) {
        grown *= 2;
    }
    struct open_file **files = PyMem_RawRealloc(table.files, sizeof *files * (size_t)grown);
    if (files == NULL) {
        errno = ENOMEM;
        return -1;
    }
    memset(files + table.count, 0, sizeof *files * (size_t)(grown - table.count));
    table.files = files;
    table.count = grown;
    return 0;
}

static int
detect_handle_kind(n_handle h)
{
    if (h <= 0) {
        return -1;
    }
    if (_Py_nocturne_handle_type_is(h, N_TYPE_FILE)) return _PY_FD_FILE;
    if (_Py_nocturne_handle_type_is(h, N_TYPE_CHANNEL)) return _PY_FD_CHANNEL;
    if (_Py_nocturne_handle_type_is(h, N_TYPE_TCP)) return _PY_FD_TCP;
    if (_Py_nocturne_handle_type_is(h, N_TYPE_UDP)) return _PY_FD_UDP;
    return -1;
}

static n_handle
duplicate_same_access(n_handle h)
{
    if (h <= 0) {
        return 0;
    }
    struct n_frame *f = NULL;
    uint64_t access = N_ACCESS_COMMON;
    if (cmd_handle_query(h, N_TEXT(N_QUERY_TYPE), sizeof(struct n_type_answer), &f) >= 0) {
        if (n_frame_is(f, N_TYPE_SCHEMA)) {
            const struct n_type_answer *a = n_frame_payload(f);
            access = a->access;
        }
        n_free(f);
    }
    n_handle dup = 0;
    if (n_handle_duplicate(h, access, &dup) < 0) {
        return 0;
    }
    return dup;
}

static void
table_standard(void)
{
    if (table.standard) {
        return;
    }
    table.standard = true;
    if (table_reserve(3) < 0) {
        return;
    }
    n_handle srcs[3] = {
        proc_ctx.ctx.in,
        proc_ctx.ctx.out,
        proc_ctx.err_channel ? proc_ctx.err_channel : proc_ctx.ctx.out,
    };
    bool interactive = (proc_ctx.ctx.flags & N_COMMAND_START_INTERACTIVE) != 0;
    for (int fd = 0; fd < 3; fd++) {
        if (srcs[fd] <= 0) {
            continue;
        }
        int kind = detect_handle_kind(srcs[fd]);
        if (kind < 0) {
            continue;
        }
        n_handle dup = duplicate_same_access(srcs[fd]);
        if (dup <= 0) {
            continue;
        }
        struct open_file *f = open_file_make(dup, kind);
        if (f == NULL) {
            n_handle_close(dup);
            continue;
        }
        f->readable = (fd == 0);
        f->writable = (fd != 0);
        f->append = (kind == _PY_FD_FILE && fd != 0);
        f->is_stderr = (fd == 2);
        f->interactive = interactive && (kind == _PY_FD_CHANNEL);
        table.files[fd] = f;
    }
}

static struct open_file *
fd_get(int fd)
{
    struct open_file *f = NULL;
    PyMutex_Lock(&table.lock);
    table_standard();
    if (fd >= 0 && fd < table.count) {
        f = table.files[fd];
    }
    if (f != NULL) {
        __atomic_add_fetch(&f->refs, 1, __ATOMIC_RELAXED);
    }
    PyMutex_Unlock(&table.lock);
    if (f == NULL) {
        errno = EBADF;
    }
    return f;
}

static int
fd_install(struct open_file *f)
{
    PyMutex_Lock(&table.lock);
    table_standard();
    int fd = 0;
    while (fd < table.count && table.files[fd] != NULL) {
        fd++;
    }
    if (table_reserve(fd + 1) < 0) {
        PyMutex_Unlock(&table.lock);
        return -1;
    }
    table.files[fd] = f;
    PyMutex_Unlock(&table.lock);
    return fd;
}

int
_Py_fd_adopt(n_handle handle, int readable, int writable)
{
    int kind = detect_handle_kind(handle);
    if (kind < 0) {
        errno = EBADF;
        return -1;
    }
    struct open_file *f = open_file_make(handle, kind);
    if (f == NULL) {
        return -1;
    }
    f->readable = readable != 0;
    f->writable = writable != 0;
    int fd = fd_install(f);
    if (fd < 0) {
        f->handle = 0;
        open_file_put(f);
    }
    return fd;
}

static n_result
open_file_handle(const char *path, int flags, n_handle *out)
{
    uint64_t access = (flags & O_ACCMODE) == O_RDONLY
        ? N_STORE_ACCESS_READ
        : ((flags & O_ACCMODE) == O_WRONLY ? N_STORE_ACCESS_WRITE : (N_STORE_ACCESS_READ | N_STORE_ACCESS_WRITE));
    n_result r;
    if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
        r = _Py_nocturne_store_create(path, access, N_STORE_OPEN_CREATE | N_STORE_OPEN_NEW, N_TYPE_FILE, out);
    }
    else if (flags & O_CREAT) {
        r = _Py_nocturne_store_create(path, access, N_STORE_OPEN_CREATE, N_TYPE_FILE, out);
    }
    else {
        r = _Py_nocturne_store_open(path, access, out);
    }
    if (r < 0) {
        return r;
    }
    struct _Py_nocturne_entry info;
    if (_Py_nocturne_store_info(*out, &info) >= 0 && !info.is_file) {
        n_handle_close(*out);
        *out = 0;
        return -EISDIR;
    }
    if (flags & O_TRUNC) {
        n_result tr = cmd_store_set_size(*out, 0);
        if (tr < 0) {
            n_handle_close(*out);
            *out = 0;
            return tr;
        }
    }
    return 0;
}

int
_Py_fd_open(const char *name, int flags)
{
    char path[_PY_PATH_MAX];
    if (_Py_complete_path(name, path) < 0) {
        return -1;
    }
    n_handle h = 0;
    n_result r = open_file_handle(path, flags, &h);
    if (r < 0) {
        return fail(r);
    }
    struct open_file *f = open_file_make(h, _PY_FD_FILE);
    if (f == NULL) {
        n_handle_close(h);
        return -1;
    }
    f->readable = (flags & O_ACCMODE) != O_WRONLY;
    f->writable = (flags & O_ACCMODE) != O_RDONLY;
    f->append = (flags & O_APPEND) != 0;
    int fd = fd_install(f);
    if (fd < 0) {
        open_file_put(f);
    }
    return fd;
}

n_handle
_Py_fd_handle(int fd)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return 0;
    }
    n_handle h = __atomic_load_n(&f->handle, __ATOMIC_ACQUIRE);
    open_file_put(f);
    if (h <= 0) {
        errno = ENOTCONN;
        return 0;
    }
    return h;
}

int
_Py_fd_kind(int fd)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int kind = f->kind;
    open_file_put(f);
    return kind;
}

int
_Py_fd_socket(int kind)
{
    struct open_file *f = open_file_make(0, kind);
    if (f == NULL) {
        return -1;
    }
    f->readable = f->writable = true;
    int fd = fd_install(f);
    if (fd < 0) {
        open_file_put(f);
    }
    return fd;
}

int
_Py_fd_attach(int fd, n_handle handle)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    n_handle none = 0;
    bool attached = __atomic_compare_exchange_n(&f->handle, &none, handle, false,
                                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    open_file_put(f);
    if (!attached) {
        errno = EISCONN;
        return -1;
    }
    return 0;
}

int
_Py_fd_detach(int fd, n_handle handle)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    n_handle expected = handle;
    bool detached = __atomic_compare_exchange_n(&f->handle, &expected, 0, false,
                                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    open_file_put(f);
    if (!detached) {
        errno = EISCONN;
        return -1;
    }
    return 0;
}

int
_Py_fd_poll(int fd, n_handle *handle, int *kind_out)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int ready = 0;
    *handle = 0;
    if (kind_out != NULL) {
        *kind_out = f->kind;
    }
    n_handle h = __atomic_load_n(&f->handle, __ATOMIC_ACQUIRE);
    if (f->kind == _PY_FD_FILE) {
        ready = _PY_POLL_READ | _PY_POLL_WRITE;
    }
    else if (h <= 0) {
        ready = _PY_POLL_READ | _PY_POLL_WRITE | _PY_POLL_CLOSED;
    }
    else {
        PyMutex_Lock(&f->lock);
        if (f->pending != NULL) {
            ready |= _PY_POLL_READ;
        }
        PyMutex_Unlock(&f->lock);
        *handle = h;
    }
    open_file_put(f);
    return ready;
}

int
_Py_fd_close(int fd)
{
    struct open_file *f = NULL;
    PyMutex_Lock(&table.lock);
    table_standard();
    if (fd >= 0 && fd < table.count) {
        f = table.files[fd];
        table.files[fd] = NULL;
    }
    PyMutex_Unlock(&table.lock);
    if (f == NULL) {
        errno = EBADF;
        return -1;
    }
    open_file_put(f);
    return 0;
}

void
_Py_fd_close_range(int first, int last)
{
    for (int fd = first < 0 ? 0 : first; fd <= last; fd++) {
        PyMutex_Lock(&table.lock);
        int count = table.count;
        PyMutex_Unlock(&table.lock);
        if (fd >= count) {
            break;
        }
        (void)_Py_fd_close(fd);
    }
}

int
_Py_fd_dup(int fd)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int copy = fd_install(f);
    if (copy < 0) {
        open_file_put(f);
    }
    return copy;
}

int
_Py_fd_dup2(int fd, int fd2)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    if (fd2 < 0) {
        open_file_put(f);
        errno = EBADF;
        return -1;
    }
    if (fd2 == fd) {
        open_file_put(f);
        return fd2;
    }
    PyMutex_Lock(&table.lock);
    if (table_reserve(fd2 + 1) < 0) {
        PyMutex_Unlock(&table.lock);
        open_file_put(f);
        return -1;
    }
    struct open_file *old = table.files[fd2];
    table.files[fd2] = f;
    PyMutex_Unlock(&table.lock);
    if (old != NULL) {
        open_file_put(old);
    }
    return fd2;
}

/* ==== 7. 読み込み・書き込み ==== */

static size_t
take_pending(struct open_file *f, char *buf, size_t count)
{
    size_t n = Py_MIN(count, f->pending_end - f->pending_at);
    memcpy(buf, f->pending + f->pending_at, n);
    f->pending_at += n;
    if (f->pending_at == f->pending_end) {
        PyMem_RawFree(f->pending);
        f->pending = NULL;
        f->pending_at = f->pending_end = 0;
    }
    return n;
}

static int
wait_socket_event(n_handle h, uint64_t interest)
{
    if (_PyOS_NocturneWait(h, interest | N_EVENT_CLOSED, NULL, 0, N_CLOCK_NEVER) < 0) {
        errno = EINTR;
        return -1;
    }
    return 0;
}

static Py_ssize_t
read_socket(struct open_file *f, char *buf, size_t count)
{
    n_handle h = __atomic_load_n(&f->handle, __ATOMIC_ACQUIRE);
    if (h <= 0) {
        errno = ENOTCONN;
        return -1;
    }
    for (;;) {
        n_result r;
        if (f->kind == _PY_FD_TCP) {
            struct n_net_tcp_receive req = {.data = buf, .bytes = count};
            r = n_handle_call(h, N_TCP_RECEIVE, &req, sizeof req);
        }
        else {
            struct n_net_received rec = {.data = buf, .capacity = count};
            struct n_net_receive_list rl = {.list = &rec, .count = 1};
            r = n_handle_call(h, N_UDP_RECEIVE, &rl, sizeof rl);
            if (r > 0) {
                if (rec.reason != 0) {
                    continue;
                }
                r = (n_result)Py_MIN((size_t)rec.bytes, count);
            }
            else if (r == 0) {
                r = -N_ERR_NOT_READY;
            }
        }
        if (r == -N_ERR_NOT_READY) {
            if (!f->blocking) {
                errno = EAGAIN;
                return -1;
            }
            if (wait_socket_event(h, N_SOCKET_RECEIVABLE) < 0) {
                return -1;
            }
            continue;
        }
        return r < 0 ? fail(r) : (Py_ssize_t)r;
    }
}

/* N_COMMAND_*_SCHEMA のフレームをバイト列へ展開する。 */
static bool
extract_command_frame(const struct n_frame *frame, char **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
    if (n_frame_is(frame, N_COMMAND_TEXT_SCHEMA) && frame->payload_bytes >= sizeof(struct n_command_text)) {
        const struct n_command_text *t = n_frame_payload(frame);
        if (!n_frame_slice_fits(frame, t->text, 1)) {
            return true;
        }
        n_text s = n_frame_text(frame, t->text);
        bool add_nl = (t->flags & N_COMMAND_TEXT_NO_NEWLINE) == 0;
        size_t total = (size_t)s.byte_len + (add_nl ? 1 : 0);
        if (total == 0) {
            return true;
        }
        char *m = PyMem_RawMalloc(total);
        if (m == NULL) {
            return false;
        }
        if (s.byte_len > 0) memcpy(m, s.utf8_ptr, s.byte_len);
        if (add_nl) m[s.byte_len] = '\n';
        *out_buf = m;
        *out_len = total;
        return true;
    }
    if (n_frame_is(frame, N_COMMAND_ERROR_SCHEMA) && frame->payload_bytes >= sizeof(struct n_command_error)) {
        const struct n_command_error *e = n_frame_payload(frame);
        if (!n_frame_slice_fits(frame, e->message, 1)) {
            return true;
        }
        n_text s = n_frame_text(frame, e->message);
        bool add_nl = s.byte_len == 0 || s.utf8_ptr[s.byte_len - 1] != '\n';
        size_t total = (size_t)s.byte_len + (add_nl ? 1 : 0);
        char *m = PyMem_RawMalloc(total);
        if (m == NULL) {
            return false;
        }
        if (s.byte_len > 0) memcpy(m, s.utf8_ptr, s.byte_len);
        if (add_nl) m[s.byte_len] = '\n';
        *out_buf = m;
        *out_len = total;
        return true;
    }
    if (n_frame_is(frame, N_COMMAND_INPUT_SCHEMA) && frame->payload_bytes >= sizeof(struct n_command_input)) {
        const struct n_command_input *in = n_frame_payload(frame);
        if (!n_frame_slice_fits(frame, in->line, 1)) {
            return true;
        }
        n_text s = n_frame_text(frame, in->line);
        bool add_nl = s.byte_len == 0 || s.utf8_ptr[s.byte_len - 1] != '\n';
        size_t total = (size_t)s.byte_len + (add_nl ? 1 : 0);
        char *m = PyMem_RawMalloc(total);
        if (m == NULL) {
            return false;
        }
        if (s.byte_len > 0) memcpy(m, s.utf8_ptr, s.byte_len);
        if (add_nl) m[s.byte_len] = '\n';
        *out_buf = m;
        *out_len = total;
        return true;
    }
    if (n_frame_is(frame, N_COMMAND_TABLE_SCHEMA) && frame->payload_bytes >= sizeof(struct n_command_table)) {
        const struct n_command_table *tbl = n_frame_payload(frame);
        const struct n_command_column *cols = n_frame_array(frame, tbl->columns, sizeof *cols);
        const struct n_command_cell *cells = n_frame_array(frame, tbl->cells, sizeof *cells);
        if (cols != NULL && cells != NULL && tbl->columns.count > 0 && tbl->row_count > 0) {
            struct cmd_buf cb;
            cmd_buf_init(&cb);
            uint64_t ncols = tbl->columns.count;
            for (uint64_t r = 0; r < tbl->row_count; r++) {
                for (uint64_t c = 0; c < ncols; c++) {
                    if (c > 0) cmd_buf_append_char(&cb, '\t');
                    uint64_t idx = r * ncols + c;
                    if (idx < tbl->cells.count && n_frame_slice_fits(frame, cells[idx].text, 1)) {
                        n_text ct = n_frame_text(frame, cells[idx].text);
                        cmd_buf_append(&cb, ct.utf8_ptr, ct.byte_len);
                    }
                }
                cmd_buf_append_char(&cb, '\n');
            }
            if (!cb.failed && cb.len > 0) {
                char *m = PyMem_RawMalloc((size_t)cb.len);
                if (m == NULL) {
                    cmd_buf_free(&cb);
                    return false;
                }
                memcpy(m, cb.data, (size_t)cb.len);
                *out_buf = m;
                *out_len = (size_t)cb.len;
            }
            cmd_buf_free(&cb);
        }
        return true;
    }
    /* N_COMMAND_DONE_SCHEMA やその他制御メッセージはデータなしとしてスキップ */
    return true;
}

static Py_ssize_t
read_channel(struct open_file *f, char *buf, size_t count)
{
    struct n_frame *frame = NULL;
    uint64_t cap = 0;
    for (;;) {
        n_result r = n_channel_take(f->handle, false, NULL, &frame, &cap);
        if (r == -N_ERR_CLOSED) {
            n_free(frame);
            return 0;
        }
        if (r == -N_ERR_NOT_READY) {
            if (!f->blocking) {
                n_free(frame);
                return fail(r);
            }
            int woke = _PyOS_NocturneWait(f->handle, N_CHANNEL_RECEIVABLE | N_EVENT_CLOSED,
                                          NULL, 0, N_CLOCK_NEVER);
            if (woke < 0) {
                n_free(frame);
                errno = EINTR;
                return -1;
            }
            continue;
        }
        if (r < 0) {
            n_free(frame);
            return fail(r);
        }
        if (!n_frame_fits(frame, (uint64_t)r)) {
            n_free(frame);
            continue;
        }
        char *msg = NULL;
        size_t mlen = 0;
        bool ok = extract_command_frame(frame, &msg, &mlen);
        n_frame_close(frame, (uint64_t)r);
        if (!ok) {
            n_free(frame);
            errno = ENOMEM;
            return -1;
        }
        if (mlen == 0) {
            continue;
        }
        n_free(frame);
        f->pending = msg;
        f->pending_at = 0;
        f->pending_end = mlen;
        return (Py_ssize_t)take_pending(f, buf, count);
    }
}

Py_ssize_t
_Py_terminal_line(const char *prompt, char *buf, size_t size)
{
    assert(size >= 2);
    if (prompt != NULL && prompt[0] != '\0') {
        (void)_Py_fd_write(1, prompt, strlen(prompt));
    }
    size_t pos = 0;
    while (pos < size - 2) {
        char ch;
        Py_ssize_t n = _Py_fd_read(0, &ch, 1);
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            break;
        }
        buf[pos++] = ch;
        if (ch == '\n') {
            break;
        }
    }
    if (pos == 0) {
        return 0;
    }
    if (buf[pos - 1] != '\n') {
        buf[pos++] = '\n';
    }
    buf[pos] = '\0';
    return (Py_ssize_t)pos;
}

Py_ssize_t
_Py_fd_read(int fd, void *buf, size_t count)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    Py_ssize_t r;
    if (!f->readable) {
        errno = EBADF;
        r = -1;
    }
    else if (count == 0) {
        r = 0;
    }
    else if (f->kind == _PY_FD_TCP || f->kind == _PY_FD_UDP) {
        r = read_socket(f, buf, count);
    }
    else {
        PyMutex_Lock(&f->lock);
        if (f->pending != NULL) {
            r = (Py_ssize_t)take_pending(f, buf, count);
        }
        else if (f->kind == _PY_FD_FILE) {
            n_result got = cmd_store_read_at(f->handle, f->position, buf, count);
            if (got > 0) {
                f->position += (uint64_t)got;
            }
            r = got < 0 ? fail(got) : (Py_ssize_t)got;
        }
        else {
            r = read_channel(f, buf, count);
        }
        PyMutex_Unlock(&f->lock);
    }
    open_file_put(f);
    return r;
}

static Py_ssize_t
write_file(struct open_file *f, const char *buf, size_t count)
{
    if (count == 0) {
        return 0;
    }
    if (f->append) {
        n_result pos = cmd_store_append(f->handle, buf, count);
        if (pos < 0) {
            return fail(pos);
        }
        f->position = (uint64_t)pos + (uint64_t)count;
        return (Py_ssize_t)count;
    }
    n_result done = cmd_store_write_all(f->handle, f->position, buf, count);
    if (done < 0) {
        return fail(done);
    }
    f->position += (uint64_t)done;
    return (Py_ssize_t)done;
}

static Py_ssize_t
write_socket(struct open_file *f, const char *buf, size_t count)
{
    n_handle h = __atomic_load_n(&f->handle, __ATOMIC_ACQUIRE);
    if (h <= 0) {
        errno = ENOTCONN;
        return -1;
    }
    if (f->kind == _PY_FD_UDP) {
        errno = EDESTADDRREQ;
        return -1;
    }
    for (;;) {
        struct n_net_tcp_send req = {.data = buf, .bytes = count, .flags = 0};
        n_result r = n_handle_call(h, N_TCP_SEND, &req, sizeof req);
        if (r == -N_ERR_NOT_READY) {
            if (!f->blocking) {
                errno = EAGAIN;
                return -1;
            }
            if (wait_socket_event(h, N_SOCKET_SENDABLE) < 0) {
                return -1;
            }
            continue;
        }
        return r < 0 ? fail(r) : (Py_ssize_t)r;
    }
}

Py_ssize_t
_Py_fd_write(int fd, const void *buf, size_t count)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    Py_ssize_t r;
    if (!f->writable) {
        errno = EBADF;
        r = -1;
    }
    else if (f->kind == _PY_FD_FILE) {
        PyMutex_Lock(&f->lock);
        r = write_file(f, buf, count);
        PyMutex_Unlock(&f->lock);
    }
    else if (f->kind == _PY_FD_TCP || f->kind == _PY_FD_UDP) {
        r = write_socket(f, buf, count);
    }
    else {
        n_result sent = _Py_nocturne_channel_send_text(f->handle, buf, count, f->is_stderr);
        r = sent < 0 ? fail(sent) : (Py_ssize_t)count;
    }
    open_file_put(f);
    return r;
}

long long
_Py_fd_seek(int fd, long long offset, int whence)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    long long r = -1;
    if (f->kind != _PY_FD_FILE) {
        errno = ESPIPE;
        goto done;
    }
    PyMutex_Lock(&f->lock);
    long long base;
    if (whence == SEEK_SET) {
        base = 0;
    }
    else if (whence == SEEK_CUR) {
        base = (long long)f->position;
    }
    else if (whence == SEEK_END) {
        struct _Py_nocturne_entry info;
        n_result got = _Py_nocturne_store_info(f->handle, &info);
        base = got < 0 ? -1 : (long long)info.size;
        if (got < 0) {
            fail(got);
        }
    }
    else {
        errno = EINVAL;
        base = -1;
    }
    if (base >= 0) {
        if (offset < 0 ? base < -offset : offset > LLONG_MAX - base) {
            errno = EINVAL;
        }
        else {
            f->position = (uint64_t)(base + offset);
            r = (long long)f->position;
        }
    }
    PyMutex_Unlock(&f->lock);
done:
    open_file_put(f);
    return r;
}

int
_Py_fd_truncate(int fd, long long size)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int r;
    if (size < 0) {
        errno = EINVAL;
        r = -1;
    }
    else if (!f->writable || f->kind != _PY_FD_FILE) {
        errno = EBADF;
        r = -1;
    }
    else {
        n_result set = cmd_store_set_size(f->handle, (uint64_t)size);
        r = set < 0 ? fail(set) : 0;
    }
    open_file_put(f);
    return r;
}

int
_Py_fd_sync(int fd)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int r = 0;
    if (f->kind == _PY_FD_FILE) {
        n_result committed = cmd_store_commit(f->handle);
        r = committed < 0 ? fail(committed) : 0;
    }
    else {
        errno = EINVAL;
        r = -1;
    }
    open_file_put(f);
    return r;
}

int
_Py_fd_stat(int fd, struct _Py_stat_struct *status)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int r = 0;
    if (f->kind == _PY_FD_FILE) {
        struct _Py_nocturne_entry entry;
        n_result info = _Py_nocturne_store_info(f->handle, &entry);
        if (info < 0) {
            r = fail(info);
        }
        else {
            _Py_entry_stat(&entry, status);
        }
    }
    else {
        memset(status, 0, sizeof *status);
        status->st_mode = f->interactive ? (S_IFCHR | 0666)
                          : (f->kind == _PY_FD_TCP || f->kind == _PY_FD_UDP) ? (S_IFSOCK | 0666)
                          : (S_IFIFO | 0666);
        status->st_nlink = 1;
    }
    open_file_put(f);
    return r;
}

int
_Py_fd_isatty(int fd)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int r = f->interactive ? 1 : 0;
    open_file_put(f);
    return r;
}

int
_Py_fd_get_blocking(int fd)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    int r = f->blocking ? 1 : 0;
    open_file_put(f);
    return r;
}

int
_Py_fd_set_blocking(int fd, int blocking)
{
    struct open_file *f = fd_get(fd);
    if (f == NULL) {
        return -1;
    }
    PyMutex_Lock(&f->lock);
    f->blocking = blocking != 0;
    PyMutex_Unlock(&f->lock);
    open_file_put(f);
    return 0;
}

/* ==== 8. 標準ストリーム番兵と stdio ディスパッチ（Nocturne/nocturne_defs.h） ==== */

static int std_sentinel_tags[3] = {0, 1, 2};
FILE *const _Py_nocturne_stdin  = (FILE *)&std_sentinel_tags[0];
FILE *const _Py_nocturne_stdout = (FILE *)&std_sentinel_tags[1];
FILE *const _Py_nocturne_stderr = (FILE *)&std_sentinel_tags[2];

static struct {
    PyMutex lock;
    int pushed;       /* ungetc 用の 1 バイト（-1 は空） */
    int eof_flag;
    int err_flag;
} stdin_state = {.pushed = -1};

static bool
is_std_stream(FILE *s, int *fd_out)
{
    if (s == _Py_nocturne_stdin) { if (fd_out) *fd_out = 0; return true; }
    if (s == _Py_nocturne_stdout) { if (fd_out) *fd_out = 1; return true; }
    if (s == _Py_nocturne_stderr) { if (fd_out) *fd_out = 2; return true; }
    return false;
}

int
_Py_nocturne_vfprintf(FILE *stream, const char *fmt, va_list ap)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return vfprintf(stream, fmt, ap);
    }
    va_list ap2;
    va_copy(ap2, ap);
    char small[512];
    int n = vsnprintf(small, sizeof small, fmt, ap);
    if (n < 0) {
        va_end(ap2);
        return -1;
    }
    if ((size_t)n < sizeof small) {
        va_end(ap2);
        return _Py_fd_write(fd, small, (size_t)n) < 0 ? -1 : n;
    }
    char *big = malloc((size_t)n + 1);
    if (big == NULL) {
        va_end(ap2);
        errno = ENOMEM;
        return -1;
    }
    vsnprintf(big, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    Py_ssize_t w = _Py_fd_write(fd, big, (size_t)n);
    free(big);
    return w < 0 ? -1 : n;
}

int
_Py_nocturne_fprintf(FILE *stream, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = _Py_nocturne_vfprintf(stream, fmt, ap);
    va_end(ap);
    return r;
}

int
_Py_nocturne_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = _Py_nocturne_vfprintf(_Py_nocturne_stdout, fmt, ap);
    va_end(ap);
    return r;
}

int
_Py_nocturne_fputs(const char *s, FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return fputs(s, stream);
    }
    size_t len = strlen(s);
    return _Py_fd_write(fd, s, len) < 0 ? EOF : 0;
}

int
_Py_nocturne_puts(const char *s)
{
    if (_Py_nocturne_fputs(s, _Py_nocturne_stdout) == EOF) {
        return EOF;
    }
    return _Py_nocturne_fputc('\n', _Py_nocturne_stdout) == EOF ? EOF : 0;
}

int
_Py_nocturne_fputc(int c, FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return fputc(c, stream);
    }
    unsigned char b = (unsigned char)c;
    return _Py_fd_write(fd, &b, 1) < 0 ? EOF : (int)b;
}

int
_Py_nocturne_putchar(int c)
{
    return _Py_nocturne_fputc(c, _Py_nocturne_stdout);
}

size_t
_Py_nocturne_fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return fwrite(ptr, size, nmemb, stream);
    }
    if (size == 0 || nmemb == 0) {
        return 0;
    }
    size_t total = size * nmemb;
    Py_ssize_t w = _Py_fd_write(fd, ptr, total);
    return w < 0 ? 0 : (size_t)w / size;
}

size_t
_Py_nocturne_fread(void *ptr, size_t size, size_t nmemb, FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return fread(ptr, size, nmemb, stream);
    }
    if (fd != 0 || size == 0 || nmemb == 0) {
        return 0;
    }
    size_t total = size * nmemb;
    char *dst = (char *)ptr;
    size_t got = 0;
    PyMutex_Lock(&stdin_state.lock);
    if (stdin_state.pushed >= 0 && got < total) {
        dst[got++] = (char)stdin_state.pushed;
        stdin_state.pushed = -1;
    }
    PyMutex_Unlock(&stdin_state.lock);
    while (got < total) {
        Py_ssize_t n = _Py_fd_read(0, dst + got, total - got);
        if (n < 0) {
            PyMutex_Lock(&stdin_state.lock);
            stdin_state.err_flag = 1;
            PyMutex_Unlock(&stdin_state.lock);
            break;
        }
        if (n == 0) {
            PyMutex_Lock(&stdin_state.lock);
            stdin_state.eof_flag = 1;
            PyMutex_Unlock(&stdin_state.lock);
            break;
        }
        got += (size_t)n;
    }
    return got / size;
}

int
_Py_nocturne_fgetc(FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return fgetc(stream);
    }
    if (fd != 0) {
        return EOF;
    }
    PyMutex_Lock(&stdin_state.lock);
    if (stdin_state.pushed >= 0) {
        int c = stdin_state.pushed;
        stdin_state.pushed = -1;
        PyMutex_Unlock(&stdin_state.lock);
        return c;
    }
    PyMutex_Unlock(&stdin_state.lock);
    unsigned char b;
    Py_ssize_t n = _Py_fd_read(0, &b, 1);
    if (n <= 0) {
        PyMutex_Lock(&stdin_state.lock);
        if (n < 0) stdin_state.err_flag = 1;
        else stdin_state.eof_flag = 1;
        PyMutex_Unlock(&stdin_state.lock);
        return EOF;
    }
    return (int)b;
}

int
_Py_nocturne_ungetc(int c, FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return ungetc(c, stream);
    }
    if (fd != 0 || c == EOF) {
        return EOF;
    }
    PyMutex_Lock(&stdin_state.lock);
    stdin_state.pushed = (unsigned char)c;
    stdin_state.eof_flag = 0;
    PyMutex_Unlock(&stdin_state.lock);
    return (unsigned char)c;
}

char *
_Py_nocturne_fgets(char *s, int n, FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return fgets(s, n, stream);
    }
    if (n <= 0) {
        return NULL;
    }
    int i = 0;
    while (i < n - 1) {
        int c = _Py_nocturne_fgetc(stream);
        if (c == EOF) {
            if (i == 0) {
                return NULL;
            }
            break;
        }
        s[i++] = (char)c;
        if (c == '\n') {
            break;
        }
    }
    s[i] = '\0';
    return s;
}

int
_Py_nocturne_fflush(FILE *stream)
{
    if (stream == NULL) {
        return fflush(NULL);
    }
    if (is_std_stream(stream, NULL)) {
        return 0;
    }
    return fflush(stream);
}

int
_Py_nocturne_ferror(FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return ferror(stream);
    }
    if (fd != 0) {
        return 0;
    }
    PyMutex_Lock(&stdin_state.lock);
    int r = stdin_state.err_flag;
    PyMutex_Unlock(&stdin_state.lock);
    return r;
}

int
_Py_nocturne_feof(FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        return feof(stream);
    }
    if (fd != 0) {
        return 0;
    }
    PyMutex_Lock(&stdin_state.lock);
    int r = stdin_state.eof_flag;
    PyMutex_Unlock(&stdin_state.lock);
    return r;
}

void
_Py_nocturne_clearerr(FILE *stream)
{
    int fd;
    if (!is_std_stream(stream, &fd)) {
        clearerr(stream);
        return;
    }
    if (fd == 0) {
        PyMutex_Lock(&stdin_state.lock);
        stdin_state.eof_flag = 0;
        stdin_state.err_flag = 0;
        PyMutex_Unlock(&stdin_state.lock);
    }
}

int
_Py_nocturne_fclose(FILE *stream)
{
    if (is_std_stream(stream, NULL)) {
        return 0;
    }
    return fclose(stream);
}

void
_Py_nocturne_perror(const char *s)
{
    char buf[256];
    const char *msg = _Py_nocturne_errno_text(errno, buf, sizeof buf);
    if (s != NULL && s[0] != '\0') {
        _Py_nocturne_fprintf(_Py_nocturne_stderr, "%s: %s\n", s, msg);
    }
    else {
        _Py_nocturne_fprintf(_Py_nocturne_stderr, "%s\n", msg);
    }
}

FILE *
_Py_nocturne_fopen(const char *path, const char *mode)
{
    if (path == NULL || mode == NULL || mode[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    char clean[16];
    size_t clen = 0;
    bool plus = false, excl = false;
    char base = mode[0];
    for (size_t i = 0; mode[i] != '\0' && clen + 1 < sizeof clean; i++) {
        char ch = mode[i];
        if (ch == 't') {
            continue;  /* C23 の n_stream_open は 't' を受け付けない */
        }
        if (ch == '+') plus = true;
        if (ch == 'x') excl = true;
        clean[clen++] = ch;
    }
    clean[clen] = '\0';

    int oflags;
    if (base == 'r') {
        oflags = plus ? O_RDWR : O_RDONLY;
    }
    else if (base == 'w') {
        oflags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC | (excl ? O_EXCL : 0);
    }
    else if (base == 'a') {
        oflags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
    }
    else {
        errno = EINVAL;
        return NULL;
    }

    char full[_PY_PATH_MAX];
    if (_Py_complete_path(path, full) < 0) {
        return NULL;
    }
    n_handle h = 0;
    n_result r = open_file_handle(full, oflags, &h);
    if (r < 0) {
        fail(r);
        return NULL;
    }
    FILE *fp = NULL;
    r = n_stream_open(h, clean, &fp);
    if (r < 0 || fp == NULL) {
        n_handle_close(h);
        fail(r < 0 ? r : -N_ERR_NO_MEMORY);
        return NULL;
    }
    return fp;
}
