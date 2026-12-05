/* Nocturne の上の Python のファイル記述子と 64 bit ネイティブ ABI 共通土台（Nocturne/descriptors.c）。

   Nocturne にファイル記述子や標準入出力・POSIX シグナル・カレントディレクトリは無い。
   インタープリターが 64 bit n_handle（0 が無効、> 0 が有効）の上で記述子表・カレントノード・
   ストアパス解決・構造化コマンド入出力（N_COMMAND_*_SCHEMA）を持つ。
   どの _Py_fd_* 関数も失敗時は -1 を返して errno（N_ERR_* 空間）を設定し、例外は起こさない。 */
#ifndef Py_NOCTURNE_DESCRIPTORS_H
#define Py_NOCTURNE_DESCRIPTORS_H

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

#include <nocturne/core.h>
#include "pycore_fileutils.h"     // struct _Py_stat_struct

/* os.open と io.FileIO がファイルを開く旗（os.O_*）。 */
#define O_RDONLY  0x0000
#define O_WRONLY  0x0001
#define O_RDWR    0x0002
#define O_ACCMODE 0x0003
#define O_APPEND  0x0008
#define O_CREAT   0x0100
#define O_TRUNC   0x0200
#define O_EXCL    0x0400

/* os モジュールが扱う完全パス上限。 */
#define _PY_PATH_MAX 4096

/* 記述子が指す Nocturne オブジェクトの種別。 */
enum _Py_fd_kind_id {
    _PY_FD_FILE = 1,
    _PY_FD_CHANNEL = 2,
    _PY_FD_TCP = 3,
    _PY_FD_UDP = 4,
};

/* Python の _Py_fd_poll / select / multiprocessing が使う準備状態の論理ビット。 */
enum {
    _PY_POLL_READ   = 1u << 0,
    _PY_POLL_WRITE  = 1u << 1,
    _PY_POLL_CLOSED = 1u << 2,
};

/* ストア項目の正規化情報（N_STORE_QUERY_INFO / N_STORE_LIST から変換）。 */
struct _Py_nocturne_entry {
    uint64_t id;
    uint64_t size;
    int64_t created;
    int64_t modified;
    bool is_file;
    char name[256];
    char type[32];
};

/* Python 親子プロセス間（env・引き継ぎハンドル付き）の起動フレーム NFrame。
   一般コマンド起動には N_COMMAND_START_SCHEMA を使う。 */
static constexpr struct n_schema _PY_START_SCHEMA = {0x91c4e703b25a681full, 0x4d802e19fa37c6b2ull};
struct _py_start_frame {
    uint64_t flags;
    struct n_frame_slice args;      /* struct n_command_arg の並び */
    uint64_t cwd;                   /* 1 始まり添付番号（0 は無し） */
    struct n_frame_slice cwd_path;  /* UTF-8 表示パス */
    uint64_t out;                   /* 出力チャンネル（1 始まり、0 は無し） */
    uint64_t err;                   /* エラー出力チャンネル（1 始まり、0 は out と共有） */
    uint64_t in;                    /* 入力チャンネル（1 始まり、0 は無し） */
    uint64_t ctrl;                  /* 制御チャンネル（1 始まり、0 は無し） */
    uint64_t volume;                /* ボリューム根（1 始まり、0 は無し） */
    struct n_frame_slice env;       /* struct n_frame_slice（UTF-8 "K=V"）の並び */
    uint64_t given_offset;          /* sf->handles 内の引き継ぎハンドル開始添字（0 始まり） */
    uint64_t given_count;           /* 引き継ぎハンドル数 */
};

/* ---- 起動・終了・環境・プロセス文脈 ---- */
extern void _Py_nocturne_bootstrap(const struct n_startup_frame *sf, int *out_argc, char ***out_argv);
extern void _Py_nocturne_shutdown(int status);
extern n_handle _Py_nocturne_job(void);
extern n_handle _Py_nocturne_ctrl(void);
extern n_handle _Py_nocturne_volume(void);
extern n_handle _Py_nocturne_cwd_handle(void);
extern n_handle _Py_nocturne_net_handle(void);
extern n_handle _Py_nocturne_inherited_handle(uint64_t index);
extern size_t _Py_nocturne_initial_env_count(void);
extern const char *_Py_nocturne_initial_env_at(size_t index);
extern n_result _Py_nocturne_program_path(char out[_PY_PATH_MAX]);
extern n_result _Py_nocturne_getcwd(char out[_PY_PATH_MAX]);
extern n_result _Py_nocturne_chdir(const char *path);
extern n_result _Py_nocturne_find_program(const char *name, char out[_PY_PATH_MAX]);
extern n_result _Py_nocturne_user_folder(char out[_PY_PATH_MAX]);
extern n_result _Py_nocturne_temp_folder(char out[_PY_PATH_MAX]);
extern n_result _Py_nocturne_certificates_folder(char out[_PY_PATH_MAX]);

/* ---- 汎用 NFrame / 完了キュー / エッジ通知対応の現在状態確認 ---- */
extern n_result _Py_nocturne_handle_query(n_handle h, n_text name, uint64_t min_payload, struct n_frame **out);
extern bool _Py_nocturne_handle_type_is(n_handle h, const char *type);
extern n_result _Py_nocturne_cq_create(uint64_t entries, n_handle *cq_out);
extern uint64_t _Py_nocturne_handle_ready_now(n_handle h, int kind, uint64_t interest);
extern n_result _Py_nocturne_channel_send_text(n_handle ch, const void *buf, size_t len, bool is_error);
extern n_result _Py_nocturne_tcp_recv_until(n_handle h, void *buf, size_t len, uint64_t deadline);
extern n_result _Py_nocturne_tcp_send_until(n_handle h, const void *buf, size_t len, uint64_t deadline);

/* ---- パス・ストア操作 ---- */
extern int _Py_complete_path(const char *name, char out[_PY_PATH_MAX]);
extern void _Py_entry_stat(const struct _Py_nocturne_entry *entry, struct _Py_stat_struct *status);
extern int _Py_path_stat(const char *name, struct _Py_stat_struct *status);
extern n_result _Py_entry_info(const char *path, struct _Py_nocturne_entry *entry);
extern n_result _Py_folder_list(const char *folder, struct _Py_nocturne_entry **entries);
extern n_result _Py_nocturne_store_open(const char *path, uint64_t access, n_handle *out);
extern n_result _Py_nocturne_store_create(const char *path, uint64_t access, uint64_t open_flags,
                                          const char *type_name, n_handle *out);
extern n_result _Py_nocturne_store_open_parent(const char *path, uint64_t access, n_handle *parent_out,
                                               char leaf[256]);
extern n_result _Py_nocturne_store_info(n_handle h, struct _Py_nocturne_entry *out);
extern const char *_Py_result_text(n_result r, char *buf, size_t size);

/* ---- ファイル記述子表 ---- */
extern int _Py_fd_open(const char *name, int flags);
extern int _Py_fd_adopt(n_handle handle, int readable, int writable);
/* 記述子の 64 bit ハンドル。無ければ 0 と errno（EBADF / ENOTCONN）。 */
extern n_handle _Py_fd_handle(int fd);
/* 記述子の _PY_FD_*。無ければ -1。 */
extern int _Py_fd_kind(int fd);
/* 未接続 socket（_PY_FD_TCP / _PY_FD_UDP）の記述子。 */
extern int _Py_fd_socket(int kind);
extern int _Py_fd_attach(int fd, n_handle handle);
extern int _Py_fd_detach(int fd, n_handle handle);
/* select / multiprocessing 用：即座に応答可能な _PY_POLL_* ビットと監視対象ハンドル（0 は不要）、種別を返す。 */
extern int _Py_fd_poll(int fd, n_handle *handle, int *kind_out);
extern int _Py_fd_close(int fd);
extern void _Py_fd_close_range(int first, int last);
extern Py_ssize_t _Py_fd_read(int fd, void *buf, size_t count);
extern Py_ssize_t _Py_fd_write(int fd, const void *buf, size_t count);
extern long long _Py_fd_seek(int fd, long long offset, int whence);
extern int _Py_fd_truncate(int fd, long long size);
extern int _Py_fd_sync(int fd);
extern int _Py_fd_stat(int fd, struct _Py_stat_struct *status);
extern int _Py_fd_isatty(int fd);
extern int _Py_fd_dup(int fd);
extern int _Py_fd_dup2(int fd, int fd2);
extern int _Py_fd_get_blocking(int fd);
extern int _Py_fd_set_blocking(int fd, int blocking);
extern Py_ssize_t _Py_terminal_line(const char *prompt, char *buf, size_t size);

#endif /* !Py_NOCTURNE_DESCRIPTORS_H */
