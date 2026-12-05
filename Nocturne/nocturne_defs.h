/* Nocturne の純 ISO C23 c.NLIB（stdin/stdout/stderr 無し・errno は N_ERR_* 空間）と
   CPython 本体の接続定義。Include/Python.h から <errno.h>/<stdio.h> の直後に読み込む。 */
#ifndef _PY_NOCTURNE_DEFS_H
#define _PY_NOCTURNE_DEFS_H

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <time.h>
#include <nocturne/core/result.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Python OSError / errno モジュール向けのエラー番号 ----
   1..21 は core.NLIB の enum n_error (N_ERR_*) と直接一致させ、
   それ以外の Python 例外分類に要る固有番号は 100 以降へ重複なく割り当てる。 */
#ifndef ENOENT
#define ENOENT          N_ERR_NOT_FOUND     /* 1 */
#endif
#ifndef EEXIST
#define EEXIST          N_ERR_EXISTS        /* 2 */
#endif
#ifndef EACCES
#define EACCES          N_ERR_DENIED        /* 3 */
#endif
#ifndef ENOMEM
#define ENOMEM          N_ERR_NO_MEMORY     /* 4 */
#endif
#ifndef EINVAL
#define EINVAL          N_ERR_INVALID       /* 5 (= EDOM) */
#endif
#ifndef EBADF
#define EBADF           N_ERR_NO_HANDLE     /* 7 */
#endif
#ifndef EBUSY
#define EBUSY           N_ERR_BUSY          /* 8 */
#endif
#ifndef EAGAIN
#define EAGAIN          N_ERR_NOT_READY     /* 9 */
#endif
#ifndef EWOULDBLOCK
#define EWOULDBLOCK     EAGAIN
#endif
#ifndef EPIPE
#define EPIPE           N_ERR_CLOSED        /* 10 */
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT       N_ERR_TIMEOUT       /* 11 */
#endif
#ifndef EINTR
#define EINTR           N_ERR_CANCELLED     /* 12 */
#endif
#ifndef ENOTEMPTY
#define ENOTEMPTY       N_ERR_NOT_EMPTY     /* 14 */
#endif
#ifndef EIO
#define EIO             N_ERR_IO            /* 15 */
#endif
#ifndef ENOSYS
#define ENOSYS          N_ERR_UNSUPPORTED   /* 16 */
#endif
#ifndef EFAULT
#define EFAULT          N_ERR_BAD_ADDRESS   /* 17 */
#endif
#ifndef ENOSPC
#define ENOSPC          N_ERR_NO_SPACE      /* 18 */
#endif

/* 独立した固有エラー番号（switch 文での重複を防ぐ） */
#ifndef EPERM
#define EPERM           100
#endif
#ifndef ESRCH
#define ESRCH           101
#endif
#ifndef ECHILD
#define ECHILD          102
#endif
#ifndef EISDIR
#define EISDIR          103
#endif
#ifndef ENOTDIR
#define ENOTDIR         104
#endif
#ifndef ESPIPE
#define ESPIPE          105
#endif
#ifndef ENAMETOOLONG
#define ENAMETOOLONG    106
#endif
#ifndef EXDEV
#define EXDEV           107
#endif
#ifndef ENOTTY
#define ENOTTY          108
#endif
#ifndef EPROTO
#define EPROTO          109
#endif
#ifndef EMSGSIZE
#define EMSGSIZE        110
#endif
#ifndef ENOTSOCK
#define ENOTSOCK        111
#endif
#ifndef EDESTADDRREQ
#define EDESTADDRREQ    112
#endif
#ifndef EPROTOTYPE
#define EPROTOTYPE      113
#endif
#ifndef ENOPROTOOPT
#define ENOPROTOOPT     114
#endif
#ifndef EPROTONOSUPPORT
#define EPROTONOSUPPORT 115
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP      116
#endif
#ifndef ENOTSUP
#define ENOTSUP         EOPNOTSUPP
#endif
#ifndef EAFNOSUPPORT
#define EAFNOSUPPORT    117
#endif
#ifndef EADDRINUSE
#define EADDRINUSE      118
#endif
#ifndef EADDRNOTAVAIL
#define EADDRNOTAVAIL   119
#endif
#ifndef ENETDOWN
#define ENETDOWN        120
#endif
#ifndef ENETUNREACH
#define ENETUNREACH     121
#endif
#ifndef ECONNABORTED
#define ECONNABORTED    122
#endif
#ifndef ECONNRESET
#define ECONNRESET      123
#endif
#ifndef ENOBUFS
#define ENOBUFS         124
#endif
#ifndef EISCONN
#define EISCONN         125
#endif
#ifndef ENOTCONN
#define ENOTCONN        126
#endif
#ifndef ESHUTDOWN
#define ESHUTDOWN       127
#endif
#ifndef ECONNREFUSED
#define ECONNREFUSED    128
#endif
#ifndef EHOSTDOWN
#define EHOSTDOWN       129
#endif
#ifndef EHOSTUNREACH
#define EHOSTUNREACH    130
#endif
#ifndef EALREADY
#define EALREADY        131
#endif
#ifndef EINPROGRESS
#define EINPROGRESS     132
#endif
#ifndef ECANCELED
#define ECANCELED       133
#endif
#ifndef EMFILE
#define EMFILE          134
#endif
#ifndef EFBIG
#define EFBIG           135
#endif
#ifndef EROFS
#define EROFS           136
#endif
#ifndef ENODEV
#define ENODEV          137
#endif
#ifndef ENXIO
#define ENXIO           138
#endif
#ifndef E2BIG
#define E2BIG           139
#endif
#ifndef ENOEXEC
#define ENOEXEC         140
#endif
#ifndef EDEADLK
#define EDEADLK         141
#endif
#ifndef ELOOP
#define ELOOP           142
#endif
#ifndef EOVERFLOW
#define EOVERFLOW       143
#endif
#ifndef ENODATA
#define ENODATA         144
#endif

/* ---- CPython 内部の標準ストリーム番兵と Nocturne 構造化 I/O 接続 ----
   c.NLIB は stdin/stdout/stderr と printf 族を持たない。CPython 本体の標準ストリーム操作は
   番兵ポインター経由で記述子 0/1/2（N_COMMAND_TEXT_SCHEMA / N_COMMAND_INPUT_SCHEMA）へ送り、
   実ファイル FILE* は c.NLIB の実装へそのまま渡す。 */
extern FILE *const _Py_nocturne_stdin;
extern FILE *const _Py_nocturne_stdout;
extern FILE *const _Py_nocturne_stderr;

extern int _Py_nocturne_fprintf(FILE *stream, const char *fmt, ...);
extern int _Py_nocturne_vfprintf(FILE *stream, const char *fmt, va_list ap);
extern int _Py_nocturne_fputs(const char *s, FILE *stream);
extern int _Py_nocturne_fputc(int c, FILE *stream);
extern size_t _Py_nocturne_fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
extern size_t _Py_nocturne_fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
extern char *_Py_nocturne_fgets(char *s, int n, FILE *stream);
extern int _Py_nocturne_fgetc(FILE *stream);
extern int _Py_nocturne_ungetc(int c, FILE *stream);
extern int _Py_nocturne_fflush(FILE *stream);
extern int _Py_nocturne_ferror(FILE *stream);
extern int _Py_nocturne_feof(FILE *stream);
extern void _Py_nocturne_clearerr(FILE *stream);
extern int _Py_nocturne_fclose(FILE *stream);
extern int _Py_nocturne_printf(const char *fmt, ...);
extern int _Py_nocturne_puts(const char *s);
extern int _Py_nocturne_putchar(int c);
extern void _Py_nocturne_perror(const char *s);
extern FILE *_Py_nocturne_fopen(const char *path, const char *mode);
extern const char *_Py_nocturne_errno_text(int code, char *buf, size_t cap);

#ifndef _PY_NOCTURNE_RAW_STDIO
#define stdin  _Py_nocturne_stdin
#define stdout _Py_nocturne_stdout
#define stderr _Py_nocturne_stderr

#define fprintf(...)             _Py_nocturne_fprintf(__VA_ARGS__)
#define vfprintf(s, f, a)        _Py_nocturne_vfprintf((s), (f), (a))
#define fputs(s, f)              _Py_nocturne_fputs((s), (f))
#define fputc(c, f)              _Py_nocturne_fputc((c), (f))
#define putc(c, f)               _Py_nocturne_fputc((c), (f))
#define fwrite(p, sz, n, f)      _Py_nocturne_fwrite((p), (sz), (n), (f))
#define fread(p, sz, n, f)       _Py_nocturne_fread((p), (sz), (n), (f))
#define fgets(s, n, f)           _Py_nocturne_fgets((s), (n), (f))
#define fgetc(f)                 _Py_nocturne_fgetc((f))
#define getc(f)                  _Py_nocturne_fgetc((f))
#define ungetc(c, f)             _Py_nocturne_ungetc((c), (f))
#define fflush(f)                _Py_nocturne_fflush((f))
#define ferror(f)                _Py_nocturne_ferror((f))
#define feof(f)                  _Py_nocturne_feof((f))
#define clearerr(f)              _Py_nocturne_clearerr((f))
#define fclose(f)                _Py_nocturne_fclose((f))
#define printf(...)              _Py_nocturne_printf(__VA_ARGS__)
#define puts(s)                  _Py_nocturne_puts((s))
#define putchar(c)               _Py_nocturne_putchar((c))
#define perror(s)                _Py_nocturne_perror((s))
#define fopen(p, m)              _Py_nocturne_fopen((p), (m))
#endif

#ifdef __cplusplus
}
#endif

#endif /* _PY_NOCTURNE_DEFS_H */
