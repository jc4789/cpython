/* CPython 内部向けのプロセス内シグナル宣言（Nocturne の c.NLIB は POSIX シグナルを持たない）。
   Ctrl+C は起動フレームの制御チャンネル（N_COMMAND_INTERRUPT_SCHEMA）から SIGINT として届く。 */
#ifndef _PY_NOCTURNE_SIGNAL_H
#define _PY_NOCTURNE_SIGNAL_H

#ifdef __cplusplus
extern "C" {
#endif

typedef volatile int sig_atomic_t;

#define SIGINT   2
#define SIGILL   4
#define SIGABRT  6
#define SIGFPE   8
#define SIGSEGV  11
#define SIGTERM  15
#define NSIG     32

typedef void (*_py_nocturne_sighandler_t)(int);

#define SIG_DFL ((_py_nocturne_sighandler_t)0)
#define SIG_IGN ((_py_nocturne_sighandler_t)1)
#define SIG_ERR ((_py_nocturne_sighandler_t)-1)

extern _py_nocturne_sighandler_t _Py_nocturne_signal(int sig, _py_nocturne_sighandler_t func);
extern int _Py_nocturne_raise(int sig);

#ifndef _PY_NOCTURNE_SIGNAL_IMPL
#define signal(sig, func) _Py_nocturne_signal((sig), (func))
#define raise(sig)        _Py_nocturne_raise((sig))
#endif

#ifdef __cplusplus
}
#endif

#endif /* _PY_NOCTURNE_SIGNAL_H */
