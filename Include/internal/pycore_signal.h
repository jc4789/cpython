// Define Py_NSIG constant for signal handling.

#ifndef Py_INTERNAL_SIGNAL_H
#define Py_INTERNAL_SIGNAL_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

#include <signal.h>               // NSIG


// Restore signals that the interpreter has called SIG_IGN on to SIG_DFL.
// Export for '_posixsubprocess' shared extension.
PyAPI_FUNC(void) _Py_RestoreSignals(void);

#ifdef _SIG_MAXSIG
   // gh-91145: On FreeBSD, <signal.h> defines NSIG as 32: it doesn't include
   // realtime signals: [SIGRTMIN,SIGRTMAX]. Use _SIG_MAXSIG instead. For
   // example on x86-64 FreeBSD 13, SIGRTMAX is 126 and _SIG_MAXSIG is 128.
#  define Py_NSIG _SIG_MAXSIG
#elif defined(NSIG)
#  define Py_NSIG NSIG
#elif defined(_NSIG)
#  define Py_NSIG _NSIG            // BSD/SysV
#elif defined(_SIGMAX)
#  define Py_NSIG (_SIGMAX + 1)    // QNX
#elif defined(SIGMAX)
#  define Py_NSIG (SIGMAX + 1)     // djgpp
#elif defined(__nocturne__)
#  define Py_NSIG (SIGTERM + 1)    // ISO C の信号、1 から SIGTERM まで
#else
#  define Py_NSIG 64               // Use a reasonable default value
#endif

#define INVALID_FD (-1)

struct _signals_runtime_state {
    struct {
        // tripped and func should be accessed using atomic ops.
        int tripped;
        PyObject* func;
    } handlers[Py_NSIG];

    volatile struct {
#ifdef MS_WINDOWS
        /* This would be "SOCKET fd" if <winsock2.h> were always included.
           It isn't so we must cast to SOCKET where appropriate. */
        volatile int fd;
#elif defined(__VXWORKS__)
        int fd;
#else
        sig_atomic_t fd;
#endif

        int warn_on_full_buffer;
#ifdef MS_WINDOWS
        int use_send;
#endif
    } wakeup;

    /* Speed up sigcheck() when none tripped.
       is_tripped should be accessed using atomic ops. */
    int is_tripped;

    /* These objects necessarily belong to the main interpreter. */
    PyObject *default_handler;
    PyObject *ignore_handler;

#ifdef MS_WINDOWS
    /* This would be "HANDLE sigint_event" if <windows.h> were always included.
       It isn't so we must cast to HANDLE everywhere "sigint_event" is used. */
    void *sigint_event;
#endif

    /* True if the main interpreter thread exited due to an unhandled
     * KeyboardInterrupt exception, suggesting the user pressed ^C. */
    int unhandled_keyboard_interrupt;
};

#ifdef MS_WINDOWS
# define _signals_WAKEUP_INIT \
    {.fd = INVALID_FD, .warn_on_full_buffer = 1, .use_send = 0}
#else
# define _signals_WAKEUP_INIT \
    {.fd = INVALID_FD, .warn_on_full_buffer = 1}
#endif

#define _signals_RUNTIME_INIT \
    { \
        .wakeup = _signals_WAKEUP_INIT, \
    }


// Export for '_multiprocessing' shared extension
PyAPI_FUNC(int) _PyOS_IsMainThread(void);

#ifdef MS_WINDOWS
// <windows.h> is not included by Python.h so use void* instead of HANDLE.
// Export for '_multiprocessing' shared extension
PyAPI_FUNC(void*) _PyOS_SigintEvent(void);
#endif

#ifdef __nocturne__
#include <nocturne/core/queue.h>

// Nocturne の Ctrl+C（Modules/signalmodule.c）：制御チャンネル（N_COMMAND_INTERRUPT_SCHEMA）を
// 監視するスレッドが SIGINT を配送し、主スレッドの待ちを中断する。

// 呼んだスレッドの待ちが SIGINT で止まるか：制御チャンネル監視中の主スレッド。
extern int _PyOS_NocturneInterruptible(void);

// 止まれるスレッドで、ハンドル h（0 は無し）が interest のどれかを知らせるか、8 byte 揃えの 64 bit 番地
// address（NULL は無し）の語が expected でなくなるか、単調時計が deadline（N_CLOCK_NEVER は来ない）に着くか、
// SIGINT が届くまで待つ。1：ハンドルか語、0：締め切り、-1：SIGINT。
extern int _PyOS_NocturneWait(n_handle h, uint64_t interest,
                              const volatile uint64_t *address,
                              uint64_t expected,
                              uint64_t deadline);

// 止まれるスレッドで、呼び手の completion_queue を n_cq_wait で SIGINT が届くまで待つ：
// キュー自身の完了の数（締め切りは 0）、SIGINT は -N_ERR_CANCELLED、ほかの失敗はその結果コード。
// 待ちはキー _PY_NOCTURNE_SIGINT_TOKEN を使う。
#define _PY_NOCTURNE_SIGINT_TOKEN (~0ULL)
extern n_result _PyOS_NocturneWaitEvents(n_handle cq,
                                         struct n_completion *completions,
                                         uint64_t capacity, uint64_t deadline);

// 網の呼び出しの cancel に渡すチャンネル端を *cancel に書く（0 は取り消し無し）。
// SIGINT が相手端を閉じる。0 か errno つきの -1（SIGINT 到達済みなら EINTR）。
extern int _PyOS_NocturneNetCancel(n_handle *cancel);

// 対話行読み取りの前後で割り込み監視を一時停止・再開する。
extern void _PyOS_NocturneInterruptsPause(void);
extern void _PyOS_NocturneInterruptsResume(void);
#endif

#ifdef __cplusplus
}
#endif
#endif  // !Py_INTERNAL_SIGNAL_H
