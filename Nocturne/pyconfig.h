/* Nocturne の pyconfig.h。

   Nocturne は UNIX でも POSIX でも Windows でもない。C ライブラリー（c.NLIB）は純 ISO C23 と
   Nocturne ネイティブ ABI（core.NLIB）だけを持ち、unistd.h も sys/* もテレタイプも無い。
   機械の違いはソースの __nocturne__ 節で実装する。
   標準ライブラリーの C モジュールは python.NOS に組み込み（Nocturne/config.c）、外部拡張モジュールは
   真の動的リンク .NLIB として読み込む（Python/dynload_nocturne.c）。 */
#ifndef Py_PYCONFIG_H
#define Py_PYCONFIG_H

#ifndef __nocturne__
#  error "Nocturne/pyconfig.h は Nocturne の clang（x86_64-unknown-nocturne）で組む"
#endif

/* sys.platform */
#define PLATFORM "nocturne"
/* sys._framework：macOS の framework ではない */
#define _PYTHONFRAMEWORK ""

/* x86-64 ILP64：型の大きさと並び（int / long / pointer はすべて 64 bit） */
#define SIZEOF_SHORT 2
#define SIZEOF_INT 8
#define SIZEOF_LONG 8
#define SIZEOF_LONG_LONG 8
#define SIZEOF_LONG_DOUBLE 8
#define SIZEOF_FLOAT 4
#define SIZEOF_DOUBLE 8
#define SIZEOF_VOID_P 8
#define SIZEOF_SIZE_T 8
#define SIZEOF_UINTPTR_T 8
#define SIZEOF_TIME_T 8
#define SIZEOF_WCHAR_T 4
#define SIZEOF__BOOL 1
#define SIZEOF_FPOS_T 8
#define ALIGNOF_LONG 8
#define ALIGNOF_SIZE_T 8
#define ALIGNOF_MAX_ALIGN_T 16
#define HAVE_LONG_DOUBLE 1
#define DOUBLE_IS_LITTLE_ENDIAN_IEEE754 1
#define HAVE_GCC_ASM_FOR_X64 1
#define HAVE_BUILTIN_ATOMIC 1
#define HAVE_STD_ATOMIC 1
#define _Py_STACK_GROWS_DOWN 1
#define HAVE_COMPUTED_GOTOS 1
#define USE_COMPUTED_GOTOS 1
/* 下限 x86-64-v3（AVX2 まで、AVX-512 zmm 不使用） */
#define _Py_HACL_CAN_COMPILE_VEC128 1
#define _Py_HACL_CAN_COMPILE_VEC256 1

/* ISO C23 の見出しと関数 */
#define STDC_HEADERS 1
#define HAVE_WCHAR_H 1
#define HAVE_CLOCK 1
#define HAVE_STRFTIME 1
#define HAVE_WCSFTIME 1
#define HAVE_WCSCOLL 1
#define HAVE_WCSXFRM 1
#define HAVE_MBRTOWC 1
#define HAVE_TIMEGM 1        /* C23 の timegm（time.h） */

/* ビルド構成 */
#define PY_SUPPORT_TIER 0
#define WITH_DOC_STRINGS 1
#define WITH_PYMALLOC 1
#define PYLONG_BITS_IN_DIGIT 30
#define PY_BUILTIN_HASHLIB_HASHES "md5,sha1,sha2,sha3,blake2"

/* 拡張モジュール（Python/dynload_nocturne.c）：真の .NLIB 動的リンク。
   接尾辞は "." _Py_NOCTURNE_SOABI ".NLIB" を先に、".NLIB" を後に探す。 */
#define HAVE_DYNAMIC_LOADING 1
#define _Py_NOCTURNE_SOABI "cpython-" Py_STRINGIFY(PY_MAJOR_VERSION) Py_STRINGIFY(PY_MINOR_VERSION)

/* スレッド名の目安上限（N_THREAD_NAME） */
#define _PYTHREAD_NAME_MAXLEN 63

#endif /* Py_PYCONFIG_H */
