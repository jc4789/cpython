/* python.NLIB の口のうち、実行ファイル python.NOS だけが呼ぶもの：起動のフレームから Python の起動の準備をし
   （_Py_nocturne_bootstrap）、終わりの処理をする（_Py_nocturne_shutdown）。核の内部の見出しを取り込まない。 */
#ifndef Py_NOCTURNE_PYNOCTURNE_H
#define Py_NOCTURNE_PYNOCTURNE_H

#include "Python.h"
#include <nocturne/core/process.h>

PyAPI_FUNC(void) _Py_nocturne_bootstrap(const struct n_startup_frame *sf, int *out_argc, char ***out_argv);
PyAPI_FUNC(void) _Py_nocturne_shutdown(int status);

#endif /* Py_NOCTURNE_PYNOCTURNE_H */
