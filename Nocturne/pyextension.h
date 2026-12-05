/* Nocturne の拡張モジュール宣言。

   拡張モジュールは真の .NLIB ライブラリーとして構築し、モジュールの入口関数
   （PyModExport_<名> または PyInit_<名>）に PyMODEXPORT_FUNC / PyMODINIT_FUNC
   （[[nocturne::export]]）を付けてエクスポートする。読み込みは n_library_load と
   n_image_symbol で行う（Python/dynload_nocturne.c）。 */
#ifndef Py_NOCTURNE_PYEXTENSION_H
#define Py_NOCTURNE_PYEXTENSION_H

#include "pyconfig.h"

#ifndef PY_NOCTURNE_EXTENSION_EXPORT
#define PY_NOCTURNE_EXTENSION_EXPORT [[nocturne::export]]
#endif

#endif /* Py_NOCTURNE_PYEXTENSION_H */
