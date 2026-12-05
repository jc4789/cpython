/* Minimal main program -- everything is loaded from the library */

#include "Python.h"

#ifdef __nocturne__
#include "descriptors.h"
#include <nocturne/core/process.h>

int64_t
n_process_entry(const struct n_startup_frame *sf)
{
    int argc = 0;
    char **argv = NULL;
    _Py_nocturne_bootstrap(sf, &argc, &argv);
    int rc = Py_BytesMain(argc, argv);
    _Py_nocturne_shutdown(rc);
    return (int64_t)rc;
}
#elif defined(MS_WINDOWS)
int
wmain(int argc, wchar_t **argv)
{
    return Py_Main(argc, argv);
}
#else
int
main(int argc, char **argv)
{
    return Py_BytesMain(argc, argv);
}
#endif
