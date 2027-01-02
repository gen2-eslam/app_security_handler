#ifndef APP_SECURITY_HANDLER_DIRECT_CALLS_H_
#define APP_SECURITY_HANDLER_DIRECT_CALLS_H_

#include <stdbool.h>
#include <stdint.h>

/// Asks the kernel whether a file exists, without a function that a hook could change.
bool ash_file_exists(const char *path);

/// How iOS enforces the signature of this process, or false if it does not say.
bool ash_signing_flags(uint32_t *flags);

/// The flags of this process, such as `P_TRACED`, or false if iOS does not say.
bool ash_process_flags(int32_t *flags);

/// The address that this package's own import of a function leads to, and its name. Null
/// after the last one. These are the functions that the checks of the memory need.
const void *ash_import(int index, const char **name);

#endif
