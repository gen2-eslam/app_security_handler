#include "direct_calls.h"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <unistd.h>

#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define ADDRESS(function) ptrauth_strip((const void *)function, ptrauth_key_function_pointer)
#else
#define ADDRESS(function) (const void *)function
#endif

const void *ash_import(int index, const char **name) {
  switch (index) {
#define IMPORT(number, function) \
  case number:                   \
    *name = #function;           \
    return ADDRESS(function);
    IMPORT(0, access)
    IMPORT(1, sysctl)
    IMPORT(2, dladdr)
    IMPORT(3, task_info)
    IMPORT(4, task_threads)
    IMPORT(5, vm_region_recurse_64)
    IMPORT(6, vm_map_page_query)
    IMPORT(7, _dyld_image_count)
    IMPORT(8, _dyld_get_image_name)
    IMPORT(9, _dyld_get_image_header)
#undef IMPORT
    default:
      return NULL;
  }
}

#if defined(__arm64__)

/// Whether the call worked.
static bool Call(long number, long a, long b, long c, long d, long e,
                 long f) {
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  register long x4 __asm__("x4") = e;
  register long x5 __asm__("x5") = f;
  register long x16 __asm__("x16") = number;
  long failed;
  // The kernel sets the carry flag if the call failed.
  __asm__ volatile("svc #0x80\n"
                   "cset %0, cs\n"
                   : "=r"(failed), "+r"(x0), "+r"(x1), "+r"(x16)
                   : "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                   : "cc", "memory", "x17");
  return !failed;
}

bool ash_file_exists(const char *path) {
  return Call(SYS_access, (long)path, F_OK, 0, 0, 0, 0);
}

bool ash_signing_flags(uint32_t *flags) {
  const long status = 0;
  return Call(SYS_csops, getpid(), status, (long)flags, sizeof(*flags), 0, 0);
}

bool ash_process_flags(int32_t *flags) {
  int name[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  struct kinfo_proc info = {0};
  size_t size = sizeof(info);
  if (!Call(SYS_sysctl, (long)name, 4, (long)&info, (long)&size, 0, 0) ||
      size != sizeof(info)) {
    return false;
  }
  *flags = info.kp_proc.p_flag;
  return true;
}

#else

// Only the Simulator on an Intel Mac.
bool ash_file_exists(const char *path) { return access(path, F_OK) == 0; }

bool ash_signing_flags(uint32_t *flags) { return false; }

bool ash_process_flags(int32_t *flags) { return false; }

#endif
