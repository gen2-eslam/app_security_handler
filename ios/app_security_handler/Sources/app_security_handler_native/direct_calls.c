#include "direct_calls.h"

#include <sys/syscall.h>
#include <unistd.h>

#if defined(__arm64__)

/// Whether the call worked.
static bool Call(long number, long a, long b, long c, long d) {
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  register long x16 __asm__("x16") = number;
  long failed;
  // The kernel sets the carry flag if the call failed.
  __asm__ volatile("svc #0x80\n"
                   "cset %0, cs\n"
                   : "=r"(failed), "+r"(x0), "+r"(x1), "+r"(x16)
                   : "r"(x2), "r"(x3)
                   : "cc", "memory", "x17");
  return !failed;
}

bool ash_file_exists(const char *path) {
  return Call(SYS_access, (long)path, F_OK, 0, 0);
}

bool ash_signing_flags(uint32_t *flags) {
  const long status = 0;
  return Call(SYS_csops, getpid(), status, (long)flags, sizeof(*flags));
}

#else

// Only the Simulator on an Intel Mac.
bool ash_file_exists(const char *path) { return access(path, F_OK) == 0; }

bool ash_signing_flags(uint32_t *flags) { return false; }

#endif
