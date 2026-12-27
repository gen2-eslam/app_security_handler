#include "direct_calls.h"

#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <unistd.h>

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
