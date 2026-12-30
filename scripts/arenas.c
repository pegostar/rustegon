// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors
//
// Preloaded by bench-linux.sh and chaos-linux.sh: replaces the count of glibc arenas the node asks
// for (allocator::limit_arenas, DEC-072) with ARENAS, a number or `default` (the call is
// dropped). The environment variable of glibc does not do it: the node's own call comes later.
// Each replaced call adds a line to ARENAS_LOG, the proof that the variant ran.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int mallopt(int param, int value) {
  int (*real)(int, int) = (int (*)(int, int))dlsym(RTLD_NEXT, "mallopt");
  const char *arenas = getenv("ARENAS"), *log = getenv("ARENAS_LOG");
  if (param != -8 /* M_ARENA_MAX */ || !arenas || !log) return real(param, value);
  int took = strcmp(arenas, "default") == 0 ? 1 : real(param, atoi(arenas));
  int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (fd >= 0) {
    (void)!write(fd, took == 1 ? "taken\n" : "refused\n", took == 1 ? 6 : 8);
    close(fd);
  }
  return took;
}
