/* What the tests share. A file belongs to MGSP when it is opened with O_ATOMIC. */
#ifndef TESTS_COMMON_H
#define TESTS_COMMON_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "libnvmmio.h"

enum { BLOCK = 4096, TABLE_BYTES = 64 * BLOCK }; /* one table of MGSP has 64 blocks */

/* A test that cannot go on ends here, with another exit status than one that finds wrong contents. */
#define NEED(condition)                                                                       \
  do {                                                                                        \
    if (!(condition)) {                                                                       \
      fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #condition, strerror(errno));    \
      exit(2);                                                                                \
    }                                                                                         \
  } while (0)

static inline int new_file(const char *path) {
  int fd;

  unlink(path);
  fd = open(path, O_RDWR | O_CREAT | O_ATOMIC, 0600);
  NEED(fd >= 0);
  return fd;
}

static inline int again(const char *path) {
  const int fd = open(path, O_RDWR | O_ATOMIC);

  NEED(fd >= 0);
  return fd;
}

static inline void put(int fd, const void *from, size_t length, off_t at) {
  NEED(pwrite(fd, from, length, at) == (ssize_t)length);
}

static inline void get(int fd, void *to, size_t length, off_t at) {
  NEED(pread(fd, to, length, at) == (ssize_t)length);
}

/* contents that are different every time, so that an old version is not taken for the new one */
static inline void fill(void *to, size_t length) {
  static __thread unsigned long state = 88172645463325252UL;
  unsigned char *next = to;

  while (length > 0) {
    const size_t part = length < sizeof(state) ? length : sizeof(state);

    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    memcpy(next, &state, part);
    next += part;
    length -= part;
  }
}

static inline off_t length_of(int fd) { return lseek(fd, 0, SEEK_END); }

/* A test that hangs ends after a minute, or after as many seconds as the variable LIMIT says. */
static inline void limit_time(void) {
  const char *limit = getenv("LIMIT");

  alarm(limit != NULL ? (unsigned int)atoi(limit) : 60);
}

struct test {
  const char *name;
  int (*run)(const char *path); /* how many things were wrong */
};

/* PROGRAM CASE FILE, or PROGRAM alone for the names of its cases.  Exit 0: right, 1: wrong, 2: could not go on. */
static inline int run_test(const struct test *tests, int count, char **word) {
  for (; tests->name != NULL; ++tests) {
    if (count == 1)
      puts(tests->name);
    else if (count == 3 && strcmp(word[1], tests->name) == 0) {
      int wrong;

      limit_time();
      wrong = tests->run(word[2]);
      unlink(word[2]);
      if (wrong != 0)
        printf("%d wrong\n", wrong);
      return wrong != 0;
    }
  }
  return count == 1 ? 0 : 2;
}
#endif
