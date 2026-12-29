/* Calls that must not end the program. */
#include "common.h"

#include <sys/resource.h>

#ifdef __APPLE__
#include <malloc/malloc.h>
#else
#include <malloc.h>
#endif

/* open says that a file is not there. */
static int missing(const char *path) {
  unlink(path);
  errno = 0;
  return open(path, O_RDWR | O_ATOMIC) != -1 || errno != ENOENT;
}

/* Descriptors that MGSP has no room for, or that are none */
static int descriptors(const char *path) {
  char other[1000], byte = 'x', got = 0;
  int wrong = 0, low = -1, high = -1;

  errno = 0;
  wrong += close(-1) != -1 || errno != EBADF;
  errno = 0;
  wrong += read(-1, &byte, 1) != -1 || errno != EBADF;
  errno = 0;
  wrong += pwrite(-1, &byte, 1, 0) != -1 || errno != EBADF;
  snprintf(other, sizeof(other), "%s.other", path);
  low = open(other, O_RDWR | O_CREAT, 0600);
  NEED(low >= 0);
  for (int fd = 512; fd < 1000; fd += 61) { /* ordinary files */
    high = fcntl(low, F_DUPFD, fd);
    NEED(high >= fd);
    NEED(pwrite(high, &byte, 1, fd) == 1 && pread(high, &got, 1, fd) == 1);
    wrong += got != byte;
    wrong += lseek(high, 0, SEEK_CUR) != 0;
    NEED(close(high) == 0);
  }
  NEED(close(low) == 0);
  NEED(unlink(other) == 0);
  return wrong;
}

/* A file of MGSP that gets a descriptor it has no room for: an error, or it works. */
static int many_files(const char *path) {
  int held[600], count = 0, wrong = 0, fd;
  char byte = 'x', got = 0;

  while (count < 600 && (fd = open("/dev/null", O_RDONLY)) >= 0)
    held[count++] = fd;
  NEED(count == 600);
  unlink(path);
  fd = open(path, O_RDWR | O_CREAT | O_ATOMIC, 0600);
  if (fd >= 0) {
    wrong += pwrite(fd, &byte, 1, 0) != 1 || pread(fd, &got, 1, 0) != 1 || got != byte;
    wrong += close(fd) != 0;
  }
  while (count > 0)
    close(held[--count]);
  return wrong;
}

static int empty_write(const char *path) {
  const int fd = new_file(path);
  char text[] = "text", got[4] = "";
  int wrong = 0;

  wrong += pwrite(fd, text, 0, 0) != 0;
  wrong += length_of(fd) != 0;
  put(fd, text, 4, 0);
  for (int i = 0; i < 10; ++i)
    wrong += pwrite(fd, text, 0, i * 1000) != 0 || pread(fd, got, 0, i) != 0;
  wrong += length_of(fd) != 4;
  get(fd, got, 4, 0);
  wrong += memcmp(text, got, 4) != 0;
  NEED(close(fd) == 0);
  return wrong;
}

/* One call that writes many tables at once, at the beginning of a table and in the middle of a block */
static int large_writes(const char *path) {
  enum { MOST = 20 << 20 };
  unsigned char *expected = calloc(1, MOST), *found = malloc(MOST);
  static const size_t sizes[] = {1 << 20, (5 << 19), (5 << 19) + 1, 3 << 20, 4 << 20, 10000001, 16 << 20};
  static const size_t places[] = {0, 100, BLOCK, 3 * TABLE_BYTES, 3 * TABLE_BYTES - 5000};
  const int fd = new_file(path);
  int wrong = 0;

  NEED(expected != NULL && found != NULL);
  put(fd, expected, MOST, 0);
  for (size_t s = 0; s < sizeof(sizes) / sizeof(*sizes); ++s)
    for (size_t p = 0; p < sizeof(places) / sizeof(*places); ++p) {
      fill(expected + places[p], sizes[s]);
      put(fd, expected + places[p], sizes[s], (off_t)places[p]);
      get(fd, found, MOST, 0);
      wrong += memcmp(expected, found, MOST) != 0;
    }
  NEED(close(fd) == 0);
  return wrong;
}

/* The position of a descriptor, read and write */
static int in_order(const char *path) {
  static unsigned char expected[300000], found[300000];
  const int fd = new_file(path);
  size_t at = 0, got;
  int wrong = 0;

  srandom(5);
  fill(expected, sizeof(expected));
  while (at < sizeof(expected)) {
    const size_t rest = sizeof(expected) - at, size = (size_t)random() % 5000 + 1;

    got = (size_t)write(fd, expected + at, size < rest ? size : rest);
    NEED(got == (size < rest ? size : rest));
    at += got;
  }
  NEED(lseek(fd, 0, SEEK_SET) == 0);
  for (at = 0; (got = (size_t)read(fd, found + at, 7000)) > 0; at += got)
    NEED(got <= 7000);
  wrong += at != sizeof(found) || memcmp(expected, found, sizeof(found)) != 0;
  wrong += lseek(fd, -100, SEEK_CUR) != (off_t)sizeof(found) - 100;
  wrong += read(fd, found, 7000) != 100;
  NEED(close(fd) == 0);
  return wrong;
}

/* Positions behind the end, and some that are none */
static int positions(const char *path) {
  const int fd = new_file(path);
  char got[300];
  int wrong = 0;

  put(fd, "0123456789", 10, 0);
  wrong += lseek(fd, 100, SEEK_END) != 110 || lseek(fd, 0, SEEK_CUR) != 110;
  wrong += read(fd, got, 10) != 0 || length_of(fd) != 10;
  wrong += lseek(fd, 200, SEEK_SET) != 200 || write(fd, "x", 1) != 1 || length_of(fd) != 201;
  get(fd, got, 201, 0);
  for (int i = 0; i < 201; ++i)
    wrong += got[i] != (i < 10 ? '0' + i : i < 200 ? 0 : 'x');
  NEED(lseek(fd, 5, SEEK_SET) == 5);
  errno = 0;
  wrong += lseek(fd, -6, SEEK_CUR) != -1 || errno != EINVAL;
  errno = 0;
  wrong += lseek(fd, -1, SEEK_SET) != -1 || errno != EINVAL;
  errno = 0;
  wrong += lseek(fd, 0, 77) != -1 || errno != EINVAL;
  wrong += lseek(fd, 0, SEEK_CUR) != 5;
  errno = 0;
  wrong += pread(fd, got, 1, -1) != -1 || errno != EINVAL;
  errno = 0;
  wrong += pwrite(fd, got, 1, -1) != -1 || errno != EINVAL;
  errno = 0;
  wrong += ftruncate(fd, -1) != -1 || errno != EINVAL;
  NEED(close(fd) == 0);
  return wrong;
}

/* The process may make no file longer than 40 MB, and then than 100 kB. Files are mapped with 256 KiB and grow by 64 MiB, but
 * all that fits has to be written. */
static int little_room(const char *path) {
  struct rlimit limit;
  static char block[BLOCK] = "x", got[BLOCK];
  const off_t last = 40000000 - BLOCK;
  struct stat status;
  int fd = new_file(path), wrong = 0;

  NEED(getrlimit(RLIMIT_FSIZE, &limit) == 0);
  limit.rlim_cur = 40000000;
  NEED(setrlimit(RLIMIT_FSIZE, &limit) == 0);
  put(fd, block, BLOCK, 300000);
  put(fd, block, BLOCK, last);
  get(fd, got, BLOCK, last);
  wrong += memcmp(block, got, BLOCK) != 0;
  errno = 0;
  wrong += pwrite(fd, block, BLOCK, last + 1) != -1 || errno != EFBIG;
  NEED(close(fd) == 0 && stat(path, &status) == 0);
  wrong += status.st_size != last + BLOCK;

  limit.rlim_cur = 100000;
  NEED(setrlimit(RLIMIT_FSIZE, &limit) == 0);
  fd = new_file(path);
  put(fd, block, 10, 0);
  NEED(close(fd) == 0 && stat(path, &status) == 0);
  return wrong + (status.st_size != 10);
}

/* fstat says how long the file is for the program: below that it is as long as its mapping. */
static int file_status(const char *path) {
  const int fd = new_file(path);
  struct stat status;
  int wrong = 0;

  NEED(fstat(fd, &status) == 0);
  wrong += status.st_size != 0 || !S_ISREG(status.st_mode) || (status.st_mode & 0777) != 0600;
  put(fd, "text", 4, 300000);
  NEED(fstat(fd, &status) == 0);
  wrong += status.st_size != 300004;
  NEED(ftruncate(fd, 5) == 0 && fstat(fd, &status) == 0);
  wrong += status.st_size != 5;
  NEED(close(fd) == 0);
  errno = 0;
  wrong += fstat(fd, &status) != -1 || errno != EBADF;
  NEED(stat(path, &status) == 0);
  wrong += status.st_size != 5;
  return wrong;
}

/* What malloc has given out, in KiB */
static long memory_in_use(void) {
#ifdef __APPLE__
  malloc_statistics_t statistics;

  malloc_zone_statistics(NULL, &statistics);
  return (long)(statistics.size_in_use >> 10);
#elif __GLIBC_PREREQ(2, 33)
  return (long)(mallinfo2().uordblks >> 10);
#else
  return (long)((unsigned int)mallinfo().uordblks >> 10);
#endif
}

/* Reads must not keep memory. */
static int memory_of_reads(const char *path) {
  static char block[BLOCK];
  const int fd = new_file(path);
  long before = 0, after;

  for (int i = 0; i < 4 * 64; ++i)
    put(fd, block, BLOCK, i % 64 * BLOCK);
  for (int i = 0; i < 101000; ++i) {
    if (i == 1000)
      before = memory_in_use();
    get(fd, block, 64, i % 64 * BLOCK);
  }
  after = memory_in_use();
  NEED(close(fd) == 0);
  return after - before > 100;
}

/* More than the tables have room for: an error, and the file stays as it is. */
static int too_long(const char *path) {
  const int fd = new_file(path);
  const off_t most = (off_t)64 << 30;
  char got[5];
  int wrong = 0;

  put(fd, "first", 5, 0);
  errno = 0;
  wrong += pwrite(fd, "other", 5, most) != -1 || errno != EFBIG;
  errno = 0;
  wrong += ftruncate(fd, most + 1) != -1 || errno != EFBIG;
  wrong += length_of(fd) != 5;
  get(fd, got, 5, 0);
  wrong += memcmp(got, "first", 5) != 0;
  NEED(close(fd) == 0);
  return wrong;
}

int main(int count, char **word) {
  static const struct test tests[] = {{"missing", missing},           {"descriptors", descriptors}, {"many-files", many_files},
                                      {"empty-write", empty_write},   {"large-writes", large_writes}, {"in-order", in_order},
                                      {"positions", positions},       {"too-long", too_long},
                                      {"memory-of-reads", memory_of_reads}, {"file-status", file_status},
                                      {"little-room", little_room},
                                      {NULL, NULL}};

  return run_test(tests, count, word);
}
