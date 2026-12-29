/* Files that become shorter and longer, and holes. What nobody has written reads as zeros. */
#include "common.h"

enum { MOST = 3 << 20 };
static unsigned char expected[MOST], found[MOST];

static int compare(int fd, size_t length) {
  int wrong = length_of(fd) != (off_t)length;

  get(fd, found, length, 0);
  for (size_t at = 0; at < length; at += 64)
    wrong += memcmp(expected + at, found + at, length - at < 64 ? length - at : 64) != 0;
  return wrong;
}

static int compare_twice(int fd, const char *path, size_t length) {
  int wrong = compare(fd, length);

  NEED(close(fd) == 0);
  fd = again(path);
  wrong += compare(fd, length);
  NEED(close(fd) == 0);
  return wrong;
}

static void write_part(int fd, size_t at, size_t length) {
  fill(expected + at, length);
  put(fd, expected + at, length, (off_t)at);
}

/* Leaves old contents in the logs that the next files get. */
static void use_logs(const char *path) {
  static unsigned char block[BLOCK];
  const int fd = new_file(path);

  for (int i = 0; i < 3 * 3000; ++i) {
    fill(block, BLOCK);
    put(fd, block, BLOCK, i % 3000 * BLOCK);
  }
  NEED(close(fd) == 0);
}

/* As SQLite does with WAL: the file is cut to its size or shorter, and written again behind that. */
static int cut_and_write(const char *path) {
  const int fd = new_file(path);

  for (int round = 0; round < 3; ++round)
    for (size_t at = 0; at < 1 << 20; at += BLOCK)
      write_part(fd, at, BLOCK);
  NEED(ftruncate(fd, 100 * BLOCK) == 0);
  NEED(length_of(fd) == 100 * BLOCK);
  for (size_t at = 100 * BLOCK; at < 1 << 20; at += BLOCK)
    write_part(fd, at, BLOCK);
  return compare_twice(fd, path, 1 << 20);
}

static int hole_after_cut(const char *path) {
  int fd;

  use_logs(path);
  fd = new_file(path);
  for (int round = 0; round < 3; ++round)
    for (size_t at = 0; at < 1 << 20; at += BLOCK)
      write_part(fd, at, BLOCK);
  NEED(ftruncate(fd, 5000) == 0);
  memset(expected + 5000, 0, MOST - 5000);
  write_part(fd, 200100, 100);
  return compare_twice(fd, path, 200200);
}

/* The end of a line of 64 bytes, of a block, and whole blocks that have never been written */
static int holes(const char *path) {
  int fd;

  use_logs(path);
  fd = new_file(path);
  write_part(fd, 0, 10);
  write_part(fd, 100, 10);
  write_part(fd, 3000, 1);
  write_part(fd, 9000, 1);
  write_part(fd, 1000000, 77);
  return compare_twice(fd, path, 1000077);
}

/* A file that is opened with O_TRUNC, while it is not open and while it is */
static int emptied(const char *path) {
  int fd, other, wrong;

  use_logs(path);
  fd = open(path, O_RDWR | O_TRUNC | O_ATOMIC);
  NEED(fd >= 0);
  wrong = length_of(fd) != 0;
  for (int round = 0; round < 3; ++round)
    for (size_t at = 0; at < 600000; at += 3000)
      write_part(fd, at, 3000);
  other = open(path, O_RDWR | O_TRUNC | O_ATOMIC);
  NEED(other >= 0);
  memset(expected, 0, MOST);
  wrong += length_of(fd) != 0 || length_of(other) != 0;
  write_part(fd, 1000, 10);
  write_part(other, 500000, 10);
  wrong += compare(fd, 500010) + compare(other, 500010);
  NEED(close(fd) == 0);
  return wrong + compare_twice(other, path, 500010);
}

/* A few bytes in every block of a longer file */
static int many_holes(const char *path) {
  int fd;

  use_logs(path);
  fd = new_file(path);
  for (size_t at = 70; at < MOST; at += BLOCK)
    write_part(fd, at, 10);
  return compare_twice(fd, path, MOST - BLOCK + 80);
}

static int longer(const char *path) {
  int fd;

  use_logs(path);
  fd = new_file(path);
  write_part(fd, 0, 5000);
  NEED(ftruncate(fd, 2 << 20) == 0); /* more than the first mapping of a new file */
  NEED(length_of(fd) == 2 << 20);
  write_part(fd, (2 << 20) - 10, 10);
  return compare_twice(fd, path, 2 << 20);
}

static int longer_unwritten(const char *path) {
  int fd, wrong;

  memset(expected, 0, MOST);
  fd = new_file(path);
  NEED(ftruncate(fd, 1 << 20) == 0);
  wrong = compare(fd, 1 << 20);
  NEED(ftruncate(fd, 0) == 0);
  NEED(length_of(fd) == 0);
  NEED(pread(fd, found, 100, 0) == 0);
  NEED(ftruncate(fd, 3000) == 0);
  return wrong + compare_twice(fd, path, 3000);
}

/* Everything in a random order. TWO: another descriptor stays open, so that blocks are locked instead of the file. */
static int random_order(const char *path, unsigned int seed, bool two) {
  size_t length = 0;
  int wrong = 0, fd, other = -1;

  use_logs(path);
  memset(expected, 0, MOST);
  srandom(seed);
  fd = new_file(path);
  if (two)
    other = again(path);
  for (int i = 0; i < 6000; ++i) {
    const int what = (int)(random() % 100);
    const size_t at = (size_t)random() % (MOST / (random() % 2 ? 1 : 100)), size = (size_t)random() % (random() % 2 ? 200 : 20000) + 1;

    if (what < 60) {
      const size_t end = at + size < MOST ? at + size : MOST;

      write_part(fd, at, end - at);
      length = end > length ? end : length;
    } else if (what < 85) {
      const ssize_t there = at >= length ? 0 : (ssize_t)(length - at < size ? length - at : size), got = pread(fd, found, size, (off_t)at);

      wrong += got != there || memcmp(found, expected + at, (size_t)there) != 0;
    } else if (what < 95) {
      const size_t new_length = random() % 2 ? at : at < length ? at : length / 2;

      NEED(ftruncate(fd, (off_t)new_length) == 0);
      if (new_length < length)
        memset(expected + new_length, 0, length - new_length);
      length = new_length;
      wrong += length_of(fd) != (off_t)length;
    } else {
      NEED(close(fd) == 0);
      fd = again(path);
      wrong += length_of(fd) != (off_t)length;
    }
  }
  if (two) {
    wrong += compare(other, length);
    NEED(close(other) == 0);
  }
  return wrong + compare_twice(fd, path, length);
}
static int random_calls(const char *path) { return random_order(path, 3, false) + random_order(path, 4, false) + random_order(path, 5, false); }
static int two_random_calls(const char *path) { return random_order(path, 6, true) + random_order(path, 7, true) + random_order(path, 8, true); }

int main(int count, char **word) {
  static const struct test tests[] = {{"cut-and-write", cut_and_write}, {"hole-after-cut", hole_after_cut}, {"holes", holes}, {"many-holes", many_holes},
                                      {"emptied", emptied}, {"longer", longer}, {"longer-unwritten", longer_unwritten}, {"random-calls", random_calls},
                                      {"two-handles-random-calls", two_random_calls},
                                      {NULL, NULL}};

  return run_test(tests, count, word);
}
