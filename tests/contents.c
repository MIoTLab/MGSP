/* One thread: random writes of many sizes, and after them the file must be the same as a copy in memory, while it is
 * open, read in pieces that fit the blocks and in others that lie across them, and after it has been opened again. */
#include "common.h"

enum { BLOCKS = 2000, SIZE = BLOCKS * BLOCK, HEAD = 24, FRAME = HEAD + BLOCK };
static unsigned char expected[SIZE], found[SIZE];

static void write_part(int fd, size_t at, size_t length) {
  fill(expected + at, length);
  put(fd, expected + at, length, (off_t)at);
}

static int wrong_blocks(int fd, size_t length, size_t piece) {
  int wrong = 0;

  memset(found, 0, SIZE);
  for (size_t at = 0; at < length; at += piece)
    get(fd, found + at, length - at < piece ? length - at : piece, (off_t)at);
  for (size_t at = 0; at < length; at += BLOCK)
    wrong += memcmp(expected + at, found + at, length - at < BLOCK ? length - at : BLOCK) != 0;
  return wrong;
}

static int judge(int fd, const char *path, size_t length) {
  int wrong = wrong_blocks(fd, length, BLOCK) + wrong_blocks(fd, length, 6000) + wrong_blocks(fd, length, 300);

  NEED(close(fd) == 0);
  fd = again(path);
  wrong += length_of(fd) != (off_t)length;
  wrong += wrong_blocks(fd, length, BLOCK);
  NEED(close(fd) == 0);
  return wrong;
}

/* WRITES writes of up to MOST bytes at multiples of STEP */
static int random_writes(const char *path, int writes, size_t step, size_t most, bool two) {
  int fd = new_file(path), other = -1, wrong;

  srandom(1);
  /* written once, closed, and opened again: what MGSP gives back must not be used twice */
  for (size_t at = 0; at < SIZE; at += BLOCK)
    write_part(fd, at, BLOCK);
  NEED(close(fd) == 0);
  fd = again(path);
  if (two)
    other = again(path);
  for (int i = 0; i < writes; ++i) {
    const size_t length = ((size_t)random() % (most / step) + 1) * step;

    write_part(two && i % 2 ? other : fd, (size_t)random() % ((SIZE - length) / step + 1) * step, length);
  }
  if (two) {
    wrong = wrong_blocks(fd, SIZE, BLOCK) + wrong_blocks(other, SIZE, 6000) + wrong_blocks(fd, SIZE, 300);
    NEED(close(other) == 0);
    return wrong + judge(fd, path, SIZE);
  }
  return judge(fd, path, SIZE);
}

static int blocks(const char *path) { return random_writes(path, 20000, 4096, 4096, false); }
static int many_blocks(const char *path) { return random_writes(path, 5000, 4096, 262144, false); }
static int lines(const char *path) { return random_writes(path, 20000, 64, 4096, false); }
static int parts(const char *path) { return random_writes(path, 20000, 24, 4120, false); }
static int anything(const char *path) { return random_writes(path, 20000, 1, 60000, false); }
static int few(const char *path) { return random_writes(path, 90, 1, 6000, false); }
static int two_blocks(const char *path) { return random_writes(path, 20000, 4096, 4096, true); }
static int two_many_blocks(const char *path) { return random_writes(path, 5000, 4096, 262144, true); }
static int two_parts(const char *path) { return random_writes(path, 20000, 24, 4120, true); }
static int two_anything(const char *path) { return random_writes(path, 20000, 1, 60000, true); }

/* The frames of a log, written like those of SQLite, five times from the beginning, and read back in between */
static int log_frames(const char *path) {
  const int fd = new_file(path), frames = SIZE / FRAME;
  int wrong = 0;

  srandom(1);
  for (int round = 0; round < 5; ++round)
    for (int i = 0; i < frames; ++i) {
      const size_t at = (size_t)i * FRAME, back = (size_t)(random() % (i + 1)) * FRAME + HEAD;

      write_part(fd, at, HEAD);
      write_part(fd, at + HEAD, BLOCK);
      get(fd, found, BLOCK, (off_t)back);
      wrong += memcmp(found, expected + back, BLOCK) != 0;
    }
  return wrong + judge(fd, path, (size_t)frames * FRAME);
}

int main(int count, char **word) {
  static const struct test tests[] = {
      {"blocks", blocks},         {"many-blocks", many_blocks}, {"lines", lines},
      {"parts", parts},           {"anything", anything},       {"few", few},
      {"log-frames", log_frames}, {"two-handles-blocks", two_blocks}, {"two-handles-many-blocks", two_many_blocks},
      {"two-handles-parts", two_parts}, {"two-handles-anything", two_anything}, {NULL, NULL}};

  return run_test(tests, count, word);
}
