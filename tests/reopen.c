/* What a file has used is there for the next one when it has been closed. */
#include "common.h"

/* Files are written and closed until much more has gone through MGSP than it has room for. */
static int cycles(const char *path, int files, size_t size, size_t piece, int times) {
  unsigned char *data = malloc(size), *found = malloc(size);
  int wrong = 0;

  NEED(data != NULL && found != NULL);
  fill(data, size);
  for (int i = 0; i < files; ++i) {
    int fd = i % 3 == 0 ? new_file(path) : again(path);

    for (int k = 0; k < times; ++k)
      for (size_t at = 0; at < size; at += piece) {
        data[at] = (unsigned char)(i + k);
        put(fd, data + at, size - at < piece ? size - at : piece, (off_t)at);
      }
    get(fd, found, size, 0);
    wrong += memcmp(data, found, size) != 0;
    NEED(close(fd) == 0);
  }
  free(data);
  free(found);
  return wrong;
}

static int once(const char *path) { return cycles(path, 60, 8 << 20, BLOCK, 1); }
static int twice(const char *path) { return cycles(path, 40, 8 << 20, BLOCK, 2); }
static int parts(const char *path) { return cycles(path, 60, 4 << 20, 5000, 1); }
static int large(const char *path) { return cycles(path, 60, 8 << 20, TABLE_BYTES, 2); }
static int small_files(const char *path) { return cycles(path, 20000, 1, 1, 1); }

static int cut_files(const char *path) {
  static unsigned char block[BLOCK];

  for (int i = 0; i < 60; ++i) {
    const int fd = new_file(path);

    for (int at = 0; at < 2000; ++at)
      put(fd, block, BLOCK, at * BLOCK);
    NEED(ftruncate(fd, 0) == 0);
    NEED(close(fd) == 0);
  }
  return 0;
}

int main(int count, char **word) {
  static const struct test tests[] = {{"once", once},   {"twice", twice},             {"parts", parts},
                                      {"large", large}, {"small-files", small_files}, {"cut-files", cut_files},
                                      {NULL, NULL}};

  return run_test(tests, count, word);
}
