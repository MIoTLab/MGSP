/* A program that exports names which MGSP uses inside itself, as mysqld does with "initialized". Each must have its own. */
#include "common.h"

bool initialized = false;
long fd_table[4] = {1, 2, 3, 4}, posix[4] = {5, 6, 7, 8};
long init_allocator(void) { return 9; }

static int own_names(const char *path) {
  const int fd = new_file(path);
  char got[4] = "";
  int wrong = 0;

  put(fd, "text", 4, 0);
  get(fd, got, 4, 0);
  wrong += memcmp(got, "text", 4) != 0;
  NEED(close(fd) == 0);
  for (int i = 0; i < 4; ++i)
    wrong += fd_table[i] != i + 1 || posix[i] != i + 5;
  return wrong + initialized + (init_allocator() != 9);
}

int main(int count, char **word) {
  static const struct test tests[] = {{"own-names", own_names}, {NULL, NULL}};

  return run_test(tests, count, word);
}
