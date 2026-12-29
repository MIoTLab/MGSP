/* The reader-writer lock of a file, bravo.c alone. It is built with one slot for readers instead of 4096, so that the
 * threads always meet there: with 4096 that happens to eight threads in less than one run of a hundred. */
#include "common.h"

#include "bravo.h"

static bravo_rwlock_t lock;
static int inside, wrong;

static void *read_often(void *unused) {
  for (int i = 0; i < 200000; ++i) {
    bravo_read_lock(&lock);
    bravo_read_unlock(&lock);
  }
  return unused;
}

/* Threads read, as every write to a file does, and end. Then the last close wants the lock for itself. */
static int last_close(const char *unused) {
  (void)unused;
  limit_time(); /* it hangs if somebody has not given it back */
  for (int round = 0; round < 40; ++round) {
    pthread_t ids[2];

    bravo_rwlock_init(&lock);
    for (int i = 0; i < 2; ++i)
      NEED(pthread_create(&ids[i], NULL, read_often, NULL) == 0);
    for (int i = 0; i < 2; ++i)
      NEED(pthread_join(ids[i], NULL) == 0);
    bravo_rwlock_destroy(&lock);
  }
  return 0;
}

static void *read_and_look(void *unused) {
  for (int i = 0; i < 300000; ++i) {
    bravo_read_lock(&lock);
    if (__atomic_load_n(&inside, __ATOMIC_RELAXED) != 0)
      __atomic_add_fetch(&wrong, 1, __ATOMIC_RELAXED);
    bravo_read_unlock(&lock);
  }
  return unused;
}

static void *write_and_mark(void *unused) {
  for (int i = 0; i < 20000; ++i) {
    bravo_write_lock(&lock);
    __atomic_store_n(&inside, 1, __ATOMIC_RELAXED);
    for (volatile int k = 0; k < 50; ++k)
      ;
    __atomic_store_n(&inside, 0, __ATOMIC_RELAXED);
    bravo_write_unlock(&lock);
  }
  return unused;
}

/* Nobody reads while somebody writes. */
static int one_writer(const char *unused) {
  pthread_t ids[4];

  (void)unused;
  bravo_rwlock_init(&lock);
  for (int i = 0; i < 4; ++i)
    NEED(pthread_create(&ids[i], NULL, i == 0 ? write_and_mark : read_and_look, NULL) == 0);
  for (int i = 0; i < 4; ++i)
    NEED(pthread_join(ids[i], NULL) == 0);
  bravo_rwlock_destroy(&lock);
  return wrong;
}

int main(int count, char **word) {
  static const struct test tests[] = {{"last-close", last_close}, {"one-writer", one_writer}, {NULL, NULL}};

  return run_test(tests, count, word);
}
