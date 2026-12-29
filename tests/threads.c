/* Several threads, each with a descriptor of its own for the same file. */
#include "common.h"

#include <time.h>

enum { THREADS = 8 };
struct job {
  const char *path;
  int index, fd, wrong;
  unsigned char *expected; /* the whole file; a thread changes only what it writes */
  size_t size;
  unsigned long state;
};

static int waiting, stop; /* threads that are ready; the writers have finished */

static void start_together(int threads) {
  __atomic_add_fetch(&waiting, 1, __ATOMIC_SEQ_CST);
  while (__atomic_load_n(&waiting, __ATOMIC_SEQ_CST) < threads)
    ;
}

static unsigned long next(struct job *job, unsigned long limit) {
  job->state = job->state * 6364136223846793005UL + 1442695040888963407UL;
  return (job->state >> 33) % limit;
}

static void put_new(struct job *job, size_t at, size_t length) {
  fill(job->expected + at, length);
  put(job->fd, job->expected + at, length, (off_t)at);
}

static void run(void *(*work)(void *), struct job *jobs, int threads) {
  pthread_t ids[THREADS];

  waiting = 0;
  for (int i = 0; i < threads; ++i)
    NEED(pthread_create(&ids[i], NULL, work, &jobs[i]) == 0);
  for (int i = 0; i < threads; ++i)
    NEED(pthread_join(ids[i], NULL) == 0);
}

static int compare(int fd, const unsigned char *expected, size_t size) {
  unsigned char *found = malloc(size);
  int wrong = length_of(fd) != (off_t)size;

  NEED(found != NULL);
  memset(found, 0xee, size);
  for (size_t at = 0; at < size; at += BLOCK) {
    const size_t length = size - at < BLOCK ? size - at : BLOCK;

    if (pread(fd, found + at, length, (off_t)at) != (ssize_t)length || memcmp(expected + at, found + at, length) != 0)
      ++wrong;
  }
  free(found);
  return wrong;
}

/* COUNT times: a new file, or one with SIZE bytes, or one from which as many have been cut off, gets the writes of WORK, and
 * is compared while it is open and after it has been opened again. */
enum begin { NEW, WRITTEN, CUT };
static int rounds(const char *path, void *(*work)(void *), size_t size, enum begin begin, int count) {
  unsigned char *expected = calloc(1, size);
  struct job jobs[THREADS];
  int wrong = 0;

  NEED(expected != NULL);
  for (int round = 0; round < count && wrong == 0; ++round) {
    int fd = new_file(path);

    memset(expected, 0, size);
    if (begin != NEW) {
      fill(expected, size);
      for (size_t at = 0; at < size; at += 1 << 20)
        put(fd, expected + at, size - at < 1 << 20 ? size - at : 1 << 20, (off_t)at);
      NEED(close(fd) == 0);
      fd = again(path);
    }
    if (begin == CUT) {
      for (size_t at = 0; at < size; at += BLOCK) /* so that some of the newest versions are in logs */
        if (at / BLOCK % 3 != 0)
          put(fd, expected + at, size - at < BLOCK ? size - at : BLOCK, (off_t)at);
      NEED(ftruncate(fd, 0) == 0);
      memset(expected, 0, size);
    }
    for (int i = 0; i < THREADS; ++i)
      jobs[i] = (struct job){path, i, again(path), 0, expected, size, (unsigned long)(round * THREADS + i + 1)};
    run(work, jobs, THREADS);
    for (int i = 0; i < THREADS; ++i) {
      wrong += jobs[i].wrong;
      NEED(close(jobs[i].fd) == 0);
    }
    wrong += compare(fd, expected, size);
    NEED(close(fd) == 0);
    fd = again(path);
    wrong += compare(fd, expected, size);
    NEED(close(fd) == 0);
  }
  free(expected);
  return wrong;
}

/* Every eighth table is a thread's own, and it writes some of its blocks. */
static void *in_own_tables(void *argument) {
  struct job *job = argument;

  start_together(THREADS);
  for (size_t table = (size_t)job->index; table < job->size / TABLE_BYTES; table += THREADS)
    for (int i = 0; i < 4; ++i)
      put_new(job, table * TABLE_BYTES + next(job, 64) * BLOCK, BLOCK);
  return NULL;
}
static int own_tables(const char *path) { return rounds(path, in_own_tables, 128 * TABLE_BYTES, WRITTEN, 40); }

/* Every eighth block is a thread's own, in a random order. */
static void *in_same_tables(void *argument) {
  struct job *job = argument;

  start_together(THREADS);
  for (int i = 0; i < 20000; ++i)
    put_new(job, (next(job, job->size / BLOCK / THREADS) * THREADS + (size_t)job->index) * BLOCK, BLOCK);
  return NULL;
}
static int same_tables(const char *path) { return rounds(path, in_same_tables, 4 * TABLE_BYTES, WRITTEN, 4); }

/* Every block has 512 bytes of each thread, which writes parts of them. */
static void *in_same_blocks(void *argument) {
  struct job *job = argument;

  start_together(THREADS);
  for (int i = 0; i < 20000; ++i) {
    const size_t from = next(job, 512), length = next(job, 512 - from) + 1;

    put_new(job, next(job, job->size / BLOCK) * BLOCK + (size_t)job->index * 512 + from, length);
  }
  return NULL;
}
static int same_blocks(const char *path) { return rounds(path, in_same_blocks, TABLE_BYTES + 4 * BLOCK, WRITTEN, 4); }

/* A new file grows, and the threads write its blocks in turn. */
static void *at_the_end(void *argument) {
  struct job *job = argument;

  start_together(THREADS);
  for (size_t at = (size_t)job->index * BLOCK; at < job->size; at += THREADS * BLOCK)
    put_new(job, at, BLOCK);
  return NULL;
}
static int longer(const char *path) { return rounds(path, at_the_end, 256 * BLOCK, NEW, 300); }
static int longer_again(const char *path) { return rounds(path, at_the_end, 256 * BLOCK, CUT, 200); }

/* The same with pieces of 100 bytes, as in a log. Nobody else has them. */
static void *small_at_the_end(void *argument) {
  struct job *job = argument;

  start_together(THREADS);
  for (size_t at = (size_t)job->index * 100; at < job->size; at += THREADS * 100)
    put_new(job, at, 100);
  return NULL;
}
static int longer_small(const char *path) { return rounds(path, small_at_the_end, 160000, NEW, 200); }
static int longer_small_again(const char *path) { return rounds(path, small_at_the_end, 160000, CUT, 200); }

/* Only one thread in two writes its pieces: what is between them must be zeros. */
static void *with_holes(void *argument) {
  struct job *job = argument;

  start_together(THREADS);
  for (size_t at = (size_t)job->index * 1100; at + 700 <= job->size; at += THREADS * 1100)
    if (job->index % 2 == 0 || at + THREADS * 1100 + 700 > job->size)
      put_new(job, at, job->size - at < 2 * 1100 ? job->size - at : 700);
  return NULL;
}
static int holes_again(const char *path) { return rounds(path, with_holes, 200000, CUT, 200); }

/* A write is seen as a whole or not at all: half of the threads write a range with one byte, the others read it. */
enum { RANGES = 6 };
static const size_t range_at[RANGES] = {0, BLOCK, 3 * BLOCK + 100, TABLE_BYTES - 5000, 2 * TABLE_BYTES - 2 * BLOCK, 3 * TABLE_BYTES - 64};
static const size_t range_length[RANGES] = {BLOCK, BLOCK, 9000, 10000, 4 * BLOCK, 128};

static void *write_or_read_ranges(void *argument) {
  struct job *job = argument;
  unsigned char buffer[4 * BLOCK];

  start_together(THREADS);
  if (job->index % 2 == 0) {
    for (int i = 0; i < 15000; ++i) {
      const size_t range = next(job, RANGES);

      memset(buffer, (int)next(job, 256), range_length[range]);
      put(job->fd, buffer, range_length[range], (off_t)range_at[range]);
    }
    __atomic_add_fetch(&stop, 1, __ATOMIC_SEQ_CST);
  } else {
    while (__atomic_load_n(&stop, __ATOMIC_SEQ_CST) < THREADS / 2) {
      const size_t range = next(job, RANGES), length = range_length[range];

      get(job->fd, buffer, length, (off_t)range_at[range]);
      job->wrong += memcmp(buffer, buffer + 1, length - 1) != 0;
    }
  }
  return NULL;
}
static int whole_writes(const char *path) {
  const size_t size = 4 * TABLE_BYTES;
  unsigned char *zeros = calloc(1, size);
  struct job jobs[THREADS];
  int wrong = 0, fd = new_file(path);

  NEED(zeros != NULL);
  put(fd, zeros, size, 0);
  free(zeros);
  stop = 0;
  for (int i = 0; i < THREADS; ++i)
    jobs[i] = (struct job){path, i, again(path), 0, NULL, size, (unsigned long)i + 1};
  run(write_or_read_ranges, jobs, THREADS);
  for (int i = 0; i < THREADS; ++i) {
    wrong += jobs[i].wrong;
    NEED(close(jobs[i].fd) == 0);
  }
  NEED(close(fd) == 0);
  return wrong;
}

/* The threads open the file themselves, at the same moment, when nobody has it open. */
static void *open_and_write(void *argument) {
  struct job *job = argument;

  start_together(THREADS);
  job->fd = open(job->path, O_RDWR | O_CREAT | O_ATOMIC, 0600);
  NEED(job->fd >= 0);
  for (size_t at = (size_t)job->index * BLOCK; at < job->size; at += THREADS * BLOCK)
    put_new(job, at, BLOCK);
  NEED(close(job->fd) == 0);
  return NULL;
}
static int first_open(const char *path) {
  const size_t size = 32 * BLOCK;
  unsigned char *expected = calloc(1, size);
  struct job jobs[THREADS];
  int wrong = 0;

  NEED(expected != NULL);
  for (int round = 0; round < 600 && wrong == 0; ++round) {
    int fd;

    unlink(path);
    for (int i = 0; i < THREADS; ++i)
      jobs[i] = (struct job){path, i, -1, 0, expected, size, (unsigned long)i + 1};
    run(open_and_write, jobs, THREADS);
    fd = again(path);
    wrong += compare(fd, expected, size);
    NEED(close(fd) == 0);
  }
  free(expected);
  return wrong;
}

/* One thread writes and reads all the time with the first descriptor. The other one opens the file, writes, and closes it
 * again, so that it has one descriptor or two. */
static void write_and_read(struct job *job, int count) {
  unsigned char block[BLOCK];

  for (int k = 0; k < count; ++k) {
    const size_t at = (next(job, 32) * 2 + (size_t)job->index) * BLOCK;

    put_new(job, at, BLOCK);
    get(job->fd, block, BLOCK, (off_t)at);
    job->wrong += memcmp(block, job->expected + at, BLOCK) != 0;
  }
}
static void *come_and_go(void *argument) {
  struct job *job = argument;

  start_together(2);
  if (job->index == 0) {
    while (__atomic_load_n(&stop, __ATOMIC_SEQ_CST) == 0)
      write_and_read(job, 1);
  } else {
    for (int i = 0; i < 20000; ++i) {
      job->fd = again(job->path);
      write_and_read(job, 3);
      NEED(close(job->fd) == 0);
    }
    __atomic_add_fetch(&stop, 1, __ATOMIC_SEQ_CST);
  }
  return NULL;
}
static int more_descriptors(const char *path) {
  const size_t size = TABLE_BYTES;
  unsigned char *expected = calloc(1, size);
  struct job jobs[2];
  int wrong = 0, fd = new_file(path);

  NEED(expected != NULL);
  fill(expected, size);
  put(fd, expected, size, 0);
  stop = 0;
  for (int i = 0; i < 2; ++i)
    jobs[i] = (struct job){path, i, fd, 0, expected, size, (unsigned long)i + 1};
  run(come_and_go, jobs, 2);
  wrong = jobs[0].wrong + jobs[1].wrong + compare(fd, expected, size);
  NEED(close(fd) == 0);
  fd = again(path);
  wrong += compare(fd, expected, size);
  NEED(close(fd) == 0);
  free(expected);
  return wrong;
}

/* Three threads read the end of a table that nobody has written to and the beginning of the next one, which is in a log. The
 * fourth writes another block of the first table meanwhile. */
enum { PAIRS = 3000 };
static int pair;

static void *read_across(void *argument) {
  struct job *job = argument;
  unsigned char got[128];
  int now;

  start_together(4);
  while ((now = __atomic_load_n(&pair, __ATOMIC_ACQUIRE)) < PAIRS)
    if (now > 0) {
      get(job->fd, got, 128, (off_t)(2 * now + 1) * TABLE_BYTES - 64);
      job->wrong += got[64] != 'n' || got[127] != 'n'; /* since before it was this pair's turn */
    }
  return NULL;
}
static int pairs(const char *path, unsigned int seed) {
  static unsigned char block[BLOCK];
  struct job jobs[3];
  pthread_t ids[3];
  int wrong = 0, fd = new_file(path);

  memset(block, 0, BLOCK);
  for (int i = 0; i < 200; ++i) /* after a hundred writes they are not copied to the file any more */
    put(fd, block, BLOCK, 0);
  NEED(ftruncate(fd, (off_t)2 * PAIRS * TABLE_BYTES) == 0);
  memset(block, 'n', BLOCK);
  waiting = pair = 0;
  srandom(seed);
  for (int i = 0; i < 3; ++i) {
    jobs[i] = (struct job){path, i, again(path), 0, NULL, 0, 0};
    NEED(pthread_create(&ids[i], NULL, read_across, &jobs[i]) == 0);
  }
  start_together(4);
  for (int i = 1; i < PAIRS; ++i) {
    put(fd, block, BLOCK, (off_t)(2 * i + 1) * TABLE_BYTES);
    __atomic_store_n(&pair, i, __ATOMIC_RELEASE);
    for (volatile long k = random() % 3000; k > 0; --k)
      ;
    put(fd, block, BLOCK, (off_t)2 * i * TABLE_BYTES);
  }
  __atomic_store_n(&pair, PAIRS, __ATOMIC_RELEASE);
  for (int i = 0; i < 3; ++i) {
    NEED(pthread_join(ids[i], NULL) == 0 && close(jobs[i].fd) == 0);
    wrong += jobs[i].wrong;
  }
  NEED(close(fd) == 0);
  return wrong;
}
static int new_tables(const char *path) {
  int wrong = 0;

  for (unsigned int seed = 1; seed <= 8; ++seed)
    wrong += pairs(path, seed);
  return wrong;
}

/* Many threads read the same 1 MiB all the time. A write must come through too: 100 of them, for which 20 s are plenty. */
enum { READERS = 14 };
static void *read_all_the_time(void *argument) {
  struct job *job = argument;
  unsigned char *to = malloc(1 << 20);

  NEED(to != NULL);
  start_together(READERS + 1);
  while (!__atomic_load_n(&stop, __ATOMIC_SEQ_CST))
    get(job->fd, to, 1 << 20, 0);
  free(to);
  return NULL;
}
static int many_readers(const char *path) {
  unsigned char *data = calloc(1, 1 << 20);
  struct job jobs[READERS];
  pthread_t ids[READERS];
  const int fd = new_file(path);
  time_t begin;
  int written;

  NEED(data != NULL);
  put(fd, data, 1 << 20, 0);
  waiting = stop = 0;
  for (int i = 0; i < READERS; ++i) {
    jobs[i] = (struct job){path, i, again(path), 0, NULL, 0, 0};
    NEED(pthread_create(&ids[i], NULL, read_all_the_time, &jobs[i]) == 0);
  }
  start_together(READERS + 1);
  begin = time(NULL);
  for (written = 0; written < 100 && time(NULL) - begin < 20; ++written)
    put(fd, data, 1 << 20, 0);
  __atomic_store_n(&stop, 1, __ATOMIC_SEQ_CST);
  for (int i = 0; i < READERS; ++i)
    NEED(pthread_join(ids[i], NULL) == 0 && close(jobs[i].fd) == 0);
  NEED(close(fd) == 0);
  free(data);
  return 100 - written;
}

int main(int count, char **word) {
  static const struct test tests[] = {{"own-tables", own_tables},     {"same-tables", same_tables},
                                      {"same-blocks", same_blocks},   {"longer", longer},
                                      {"longer-small", longer_small}, {"longer-again", longer_again},
                                      {"longer-small-again", longer_small_again}, {"holes-again", holes_again},
                                      {"whole-writes", whole_writes},
                                      {"first-open", first_open},     {"more-descriptors", more_descriptors},
                                      {"new-tables", new_tables},     {"many-readers", many_readers},
                                      {NULL, NULL}};

  return run_test(tests, count, word);
}
