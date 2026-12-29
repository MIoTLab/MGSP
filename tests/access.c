/* Descriptors for reading only, for writing only, and for writing at the end */
#include "common.h"

#include <sys/resource.h>
#include <sys/time.h>

enum { SIZE = 300000 };
static unsigned char expected[SIZE], found[SIZE];

/* What the kernel says, without MGSP: the length of the file, and its contents */
static int in_the_file(const char *path, size_t length) {
  const int fd = open(path, O_RDONLY);
  int wrong;

  NEED(fd >= 0);
  memset(found, 0xee, SIZE);
  wrong = lseek(fd, 0, SEEK_END) != (off_t)length;
  wrong += pread(fd, found, length, 0) != (ssize_t)length || memcmp(expected, found, length) != 0;
  NEED(close(fd) == 0);
  return wrong;
}

static void write_part(int fd, size_t at, size_t length) {
  fill(expected + at, length);
  put(fd, expected + at, length, (off_t)at);
}

static void begin(const char *path) {
  const int fd = new_file(path);

  memset(expected, 0, SIZE);
  for (int round = 0; round < 3; ++round)
    for (size_t at = 0; at < 200000; at += 5000)
      write_part(fd, at, 5000);
  NEED(close(fd) == 0);
}

/* The first descriptor is for reading, another one writes, and the first is closed last. */
static int reading_first(const char *path) {
  int reader, writer, wrong;
  size_t length = 0;

  begin(path);
  wrong = in_the_file(path, 200000);
  reader = open(path, O_RDONLY | O_ATOMIC);
  NEED(reader >= 0);
  writer = again(path);
  for (int round = 0; round < 3; ++round)
    for (size_t at = 100; at < 290000; at += 7000) {
      write_part(writer, at, 7000);
      length = at + 7000;
    }
  NEED(close(writer) == 0);
  get(reader, found, length, 0);
  wrong += memcmp(expected, found, length) != 0;
  errno = 0;
  wrong += pwrite(reader, "x", 1, 0) != -1 || errno != EBADF;
  errno = 0;
  wrong += ftruncate(reader, 0) != -1 || (errno != EBADF && errno != EINVAL);
  NEED(close(reader) == 0);
  return wrong + in_the_file(path, length);
}

static int writing_only(const char *path) {
  int fd, wrong = 0;
  char byte;

  unlink(path);
  memset(expected, 0, SIZE);
  fd = open(path, O_WRONLY | O_CREAT | O_ATOMIC, 0600);
  NEED(fd >= 0);
  for (int round = 0; round < 2; ++round)
    for (size_t at = 0; at < 200000; at += 1000)
      write_part(fd, at, 1000);
  errno = 0;
  wrong += pread(fd, &byte, 1, 0) != -1 || errno != EBADF;
  NEED(close(fd) == 0);
  return wrong + in_the_file(path, 200000);
}

static int empty_for_reading(const char *path) {
  int fd, wrong;
  char byte;

  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  NEED(fd >= 0 && close(fd) == 0);
  fd = open(path, O_RDONLY | O_ATOMIC);
  NEED(fd >= 0);
  wrong = read(fd, &byte, 1) != 0;
  NEED(close(fd) == 0);
  return wrong + in_the_file(path, 0);
}

/* A file that nobody may write to */
static int protected_file(const char *path) {
  int fd, wrong;

  begin(path);
  NEED(chmod(path, 0400) == 0);
  fd = open(path, O_RDONLY | O_ATOMIC);
  NEED(fd >= 0);
  get(fd, found, 200000, 0);
  wrong = memcmp(expected, found, 200000) != 0;
  errno = 0;
  wrong += pwrite(fd, "x", 1, 0) != -1 || errno != EBADF;
  NEED(close(fd) == 0);
  errno = 0;
  if (geteuid() != 0)
    wrong += open(path, O_RDWR | O_ATOMIC) != -1 || errno != EACCES;
  wrong += in_the_file(path, 200000);
  NEED(chmod(path, 0600) == 0 && truncate(path, 0) == 0 && chmod(path, 0400) == 0);
  fd = open(path, O_RDONLY | O_ATOMIC);
  NEED(fd >= 0);
  wrong += read(fd, found, 1) != 0;
  NEED(close(fd) == 0);
  return wrong;
}

static int at_the_end(const char *path) {
  size_t length = 200000;
  int fd, other, wrong = 0;

  begin(path);
  fd = open(path, O_RDWR | O_APPEND | O_ATOMIC);
  NEED(fd >= 0);
  other = again(path);
  for (int i = 0; i < 100; ++i) {
    const size_t size = (size_t)i * 13 % 900 + 1;

    fill(expected + length, size);
    if (i % 2)
      NEED(write(fd, expected + length, size) == (ssize_t)size);
    else
      NEED(pwrite(other, expected + length, size, (off_t)length) == (ssize_t)size);
    length += size;
  }
  wrong += lseek(fd, 0, SEEK_CUR) != (off_t)length;
  NEED(close(other) == 0 && close(fd) == 0);
  return wrong + in_the_file(path, length);
}

/* Threads append records with descriptors of their own: none may be missing or damaged. */
enum { THREADS = 8, RECORDS = 1500, RECORD = 25 };
static void *append(void *argument) {
  const char *const *work = argument;
  const int fd = open(work[0], O_WRONLY | O_APPEND | O_ATOMIC);
  char record[RECORD];

  NEED(fd >= 0);
  for (int i = 0; i < RECORDS; ++i) {
    memset(record, work[1][0], RECORD);
    NEED(write(fd, record, RECORD) == RECORD);
  }
  NEED(close(fd) == 0);
  return NULL;
}
static int threads_at_the_end(const char *path) {
  static const char names[THREADS][2] = {"a", "b", "c", "d", "e", "f", "g", "h"};
  const char *work[THREADS][2];
  pthread_t ids[THREADS];
  int counts[256] = {0}, wrong = 0, fd = new_file(path);

  for (int i = 0; i < THREADS; ++i) {
    work[i][0] = path;
    work[i][1] = names[i];
    NEED(pthread_create(&ids[i], NULL, append, work[i]) == 0);
  }
  for (int i = 0; i < THREADS; ++i)
    NEED(pthread_join(ids[i], NULL) == 0);
  wrong += length_of(fd) != THREADS * RECORDS * RECORD;
  NEED(THREADS * RECORDS * RECORD == SIZE && pread(fd, found, SIZE, 0) == length_of(fd));
  for (size_t at = 0; at < SIZE; at += RECORD) {
    ++counts[found[at]];
    wrong += memcmp(found + at, found + at + 1, RECORD - 1) != 0;
  }
  for (int i = 0; i < THREADS; ++i)
    wrong += counts[(unsigned char)names[i][0]] != RECORDS;
  NEED(close(fd) == 0);
  return wrong;
}

/* One record at the end, while another descriptor cuts the file, or writes where the end has been: the result must be that of
 * one after the other. */
enum { ROUNDS = 5000, OLD = 4000 };
static int arrived[2], other_fd;
static bool cuts;

static void meet(int me, int count) {
  __atomic_store_n(&arrived[me], count, __ATOMIC_SEQ_CST);
  while (__atomic_load_n(&arrived[1 - me], __ATOMIC_SEQ_CST) < count)
    ;
}
static void *change_length(void *unused) {
  unsigned char block[BLOCK];

  memset(block, 'b', BLOCK);
  for (int r = 1; r <= ROUNDS; ++r) {
    meet(1, 2 * r - 1);
    if (cuts)
      NEED(ftruncate(other_fd, 0) == 0);
    else
      put(other_fd, block, BLOCK, OLD);
    meet(1, 2 * r);
  }
  return unused;
}
static int append_meanwhile(const char *path, bool cut) {
  static unsigned char text[BLOCK];
  int fd, wrong = 0;
  pthread_t id;

  cuts = cut;
  other_fd = new_file(path);
  fd = open(path, O_RDWR | O_APPEND | O_ATOMIC);
  NEED(fd >= 0);
  memset(text, 'a', BLOCK);
  NEED(pthread_create(&id, NULL, change_length, NULL) == 0);
  for (int r = 1; r <= ROUNDS; ++r) {
    off_t length;

    NEED(ftruncate(other_fd, 0) == 0);
    put(other_fd, text, OLD, 0);
    meet(0, 2 * r - 1);
    NEED(write(fd, text, 100) == 100);
    meet(0, 2 * r);
    length = length_of(other_fd);
    if (cut) {
      wrong += length != 0 && length != 100;
    } else {
      get(other_fd, found, 1, OLD);
      wrong += found[0] != 'b'; /* the record never goes over the block of the other one */
    }
  }
  NEED(pthread_join(id, NULL) == 0 && close(fd) == 0 && close(other_fd) == 0);
  return wrong;
}
static int append_and_cut(const char *path) { return append_meanwhile(path, true); }
static int append_and_write(const char *path) { return append_meanwhile(path, false); }

static int append_nothing(const char *path) {
  int fd, wrong;

  begin(path);
  fd = open(path, O_RDWR | O_APPEND | O_ATOMIC);
  NEED(fd >= 0 && lseek(fd, 2, SEEK_SET) == 2);
  wrong = write(fd, expected, 0) != 0 || lseek(fd, 0, SEEK_CUR) != 2;
  NEED(close(fd) == 0);
  return wrong + in_the_file(path, 200000);
}

/* A file that is made for reading only, as git does. The one who makes it may write, and closes it first. */
static int reader_closes_last(const char *path) {
  int writer, reader;

  unlink(path);
  writer = open(path, O_RDWR | O_CREAT | O_ATOMIC, 0400);
  NEED(writer >= 0);
  write_part(writer, 0, 10);
  reader = open(path, O_RDONLY | O_ATOMIC);
  NEED(reader >= 0 && close(writer) == 0 && close(reader) == 0);
  return in_the_file(path, 10);
}

/* A file that could only be read when it was opened first */
static int writer_comes_later(const char *path) {
  int reader, writer, wrong;

  begin(path);
  NEED(chmod(path, 0400) == 0);
  reader = open(path, O_RDONLY | O_ATOMIC);
  NEED(reader >= 0 && chmod(path, 0600) == 0);
  writer = again(path);
  write_part(writer, 199000, 90000);
  get(reader, found, 289000, 0);
  wrong = memcmp(expected, found, 289000) != 0;
  NEED(close(writer) == 0 && close(reader) == 0);
  return wrong + in_the_file(path, 289000);
}

/* The same, but then the process has no descriptor left that MGSP could keep for itself. */
static int writer_is_the_last(const char *path) {
  struct rlimit limit;
  int reader, writer, next, wrong;

  begin(path);
  NEED(chmod(path, 0400) == 0);
  reader = open(path, O_RDONLY | O_ATOMIC);
  NEED(reader >= 0 && chmod(path, 0600) == 0);
  next = open("/dev/null", O_RDONLY);
  NEED(next >= 0 && close(next) == 0 && getrlimit(RLIMIT_NOFILE, &limit) == 0);
  limit.rlim_cur = (rlim_t)next + 1;
  NEED(setrlimit(RLIMIT_NOFILE, &limit) == 0);
  writer = again(path);
  write_part(writer, 100000, 90000);
  get(reader, found, 200000, 0);
  wrong = memcmp(expected, found, 200000) != 0;
  NEED(close(reader) == 0 && close(writer) == 0);
  return wrong + in_the_file(path, 200000);
}

/* What is not a regular file is the kernel's, and a file that was only read keeps its time. */
static int not_ours(const char *path) {
  const struct timeval old[2] = {{1000000000, 0}, {1000000000, 0}};
  struct stat status;
  char byte = 'x';
  int fd = open("/dev/null", O_WRONLY | O_ATOMIC), wrong = 0;

  NEED(fd >= 0);
  wrong += write(fd, &byte, 1) != 1;
  NEED(close(fd) == 0);
  fd = open("/", O_RDONLY | O_ATOMIC);
  NEED(fd >= 0 && close(fd) == 0);
  begin(path);
  NEED(utimes(path, old) == 0);
  fd = open(path, O_RDONLY | O_ATOMIC);
  NEED(fd >= 0 && read(fd, &byte, 1) == 1 && close(fd) == 0 && stat(path, &status) == 0);
  return wrong + (status.st_mtime != 1000000000);
}

int main(int count, char **word) {
  static const struct test tests[] = {{"reading-first", reading_first},   {"writing-only", writing_only},
                                      {"empty-for-reading", empty_for_reading}, {"protected-file", protected_file},
                                      {"at-the-end", at_the_end},         {"threads-at-the-end", threads_at_the_end},
                                      {"append-and-cut", append_and_cut}, {"append-and-write", append_and_write},
                                      {"append-nothing", append_nothing}, {"reader-closes-last", reader_closes_last},
                                      {"writer-comes-later", writer_comes_later}, {"writer-is-the-last", writer_is_the_last},
                                      {"not-ours", not_ours},
                                      {NULL, NULL}};

  return run_test(tests, count, word);
}
