/* What a program leaves behind that ends without closing its files. It runs itself once more for that. */
#include "common.h"

#include <signal.h>
#include <sys/time.h>
#include <sys/wait.h>

static const char *program;

enum { SIZE = 1000000 };
static unsigned char expected[SIZE], found[SIZE];

/* The same contents in both processes: every round writes others */
static void contents(int round) {
  for (size_t i = 0; i < SIZE; ++i)
    expected[i] = (unsigned char)((i / 4096 + i * 7 + (size_t)round * 31) >> (i % 3));
}

static void run_again(const char *name, const char *path) {
  int status;
  pid_t pid;

  fflush(NULL);
  pid = fork(); /* and not system: with LD_PRELOAD the shell would have a library with logs too */
  NEED(pid >= 0);
  if (pid == 0) {
    execl(program, program, name, path, (char *)NULL);
    _exit(99);
  }
  NEED(waitpid(pid, &status, 0) == pid);
  if (status != 0 && strcmp(name, "logs-are-full") != 0) {
    fprintf(stderr, "%s ended with %d\n", name, status);
    exit(2);
  }
}

static bool longer; /* the file may have more than the contents that are compared */

static int in_the_file(const char *path) {
  const int fd = open(path, O_RDONLY);
  int wrong;

  NEED(fd >= 0);
  memset(found, 0xee, SIZE);
  wrong = lseek(fd, 0, SEEK_END) != SIZE && !longer;
  wrong += pread(fd, found, SIZE, 0) != SIZE || memcmp(expected, found, SIZE) != 0;
  NEED(close(fd) == 0);
  return wrong;
}

static int write_rounds(const char *path) {
  const int fd = new_file(path);

  for (int round = 0; round < 3; ++round) {
    contents(round);
    for (size_t at = 0; at < SIZE; at += 5000)
      put(fd, expected + at, 5000, (off_t)at);
  }
  return fd;
}

static int without_close(const char *path) {
  run_again("write-and-exit", path);
  contents(2);
  return in_the_file(path);
}

/* What children do before they start another program or end: they close the descriptors of their parent, and open files that
 * get the same numbers. */
static void children(int fd, const char *path) {
  char other[1000];
  int status;
  pid_t pid;

  fflush(NULL);
  snprintf(other, sizeof(other), "%s.child", path);
  pid = fork();
  NEED(pid >= 0);
  if (pid == 0) {
    limit_time(); /* a child does not inherit that */
    NEED(close(fd) == 0);
    NEED(open(other, O_RDWR | O_CREAT | O_TRUNC, 0600) == fd);
    for (int i = 0; i < 1000; ++i)
      NEED(write(fd, "child", 5) == 5);
    NEED(lseek(fd, 0, SEEK_END) == 5000);
    exit(0);
  }
  NEED(waitpid(pid, &status, 0) == pid && status == 0);
  NEED(unlink(other) == 0);
  pid = vfork();
  if (pid == 0) {
    close(fd);
    _exit(0);
  }
  NEED(waitpid(pid, &status, 0) == pid && status == 0);
}

/* Children must leave the files and the logs of their parent alone. */
static int child(const char *path) {
  const int fd = new_file(path);
  int wrong;

  for (int round = 0; round < 3; ++round) {
    contents(round);
    for (size_t at = 0; at < SIZE; at += 5000)
      put(fd, expected + at, 5000, (off_t)at);
    if (round > 0)
      children(fd, path);
  }
  get(fd, found, SIZE, 0);
  wrong = memcmp(expected, found, SIZE) != 0;
  NEED(close(fd) == 0);
  return wrong + in_the_file(path);
}
static int parent(const char *path) {
  run_again("child-that-exits", path);
  return 0;
}

static void *open_first(void *path) {
  const int fd = new_file(path);

  put(fd, "0123456789", 10, 0);
  NEED(close(fd) == 0);
  return NULL;
}

/* A process that has written to a file already has a child, and both write to a file of their own at the same time. The child
 * ends without closing it. IN_A_THREAD: the first file of the child is another one, which another thread opens. */
static int both(const char *path, bool in_a_thread) {
  char other[1000];
  int fd, status, wrong;
  pid_t pid;

  snprintf(other, sizeof(other), "%s.child", path);
  unlink(other);
  NEED(close(write_rounds(path)) == 0);
  fflush(NULL);
  pid = fork();
  NEED(pid >= 0);
  if (pid == 0) {
    limit_time();
    if (in_a_thread) {
      pthread_t id;

      NEED(pthread_create(&id, NULL, open_first, other) == 0 && pthread_join(id, NULL) == 0);
    }
  }
  fd = pid == 0 ? new_file(other) : again(path);
  for (int round = 3; round < 40; ++round) {
    contents(pid == 0 ? 1000 + round : round);
    for (size_t at = 0; at < SIZE; at += 5000)
      put(fd, expected + at, 5000, (off_t)at);
  }
  if (pid == 0)
    exit(0);
  NEED(waitpid(pid, &status, 0) == pid && status == 0);
  get(fd, found, SIZE, 0);
  wrong = memcmp(expected, found, SIZE) != 0;
  NEED(close(fd) == 0);
  wrong += in_the_file(path);
  contents(1000 + 39);
  wrong += in_the_file(other);
  NEED(unlink(other) == 0);
  return wrong;
}
static int two_processes(const char *path) {
  run_again("parent-and-child", path);
  return 0;
}
static int child_with_a_thread(const char *path) {
  run_again("parent-and-threads", path);
  return 0;
}

/* Programs that end while something is still going on. What had been written before must be in the file. */
enum { LARGE = 1 << 20 };
static const char *name;
static int known;
static unsigned char large[LARGE];

static void start(void *(*work)(void *)) {
  pthread_t id;

  NEED(pthread_create(&id, NULL, work, NULL) == 0);
}

static void *write_on(void *unused) {
  for (int i = 0;; ++i)
    put(known, large, LARGE, SIZE + (off_t)(i % 8) * LARGE);
  return unused;
}
static void while_writing(void) {
  start(write_on);
  usleep(100000);
}

static void *read_on(void *unused) {
  static unsigned char to[SIZE];
  const int fd = open(name, O_RDONLY | O_ATOMIC);

  NEED(fd >= 0);
  for (;;)
    get(fd, to, SIZE, 0);
  return unused;
}
static void while_reading(void) {
  start(read_on);
  usleep(100000);
}

static void end_now(int unused) {
  (void)unused;
  exit(0);
}
static void in_a_handler(void) {
  const struct itimerval soon = {{0, 0}, {0, 100000}};

  signal(SIGVTALRM, end_now);
  NEED(setitimer(ITIMER_VIRTUAL, &soon, NULL) == 0);
  for (;;)
    put(known, large, BLOCK, SIZE);
}

/* The same, and what the program does at its end uses the file of the interrupted call, and another one. */
static int log_file;
static void at_the_end(void) {
  NEED(close(known) == 0);
  NEED(write(log_file, "the end", 7) == 7);
}
static void handler_and_atexit(void) {
  char other[1000];

  snprintf(other, sizeof(other), "%s.0", name);
  log_file = new_file(other);
  NEED(atexit(at_the_end) == 0);
  in_a_handler();
}

/* Two threads end the program at about the same time, and there is much to write back. */
static void *end_too(void *unused) {
  usleep((useconds_t)(getpid() % 8 * 1000));
  exit(0);
  return unused;
}
static void two_ends(void) {
  for (int i = 0; i < 100; ++i)
    put(known, large, LARGE, SIZE + (off_t)(i % 60) * LARGE);
  start(end_too);
  usleep((useconds_t)(getpid() / 8 % 8 * 1000));
}

/* More blocks than the library for the tests has logs */
static void logs_are_full(void) {
  for (off_t at = SIZE;; at += LARGE)
    put(known, large, LARGE, at);
}

static void other_name(char other[1000], int number) { snprintf(other, 1000, "%s.%d", name, number); }

/* Another thread opens one new file after the other. The number of those that have been written is in file 0. */
static void *open_on(void *unused) {
  char other[1000];
  int counter;

  other_name(other, 0);
  counter = open(other, O_RDWR | O_CREAT | O_TRUNC, 0600);
  NEED(counter >= 0);
  for (int i = 1; i <= 400; ++i) {
    int fd;

    other_name(other, i);
    fd = new_file(other);
    put(fd, "0123456789", 10, 0);
    NEED(pwrite(counter, &i, sizeof(i), 0) == sizeof(i));
  }
  return unused;
}
static void while_opening(void) {
  start(open_on);
  usleep(30000);
}

/* Another thread is closing a long file. */
static int closing;
static void *close_long(void *unused) {
  char other[1000];
  int fd;

  other_name(other, 0);
  fd = new_file(other);
  for (int i = 0; i < 30; ++i)
    put(fd, large, LARGE, (off_t)i * LARGE);
  __atomic_store_n(&closing, 1, __ATOMIC_SEQ_CST);
  NEED(close(fd) == 0);
  for (;;)
    pause();
  return unused;
}
static void while_closing(void) {
  start(close_long);
  while (__atomic_load_n(&closing, __ATOMIC_SEQ_CST) == 0)
    ;
}

static const struct { const char *name; void (*run)(void); } programs[] = {
    {"while-writing", while_writing}, {"while-reading", while_reading}, {"in-a-handler", in_a_handler},
    {"logs-are-full", logs_are_full}, {"while-opening", while_opening}, {"while-closing", while_closing},
    {"handler-and-atexit", handler_and_atexit}, {"two-ends", two_ends}};

/* The same names are cases, which run the program and look at what it has left. */
static int look_after(const char *what, const char *path) {
  char other[1000];
  int count = 0, wrong = 0, fd;

  name = path;
  run_again(what, path);
  contents(2);
  longer = true;
  wrong += in_the_file(path);
  other_name(other, 0);
  fd = open(other, O_RDONLY);
  if (strcmp(what, "while-opening") == 0)
    NEED(fd >= 0 && read(fd, &count, sizeof(count)) >= 0);
  if (strcmp(what, "while-closing") == 0)
    wrong += lseek(fd, 0, SEEK_END) != 30 * LARGE;
  if (strcmp(what, "handler-and-atexit") == 0) {
    char text[8];

    wrong += read(fd, text, sizeof(text)) != 7 || memcmp(text, "the end", 7) != 0;
  }
  if (fd >= 0)
    NEED(close(fd) == 0 && unlink(other) == 0);
  for (int i = 1; i <= count + 1; ++i) {
    char got[12];

    other_name(other, i);
    if (i <= count) {
      fd = open(other, O_RDONLY);
      NEED(fd >= 0);
      wrong += read(fd, got, 12) != 10 || memcmp(got, "0123456789", 10) != 0;
      NEED(close(fd) == 0);
    }
    unlink(other);
  }
  return wrong;
}
static int busy_writing(const char *path) { return look_after("while-writing", path); }
static int busy_reading(const char *path) { return look_after("while-reading", path); }
static int handler(const char *path) { return look_after("in-a-handler", path); }
static int full(const char *path) { return look_after("logs-are-full", path); }
static int busy_opening(const char *path) { return look_after("while-opening", path); }
static int busy_closing(const char *path) { return look_after("while-closing", path); }
static int handler_and_more(const char *path) { return look_after("handler-and-atexit", path); }
static int two_threads_end(const char *path) {
  int wrong = 0;

  for (int i = 0; i < 5; ++i)
    wrong += look_after("two-ends", path);
  return wrong;
}

int main(int count, char **word) {
  static const struct test tests[] = {{"without-close", without_close}, {"with-a-child", parent}, {"two-processes", two_processes},
                                      {"child-with-a-thread", child_with_a_thread},
                                      {"busy-writing", busy_writing}, {"busy-reading", busy_reading}, {"handler", handler},
                                      {"handler-and-atexit", handler_and_more}, {"two-ends", two_threads_end},
                                      {"full", full}, {"busy-opening", busy_opening}, {"busy-closing", busy_closing},
                                      {NULL, NULL}};

  limit_time();
  program = word[0];
  if (count == 3 && strcmp(word[1], "write-and-exit") == 0) {
    write_rounds(word[2]);
    return 0;
  }
  if (count == 3 && strcmp(word[1], "child-that-exits") == 0)
    return child(word[2]);
  if (count == 3 && strncmp(word[1], "parent-and-", 11) == 0)
    return both(word[2], strcmp(word[1], "parent-and-threads") == 0);
  for (size_t i = 0; count == 3 && i < sizeof(programs) / sizeof(*programs); ++i)
    if (strcmp(word[1], programs[i].name) == 0) {
      name = word[2];
      known = write_rounds(name);
      programs[i].run();
      return 0;
    }
  return run_test(tests, count, word);
}
