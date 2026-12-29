/* A signal comes at any place of any call, and its handler ends the program. All calls that had returned must be in the files,
 * and the one that was going on may be there in part. Or the handler uses files itself and returns. */
#include "common.h"

#include <signal.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>

enum { RUNS = 25 /* or as many as the variable RUNS says */, THREADS = 4, PART = 600001, MOST = 20 << 20, LONGEST = 1 << 20 };

static const char *program, *name;
static struct { unsigned int seed, returned[THREADS]; } *shared; /* survives the program */

struct call { enum { WRITE, APPEND, CUT, READ, REOPEN, SECOND } what; off_t at; size_t length; };

static unsigned int number(unsigned int seed, unsigned int i, unsigned int k) { /* the same in both processes */
  unsigned long x = ((unsigned long)seed << 32 | i) * 6364136223846793005UL + k * 1442695040888963407UL;

  x = (x ^ x >> 33) * 0xff51afd7ed558ccdUL;
  return (unsigned int)(x >> 34);
}

/* Call I of a program with one thread */
static struct call get_call(unsigned int seed, unsigned int i) {
  const unsigned int kind = number(seed, i, 0) % 100, any = number(seed, i, 1);
  struct call call = {WRITE, 0, 0};

  if (kind < 4) {
    call.what = kind < 2 ? REOPEN : SECOND;
  } else if (kind < 8) {
    call.what = CUT;
    call.at = any % (kind == 4 ? MOST - LONGEST : 3000000);
  } else {
    static const size_t lengths[] = {10, 64, 700, 4096, 4096, 8192, 65536, 300000, LONGEST};

    call.what = kind < 20 ? APPEND : kind < 30 ? READ : WRITE;
    call.length = lengths[number(seed, i, 2) % 9];
    if (kind % 2)
      call.length = 1 + call.length * (number(seed, i, 3) % 1000) / 1000;
    call.at = any % (kind == 30 ? MOST - LONGEST : 2000000);
    if (kind % 4 < 2)
      call.at &= ~(off_t)(BLOCK - 1);
  }
  return call;
}

static void contents(unsigned char *to, unsigned int i, size_t length) {
  for (size_t k = 0; k < length; ++k)
    to[k] = (unsigned char)(i * 37 + (k >> 3) * 11 + k);
}

static void end_now(int unused) {
  (void)unused;
  exit(0);
}
static void soon(void) {
  static const unsigned int most[] = {1000, 6000, 40000}; /* microseconds */
  struct itimerval when = {{0, 0}, {0, 0}};

  when.it_value.tv_usec = 100 + number(shared->seed, 0, 9) % most[shared->seed % 3];
  signal(SIGALRM, end_now);
  NEED(setitimer(ITIMER_REAL, &when, NULL) == 0);
}

static void one_thread(void) {
  static unsigned char text[LONGEST];
  int fd = new_file(name), end = open(name, O_WRONLY | O_APPEND | O_ATOMIC);

  NEED(end >= 0 && close(end) == 0); /* the file has a lock for itself again */
  soon();
  for (unsigned int i = 1;; ++i) {
    const struct call call = get_call(shared->seed, i);

    contents(text, i, call.length);
    switch (call.what) {
    case WRITE: put(fd, text, call.length, call.at); break;
    case APPEND:
      if (lseek(fd, 0, SEEK_END) + (off_t)call.length <= MOST)
        NEED(write(fd, text, call.length) == (ssize_t)call.length);
      break;
    case CUT: NEED(ftruncate(fd, call.at) == 0); break;
    case READ: NEED(pread(fd, text, call.length, call.at) >= 0); break;
    case REOPEN: NEED(close(fd) == 0); fd = again(name); break;
    case SECOND: NEED(close(again(name)) == 0); break;
    }
    shared->returned[0] = i;
  }
}

static off_t replay(unsigned char *file, off_t length, unsigned int seed, unsigned int i) {
  const struct call call = get_call(seed, i);
  const off_t at = call.what == APPEND ? length : call.at;

  if (call.what == CUT) {
    if (call.at < length)
      memset(file + call.at, 0, (size_t)(length - call.at));
    return call.at;
  }
  if (call.what != WRITE && call.what != APPEND)
    return length;
  if (at + (off_t)call.length > MOST) /* an append that would make it too long for this test */
    return length;
  contents(file + at, i, call.length);
  return at + (off_t)call.length > length ? at + (off_t)call.length : length;
}

/* How many bytes are neither what they were before the last call nor what they are after it */
static int look_at_one(void) {
  static unsigned char before[MOST], after[MOST], found[MOST];
  const int fd = open(name, O_RDONLY);
  off_t old = 0, new, length;
  int wrong = 0;

  NEED(fd >= 0);
  memset(before, 0, MOST);
  memset(found, 0, MOST);
  for (unsigned int i = 1; i <= shared->returned[0]; ++i)
    old = replay(before, old, shared->seed, i);
  memcpy(after, before, MOST);
  new = replay(after, old, shared->seed, shared->returned[0] + 1);
  length = lseek(fd, 0, SEEK_END);
  NEED(length <= MOST && pread(fd, found, MOST, 0) == length && close(fd) == 0);
  if (length != old && length != new)
    ++wrong;
  for (off_t k = 0; k < length; ++k)
    wrong += found[k] != before[k] && found[k] != after[k];
  if (wrong)
    printf("seed %u: %d wrong after %u calls, %ld bytes instead of %ld or %ld\n", shared->seed, wrong, shared->returned[0], (long)length, (long)old, (long)new);
  return wrong;
}

/* Every thread has a part of the file for itself. The parts begin and end inside blocks, and even inside lines. */
static struct call get_threads_call(unsigned int me, unsigned int i) {
  struct call call = get_call(shared->seed * THREADS + me, i);

  if (call.what == CUT || call.what == APPEND)
    call.what = WRITE;
  call.length %= PART / 3;
  call.at = me * PART + call.at % (PART - (off_t)call.length);
  return call;
}
static void *a_thread(void *argument) {
  const unsigned int me = (unsigned int)(long)argument;
  unsigned char *text = malloc(LONGEST);
  int fd = again(name);

  NEED(text != NULL);
  for (unsigned int i = 1;; ++i) {
    const struct call call = get_threads_call(me, i);

    contents(text, i, call.length);
    if (call.what == WRITE)
      put(fd, text, call.length, call.at);
    else if (call.what == READ)
      NEED(pread(fd, text, call.length, call.at) >= 0);
    else {
      NEED(close(fd) == 0);
      fd = again(name);
    }
    shared->returned[me] = i;
  }
  return NULL;
}
static void many_threads(void) {
  const int fd = new_file(name);
  sigset_t alarms;

  put(fd, "", 1, THREADS * PART - 1);
  soon();
  for (long i = 0; i < THREADS; ++i) {
    pthread_t id;

    NEED(pthread_create(&id, NULL, a_thread, (void *)i) == 0);
  }
  sigemptyset(&alarms);
  sigaddset(&alarms, SIGALRM);
  if (shared->seed % 5 != 0) /* else it may come to this thread, which is in no call */
    pthread_sigmask(SIG_BLOCK, &alarms, NULL);
  for (;;)
    pause();
}
static int look_at_many(void) {
  static unsigned char before[THREADS * PART], after[THREADS * PART], found[THREADS * PART + 1];
  const int fd = open(name, O_RDONLY);
  int wrong = 0;

  NEED(fd >= 0);
  memset(before, 0, sizeof(before));
  for (unsigned int me = 0; me < THREADS; ++me)
    for (unsigned int i = 1; i <= shared->returned[me]; ++i) {
      const struct call call = get_threads_call(me, i);

      if (call.what == WRITE)
        contents(before + call.at, i, call.length);
    }
  memcpy(after, before, sizeof(after));
  for (unsigned int me = 0; me < THREADS; ++me) {
    const struct call call = get_threads_call(me, shared->returned[me] + 1);

    if (call.what == WRITE)
      contents(after + call.at, shared->returned[me] + 1, call.length);
  }
  if (pread(fd, found, sizeof(found), 0) != sizeof(before))
    ++wrong;
  NEED(close(fd) == 0);
  for (size_t k = 0; k < sizeof(before); ++k)
    wrong += found[k] != before[k] && found[k] != after[k];
  if (wrong)
    printf("seed %u: %d wrong after %u, %u, %u and %u calls\n", shared->seed, wrong, shared->returned[0], shared->returned[1], shared->returned[2], shared->returned[3]);
  return wrong;
}

static void map_shared(const char *path) {
  char other[1000];
  int fd;

  name = path;
  snprintf(other, sizeof(other), "%s.shared", path);
  fd = open(other, O_RDWR | O_CREAT, 0600);
  NEED(fd >= 0 && ftruncate(fd, sizeof(*shared)) == 0);
  shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  NEED(shared != MAP_FAILED && close(fd) == 0);
}

static int run(const char *path, const char *what, int (*look)(void)) {
  const char *first = getenv("SEED"), *runs = getenv("RUNS");
  char other[1000];
  bool hangs = false;
  int wrong = 0;

  map_shared(path);
  for (int i = 0; i < (runs != NULL ? atoi(runs) : RUNS) && !hangs; ++i) {
    int status;
    pid_t pid;

    limit_time(); /* for each of them */
    memset(shared, 0, sizeof(*shared));
    shared->seed = (first != NULL ? (unsigned int)atoi(first) : 1) + (unsigned int)i;
    fflush(NULL);
    pid = fork();
    NEED(pid >= 0);
    if (pid == 0) {
      execl(program, program, what, path, (char *)NULL);
      _exit(99);
    }
    for (int k = 0; waitpid(pid, &status, WNOHANG) == 0; ++k) {
      usleep(2000);
      if (k == 5000) { /* 10 seconds, and it should be less than one */
        kill(pid, SIGKILL);
        hangs = true;
      }
    }
    if (status != 0) {
      printf("seed %u: the program ended with %x\n", shared->seed, status);
      ++wrong;
    } else {
      wrong += look() != 0;
    }
  }
  snprintf(other, sizeof(other), "%s.shared", path);
  unlink(other);
  return wrong;
}
static int one(const char *path) { return run(path, "one-thread", look_at_one); }
static int many(const char *path) { return run(path, "many-threads", look_at_many); }

/* The handler uses the file of the call that it has interrupted, by the same and by another descriptor: that works, or fails at
 * once. Its other file it can always use. */
enum { BLOCKS = 200 };
static int descriptors[3], refused, broken;
static unsigned int comes;
static void note(ssize_t result) {
  if (result < 0)
    ++*(errno == EDEADLK ? &refused : &broken);
}
static void use_files(int unused) {
  const int before = errno;
  struct stat status;
  char byte;

  (void)unused;
  ++comes;
  for (int i = 0; i < 2; ++i) {
    note(pwrite(descriptors[i], "h", 1, BLOCKS * BLOCK));
    note(pread(descriptors[i], &byte, 1, 0));
    note(lseek(descriptors[i], 0, SEEK_CUR));
    note(fstat(descriptors[i], &status));
  }
  if (pwrite(descriptors[2], &comes, sizeof(comes), 0) != sizeof(comes))
    ++broken;
  errno = before;
}
static void *send_signals(void *to) {
  while (__atomic_load_n(&comes, __ATOMIC_RELAXED) < 1000) {
    usleep(200);
    pthread_kill(*(pthread_t *)to, SIGUSR1);
  }
  return NULL;
}
static int uses_files(const char *path) {
  const pthread_t me = pthread_self();
  static unsigned int blocks[BLOCKS][BLOCK / 4], found[BLOCK / 4];
  char other[1000];
  unsigned int last = 0;
  pthread_t id;
  int wrong = 0;

  snprintf(other, sizeof(other), "%s.other", path);
  descriptors[0] = new_file(path);
  descriptors[1] = again(path);
  descriptors[2] = new_file(other);
  for (int round = 0; round < 3; ++round) { /* after that no call needs memory, for the handler may not wait for that */
    use_files(0);
    for (int i = 0; i < BLOCKS; ++i)
      put(descriptors[0], blocks[i], BLOCK, (off_t)i * BLOCK);
  }
  comes = 0;
  signal(SIGUSR1, use_files);
  NEED(pthread_create(&id, NULL, send_signals, (void *)&me) == 0);
  for (unsigned int k = 1; __atomic_load_n(&comes, __ATOMIC_RELAXED) < 1000; ++k) {
    const unsigned int i = k * 7 % BLOCKS;

    for (int n = 0; n < BLOCK / 4; ++n)
      blocks[i][n] = k;
    put(descriptors[0], blocks[i], BLOCK, (off_t)i * BLOCK);
    get(descriptors[0], found, BLOCK, (off_t)((i + 1) % BLOCKS) * BLOCK);
    wrong += memcmp(found, blocks[(i + 1) % BLOCKS], BLOCK) != 0;
  }
  NEED(pthread_join(id, NULL) == 0);
  for (int i = 0; i < BLOCKS; ++i) {
    get(descriptors[1], found, BLOCK, (off_t)i * BLOCK);
    wrong += memcmp(found, blocks[i], BLOCK) != 0;
  }
  get(descriptors[2], &last, sizeof(last), 0);
  for (int i = 0; i < 3; ++i)
    NEED(close(descriptors[i]) == 0);
  unlink(other);
  if (refused == 0 || broken != 0 || last != comes)
    printf("%d calls refused, %d failed in another way, the handler has come %u times and written %u\n", refused, broken, comes, last);
  return wrong + (refused == 0) + broken + (last != comes);
}

int main(int count, char **word) {
  static const struct test tests[] = {{"one", one}, {"many", many}, {"uses-files", uses_files}, {NULL, NULL}};

  program = word[0];
  if (count == 3 && strstr(word[1], "-thread") != NULL) {
    map_shared(word[2]);
    strcmp(word[1], "one-thread") == 0 ? one_thread() : many_threads();
  }
  return run_test(tests, count, word);
}
