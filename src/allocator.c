#include "allocator.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>

#include "config.h"
#include "debug.h"
#include "file.h"
#include "lock.h"
#include "mmio.h"
#include "radixlog.h"
#include "slist.h"
#include "bravo.h"

#define DIR_PATH "%s/.libnvmmio-%lu"

#define num_time 5
struct timeval tv_begin[num_time],tv_end[num_time];
long long call_number[num_time];
long long runtime_us[num_time];

extern unsigned long write_size;
extern struct fops_struct posix;
static char logdir_path[900];
static unsigned long libnvmmio_pid;
static struct { char *name; int number; } log_files[NR_LOG_SIZES + 3]; /* all that are in this directory */
static int nr_log_files = 0;

#ifdef Profile
size_t total_fence_num = 0;
size_t total_write_size = 0;
size_t total_flush_size = 0;
#endif

static flist_t *global_log_list[NR_LOG_SIZES] = {
    NULL,
};
static __thread flist_t *local_log_provider[NR_LOG_SIZES] = {
    NULL,
};
static __thread flist_t *local_log_collector[NR_LOG_SIZES] = {
    NULL,
};

static flist_t *global_idx_list = NULL;
static __thread flist_t *local_idx_provider = NULL;
static __thread flist_t *local_idx_collector = NULL;

static flist_t *global_mmio_list = NULL;
static __thread flist_t *local_mmio_provider = NULL;
static __thread flist_t *local_mmio_collector = NULL;

static flist_t *global_table_list = NULL;
static __thread flist_t *local_table_provider = NULL;
static __thread flist_t *local_table_collector = NULL;

static pthread_key_t local_lists; /* set in every thread that has lists of its own */

static pthread_rwlock_t releasing = PTHREAD_RWLOCK_INITIALIZER; /* shared by the threads that are in release_mmio */

flist_t *alloc_flist(unsigned long skip_unit) {
  flist_t *new_list;
  int s;
  new_list = (flist_t *)malloc(sizeof(flist_t));

  PRINT("alloc_flist");
  if (__glibc_unlikely(new_list == NULL)) {
    HANDLE_ERROR("malloc");
  }

  new_list->list_head.next = NULL;
  new_list->skip_head.next = NULL;
  new_list->list_cnt = 0;
  new_list->skip_cnt = 0;
  new_list->skip_unit = skip_unit;

  s = pthread_mutex_init(&new_list->mutex, NULL);
  if (__glibc_unlikely(s != 0)) {
    HANDLE_ERROR("pthread_mutex_init");
  }

  return new_list;
}

flist_t *alloc_local_flist(unsigned long skip_unit) {
  if (__glibc_unlikely(pthread_setspecific(local_lists, &local_lists) != 0)) {
    HANDLE_ERROR("pthread_setspecific");
  }
  return alloc_flist(skip_unit);
}

/* What is in a list of this thread goes to the global one, as one unit of it. */
static void give_back(flist_t **local, flist_t *global) {
  flist_t *list = *local;

  if (list == NULL)
    return;
  *local = NULL;
  if (!slist_empty(&list->list_head)) {
    struct slist_head *last = list->list_head.next;
    fnode_t *node;

    while (last->next != NULL)
      last = last->next;
    node = SLIST_ENTRY(last, fnode_t, list);
    MUTEX_LOCK(&global->mutex);
    last->next = global->list_head.next;
    global->list_head.next = list->list_head.next;
    slist_push(&node->skip, &global->skip_head);
    global->skip_cnt++;
    MUTEX_UNLOCK(&global->mutex);
  }
  pthread_mutex_destroy(&list->mutex);
  free(list);
}

/* Runs in a thread that ends. */
static void give_back_local_lists(void *unused) {
  (void)unused;
  for (int i = 0; i < NR_LOG_SIZES; i++) {
    give_back(&local_log_provider[i], global_log_list[i]);
    give_back(&local_log_collector[i], global_log_list[i]);
  }
  give_back(&local_idx_provider, global_idx_list);
  give_back(&local_idx_collector, global_idx_list);
  give_back(&local_mmio_provider, global_mmio_list);
  give_back(&local_mmio_collector, global_mmio_list);
  give_back(&local_table_provider, global_table_list);
  give_back(&local_table_collector, global_table_list);
}

inline fnode_t *get_fnode(void) {
  fnode_t *fnode;
  fnode = (fnode_t *)malloc(sizeof(*fnode));
  if (__glibc_unlikely(fnode == NULL)) {
    HANDLE_ERROR("malloc");
  }
  return fnode;
}

inline void put_fnode(fnode_t *fnode) { free(fnode); }

/*
 * Before calling put_global(), global->mutex lock must be acquired.
 */
void put_global(fnode_t *node, flist_t *global) {
  if (__glibc_unlikely(global->list_cnt % global->skip_unit == 0)) {
    slist_push(&node->skip, &global->skip_head);
    global->skip_cnt++;
  }
  slist_push(&node->list, &global->list_head);
  global->list_cnt++;
}

void fill_local_provider(flist_t *local_provider, flist_t *global) {
  fnode_t *node;

  MUTEX_LOCK(&global->mutex);

  if (__glibc_unlikely(slist_empty(&global->skip_head))) {
    MUTEX_UNLOCK(&global->mutex); /* or other threads wait for it with their files locked, and these are not written back */
    HANDLE_ERROR("global->skip_list is empty");
  }

  node = SLIST_ENTRY(global->skip_head.next, fnode_t, skip);
  slist_cut_splice(&global->list_head, &node->list, &local_provider->list_head);
  slist_pop(&global->skip_head);

  MUTEX_UNLOCK(&global->mutex);
}

void put_local_collector(fnode_t *node, flist_t *collector, flist_t *global) {
  if (__glibc_unlikely(collector->list_cnt % collector->skip_unit == 0)) {
    if (collector->skip_cnt >= MAX_SKIP_NODES) {
      fnode_t *skip_node;
      unsigned long count;

      MUTEX_LOCK(&global->mutex);

      skip_node = SLIST_ENTRY(collector->skip_head.next, fnode_t, skip);
      slist_cut_splice(&collector->list_head, &skip_node->list,
                       &global->list_head);
      slist_pop(&collector->skip_head);
      slist_push(&skip_node->skip, &global->skip_head);

      count = collector->skip_unit;
      collector->list_cnt -= count;
      global->list_cnt += count;
      collector->skip_cnt--;
      global->skip_cnt++;

      MUTEX_UNLOCK(&global->mutex);
    }
    slist_push(&node->skip, &collector->skip_head);
    collector->skip_cnt++;
  }
  slist_push(&node->list, &collector->list_head);
  collector->list_cnt++;
}

static int get_env(void) {
  char *pmem_path;
  size_t len;

  pmem_path = getenv("PMEM_PATH");
  if (pmem_path == NULL) {
    len = strlen(DEFAULT_PMEM_PATH) + 1;
    pmem_path = (char *)malloc(len);
    if (__glibc_unlikely(pmem_path == NULL)) {
      HANDLE_ERROR("malloc");
    }
    strcpy(pmem_path, DEFAULT_PMEM_PATH);
  }

  len = strlen(pmem_path);

  if (pmem_path[len - 1] == '/') {
    pmem_path[len - 1] = '\0';
  }

  libnvmmio_pid = getpid();

  if (snprintf(logdir_path, sizeof(logdir_path), DIR_PATH, pmem_path, libnvmmio_pid) >= (int)sizeof(logdir_path)) {
    HANDLE_ERROR("PMEM_PATH is too long");
  }
  PRINT("logdir_path=%s", logdir_path);
  return mkdir(logdir_path, 0700);
}

bool has_own_logs(void) { return getpid() == (pid_t)libnvmmio_pid; }

static void get_log_path(char path[1024], int i) {
  sprintf(path, "%s/%s-%d.log", logdir_path, log_files[i].name, log_files[i].number);
}

/* Without opendir, which needs memory and a descriptor: there may be none, or this may be the handler of a signal. */
void remove_logs(void) {
  char filename[1024];
  PRINT("write_size = %lu\n", write_size);
#ifdef Profile
  /*
  printf("Write: the callnumber = %lld the run time = %lld the average is %lf\n", call_number[0], runtime_us[0], 1.0*runtime_us[0]/call_number[0]);
  printf("MMIO_Write: the callnumber = %lld the run time = %lld the average is %lf\n", call_number[1], runtime_us[1], 1.0*runtime_us[1]/call_number[1]);
  printf("Write page: the callnumber = %lld the run time = %lld the average is %lf\n", call_number[2], runtime_us[2], 1.0*runtime_us[2]/call_number[2]);
  printf("Write pmem: the callnumber = %lld the run time = %lld the average is %lf\n", call_number[3], runtime_us[3], 1.0*runtime_us[3]/call_number[3]);
  */
  printf("total_write_size = %lld total_flush_size = %llu total_fence_number = %lld\n", total_write_size, total_flush_size, total_fence_num);
#endif

  for (int i = 0; i < nr_log_files; i++) {
    get_log_path(filename, i);
    unlink(filename);
  }
  if (__glibc_unlikely(rmdir(logdir_path) != 0 && errno != ENOENT)) {
    fprintf(stderr, "MGSP: the logs in %s could not be deleted: %s\n", logdir_path, strerror(errno));
  }
  PRINT("finished");
}

#ifndef MAP_SYNC /* in the headers since glibc 2.28 */
#define MAP_SHARED_VALIDATE 0x03
#define MAP_SYNC 0x80000
#endif

/*
 * Maps a file. With MAP_SYNC what has been flushed is still there after a power failure, also where the file system has
 * given the file new blocks. A file system without DAX refuses that. An ordinary mapping is enough to try MGSP there.
 */
static void *map_file(size_t len, int prot, int fd) {
  static bool said = false;
  void *addr = mmap(NULL, len, prot, MAP_SHARED_VALIDATE | MAP_SYNC | MAP_POPULATE, fd, 0);

  if (addr == MAP_FAILED && errno == EOPNOTSUPP) {
    if (!said)
      fprintf(stderr, "MGSP: no DAX here, files are not safe from a power failure\n");
    said = true;
    addr = mmap(NULL, len, prot, MAP_SHARED | MAP_POPULATE, fd, 0);
  }
  return addr;
}

static void *mmap_logfile(const char *path, size_t len) {
  void *addr;
  int fd, s;

  fd = posix.open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
  if (__glibc_unlikely(fd == -1)) {
    HANDLE_ERROR("open(%s)", path);
  }
  s = posix_fallocate(fd, 0, len);
  if (__glibc_unlikely(s != 0)) {
    HANDLE_ERROR("posix_fallocate, len=%lu, error = %d", len, s);
  }

  addr = map_file(len, PROT_READ | PROT_WRITE, fd);
  if (__glibc_unlikely(addr == MAP_FAILED)) {
    HANDLE_ERROR("mmap");
  }

  PRINT("file=%s, len=%s, addr=%p", path, get_readable_size(len), addr);
  return addr;
}

static void *alloc_pmem(char *name, int number, size_t size) {
  char filename[1024];
  log_files[nr_log_files].name = name;
  log_files[nr_log_files].number = number;
  get_log_path(filename, nr_log_files++);
  return mmap_logfile(filename, size);
}

static void create_global_list(void *addr, size_t size, unsigned long count,
                               flist_t *global, void (*init_obj)(void *obj)) {
  void *obj;
  unsigned long i;

  MUTEX_LOCK(&global->mutex);

  for (i = 0; i < count; i++) {
    obj = addr + (i * size);
    if (init_obj) {
      init_obj(obj);
    }
    PUSH_GLOBAL(obj, global);
  }

  PRINT("i = %lu count = %lu", i, count);
  MUTEX_UNLOCK(&global->mutex);
}

static void init_table(void *obj) { 
  log_table_t *entry;
  memset(obj, 0, sizeof(log_table_t)); 
  entry = (log_table_t *)obj;
  entry->rwlockp = (pthread_rwlock_t *)malloc(sizeof(pthread_rwlock_t));
  RWLOCK_INIT(entry->rwlockp);
}

static void create_global_table_list(void) {
  void *addr;
  size_t mem_size, table_size;
  unsigned long count;

  count = NR_ALLOC_TABLES - (NR_ALLOC_TABLES % NR_NODE_FILL);
  table_size = sizeof(log_table_t);
  PRINT("table size is %d\n", sizeof(log_table_t));
  mem_size = table_size * count;

  //addr = (void *)malloc(mem_size);
  addr = alloc_pmem("tables", 0, mem_size);
  if (__glibc_unlikely(addr == NULL)) {
    HANDLE_ERROR("malloc");
  }
  PRINT("pre-allocated memory: %s", get_readable_size(mem_size));

  global_table_list = alloc_flist(NR_NODE_FILL);
  create_global_list(addr, table_size, count, global_table_list, init_table);

  PRINT("the number of nodes: %lu, log_table_t size: %lu", count, table_size);
}

static void create_global_log_list(void) {
  void *addr;
  size_t log_size, file_size;
  int count;
  int i;

  for (i = 0; i < NR_LOG_SIZES; i++) {
    log_size = 1UL << LOG_SHIFT(i);
    count = LOG_FILE_SIZE >> LOG_SHIFT(i);
    count = count - (count % NR_NODE_FILL);
    file_size = log_size * count;
    if (i == LOG_4K || i == LARGER_SIZE) {
      addr = alloc_pmem("logs", i, file_size);
      global_log_list[i] = alloc_flist(NR_NODE_FILL);
      create_global_list(addr, log_size, count, global_log_list[i], NULL);

      PRINT("the number of nodes: %d, log size: %lu", count, log_size);
    }
  }
}

static void init_idx(void *obj) {
  idx_entry_t *entry;
  memset(obj, 0, sizeof(idx_entry_t)); 
  entry = (idx_entry_t *)obj;
  entry->rwlockp = (pthread_rwlock_t *)malloc(sizeof(pthread_rwlock_t));
  RWLOCK_INIT(entry->rwlockp);
  entry->united = 0;
  entry->dst = NULL;
  entry->log = NULL;
}

static void create_global_idx_list(void) {
  void *addr;
  size_t size;
  unsigned long count;
  int i;

  count = LOG_FILE_SIZE >> PAGE_SHIFT;
  for (i = 1; i < NR_LOG_SIZES; i++) {
    count += count / 2;
  }

  size = count * sizeof(idx_entry_t);
  PRINT("index size is %d\n", sizeof(idx_entry_t));
  addr = alloc_pmem("index", 0, size);

  global_idx_list = alloc_flist(NR_NODE_FILL);
  create_global_list(addr, sizeof(idx_entry_t), count, global_idx_list,
                     init_idx);

  PRINT("the number of nodes: %lu, idx_entry_t size: %lu", count,
        sizeof(idx_entry_t));
}

static void init_mmio(void *obj) {
  mmio_t *mmio;

  mmio = (mmio_t *)obj;
  bravo_rwlock_init(&mmio->rwlock);
  
  mmio->start = NULL;
  mmio->end = NULL;
  mmio->ino = 0;
  mmio->old_end = 0;
  mmio->writer = -1;
  mmio->policy_g = DEFAULT_RW_POLICY;
  mmio->policy_l = DEFAULT_LOCK_POLICY;
  mmio->radixlog.lgd = NULL;
  mmio->radixlog.skip = NULL;
  mmio->read = 0;
  mmio->write = 0;
  mmio->read_size = 0;
  mmio->write_size = 0;
  mmio->fsize = 0;
}

static void create_global_mmio_list(void) {
  void *addr;
  size_t mem_size, mmio_size;
  unsigned long count;

  mmio_size = sizeof(mmio_t);
  PRINT("mmio size is %d\n", sizeof(mmio_t));
  count = NR_MMIOS - (NR_MMIOS % NR_MMIO_FILL);
  mem_size = mmio_size * count;
  addr = alloc_pmem("mmio", 0, mem_size);

  global_mmio_list = alloc_flist(NR_MMIO_FILL);
  create_global_list(addr, mmio_size, count, global_mmio_list, init_mmio);

  PRINT("the number of nodes: %lu, log size: %lu", count, mmio_size);
}

static inline int get_prot(int flags) {
  int prot;
  /*
   * O_RDONLY  0x0000 : open for reading only
   * O_WRONLY  0x0001 : open for writing only
   * O_RDWR    0x0002 : open for reading and writing
   * O_ACCMODE 0x0003 : mask for above modes
   */
  switch (flags & O_ACCMODE) {
    case O_RDONLY:
      prot = PROT_READ;
      break;
    case O_WRONLY:
      prot = PROT_WRITE;
      break;
    case O_RDWR:
      prot = PROT_READ | PROT_WRITE;
      break;
    default:
      HANDLE_ERROR("flags is wrong.");
  }
  return prot;
}

/* A descriptor of our own, if FD may write to the file: the last one that the program closes may be for reading only. */
static int own_descriptor(int fd) {
  int own;

  if ((fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDWR)
    return -1;
  own = fcntl(fd, F_DUPFD_CLOEXEC, MAX_FD); /* where the program does not expect one, and which cannot be for MGSP */
  return own >= 0 ? own : fcntl(fd, F_DUPFD_CLOEXEC, 3);
}

/* The descriptor that may write to the file of MMIO, or FD if there is none, or if the program has closed it. */
int descriptor_for_writing(mmio_t *mmio, int fd) {
  struct stat statbuf;

  if (mmio->writer >= 0 && kernel_fstat(mmio->writer, &statbuf) == 0 && statbuf.st_ino == mmio->ino && statbuf.st_dev == mmio->dev &&
      (fcntl(mmio->writer, F_GETFL) & O_ACCMODE) == O_RDWR)
    return mmio->writer;
  return fd;
}

/*
 * Another descriptor of the file has been opened. If it is the first that may write, the mapping must be made for that too.
 * 0 or an error.
 */
int allow_writing(mmio_t *mmio, int fd) {
  void *addr;
  int s = 0;

  if (mmio->writer >= 0 || (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDWR)
    return 0;
  bravo_write_lock(&mmio->rwlock);
  addr = map_file(mmio->mmap_size, PROT_READ | PROT_WRITE, fd);
  if (__glibc_likely(addr != MAP_FAILED)) {
    munmap(mmio->start, mmio->mmap_size);
    mmio->start = addr;
    mmio->end = addr + mmio->mmap_size;
    mmio->writer = own_descriptor(fd); /* there may be none left, but the mapping is right now */
  } else {
    s = errno;
  }
  bravo_write_unlock(&mmio->rwlock);
  return s;
}

/* How long a file can become: up to the limit of the process, and as far as the tables go */
unsigned long get_max_length(void) {
  struct rlimit limit;

  if (getrlimit(RLIMIT_FSIZE, &limit) == 0 && limit.rlim_cur < TABLE_SIZE[LGD])
    return limit.rlim_cur;
  return TABLE_SIZE[LGD];
}

/* The MMIO for a file that has been opened, or NULL with the error in errno */
mmio_t *get_new_mmio(int fd, unsigned long ino, unsigned long fsize) {
  mmio_t *mmio = NULL;
  void *addr = MAP_FAILED;
  unsigned long len = fsize;
  int s = 0, prot;

  if (fsize == 0) {
    len = get_max_length();
    if (len > DEFAULT_MMAP_SIZE)
      len = DEFAULT_MMAP_SIZE;
    s = len > 0 ? posix_fallocate(fd, 0, len) : EFBIG;
  }
  prot = get_prot(fcntl(fd, F_GETFL)); /* not what the program has asked for */
  PRINT("prot = %d", prot);
  if (s == 0) {
    addr = map_file(len, prot, fd);
    if (addr == MAP_FAILED)
      s = errno;
  }
  PRINT("addr = %p len = %d",addr,len);
  if (__glibc_unlikely(s != 0)) {
    if (fsize == 0 && posix.ftruncate(fd, 0) != 0)
      PRINT("ftruncate");
    errno = s;
    return NULL;
  }
  POP_PROVIDER(mmio, mmio_t, local_mmio_provider, global_mmio_list);
  init_radixlog(&mmio->radixlog, len);
  mmio->start = addr;
  mmio->end = addr + len;
  mmio->mmap_size = len;
  mmio->fsize = fsize;
  mmio->ino = ino;
  mmio->writer = own_descriptor(fd);
  mmio->bitmaplog.log = alloc_log_data(LOG_4K);
  Log* blog = (Log*)mmio->bitmaplog.log;
  for (int i = 0; i < BMAP_SIZE; i++)
    blog[i].len = 0;
  return mmio;
}

/* Gives back a table with all that is below it, also the logs that no bit points to and the blocks behind the end of the file. */
static void free_tables(log_table_t *table) {
  for (unsigned long i = 0; i < PTRS_PER_TABLE; i++) {
    if (table->entries[i] == NULL)
      continue;
    if (table->type > TABLE)
      free_tables(table->entries[i]);
    else
      free_idx_entry(table->entries[i], LOG_4K); /* with its log */
  }
  if (table->log != NULL)
    free_log_data(table->log, LARGER_SIZE);
  free_log_table(table);
}

/*
 * What is in the logs goes to the file, and the file gets its length. FD is one of its descriptors. After that INO is 0: the
 * file does not need this MMIO any more.
 */
void write_back_mmio(mmio_t *mmio, int fd) {
  struct stat statbuf;

  _checkpoint_mmio(mmio);
  /* A file that has its length already stays as it is, also its time. */
  fd = descriptor_for_writing(mmio, fd);
  if (kernel_fstat(fd, &statbuf) == 0 && statbuf.st_size != mmio->fsize && (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY) {
    if (__glibc_unlikely(posix.ftruncate(fd, mmio->fsize) != 0))
      fprintf(stderr, "MGSP: a file could not be cut to %ld bytes: %s\n", (long)mmio->fsize, strerror(errno));
    PRINT("resized the file size: %lu -> %lu", mmio->end - mmio->start,
          mmio->fsize);
  }
  mmio->ino = 0;
}

/* Waits until no thread is in release_mmio, and none comes in any more. */
void stop_releasing(void) {
  for (int i = 0; i < 20000 && !RWLOCK_WRITE_TRYLOCK(&releasing); i++)
    usleep(1000);
}

void release_mmio(mmio_t *mmio, int fd) {
  int s, writer;

  RWLOCK_READ_LOCK(&releasing);
  writer = descriptor_for_writing(mmio, -1);
  if (__glibc_likely(mmio->ino != 0)) /* or the program is ending, and finish_files has done it */
    write_back_mmio(mmio, fd);
  s = munmap(mmio->start, mmio->end - mmio->start);
  if (__glibc_unlikely(s != 0)) {
    HANDLE_ERROR("munmap");
  }
  PRINT("unmapped memory-mapped file");
  if (writer >= 0)
    posix.close(writer);
  bravo_rwlock_destroy(&mmio->rwlock);
  free_log_data(mmio->bitmaplog.log,LOG_4K); 
  free_tables(mmio->radixlog.lgd);
  init_mmio(mmio);
  PRINT("initial the mmio");
  PUSH_COLLECTOR(mmio, local_mmio_collector, global_mmio_list);
  give_back(&local_mmio_collector, global_mmio_list); /* there are 1024 of them, and any number of threads */
  RWLOCK_UNLOCK(&releasing);
}

log_table_t *alloc_log_table(table_type_t type) {
  log_table_t *table;

  POP_PROVIDER(table, log_table_t, local_table_provider, global_table_list);
  table->type = type;
  PRINT("alloc table type: %lu table = %p", (unsigned long)type, table);
  return table;
}

void free_log_table(log_table_t *table) {
  memset(table, 0, sizeof(log_table_t)); 
  PUSH_COLLECTOR(table, local_table_collector, global_table_list);
}

void *alloc_log_data(log_size_t log_size) {
  void *data;
  POP_PROVIDER(data, void *, local_log_provider[log_size],
               global_log_list[log_size]);
  return data;
}

void free_log_data(void *data, log_size_t log_size) {
  PUSH_COLLECTOR(data, local_log_collector[log_size],
                 global_log_list[log_size]);
}

idx_entry_t *alloc_idx_entry(log_size_t log_size) {
  idx_entry_t *entry;
  POP_PROVIDER(entry, idx_entry_t, local_idx_provider, global_idx_list);
  entry->log = alloc_log_data(log_size);
  entry->list.next = NULL;
  RWLOCK_INIT(entry->rwlockp);

  return entry;
}

void free_idx_entry(idx_entry_t *entry, log_size_t log_size) {
  free_log_data(entry->log, log_size);
  entry->log = NULL;
  entry->united = 0;
  entry->dst = NULL;
  RWLOCK_DESTROY(entry->rwlockp);
  PUSH_COLLECTOR(entry, local_idx_collector, global_idx_list);
}

/* In a child, by the thread that has called fork: what is in its lists belongs to the parent, and no other thread goes on. */
void forget_lists(void) {
  memset(local_log_provider, 0, sizeof(local_log_provider));
  memset(local_log_collector, 0, sizeof(local_log_collector));
  local_idx_provider = local_idx_collector = NULL;
  local_mmio_provider = local_mmio_collector = NULL;
  local_table_provider = local_table_collector = NULL;
  releasing = (pthread_rwlock_t)PTHREAD_RWLOCK_INITIALIZER;
}

/* At the beginning, and again in a child of the process */
void init_allocator(void) {
  static bool has_key = false;

  get_env();
  nr_log_files = 0;

  if (__glibc_unlikely(!has_key && pthread_key_create(&local_lists, give_back_local_lists) != 0)) {
    HANDLE_ERROR("pthread_key_create");
  }
  has_key = true;

  for (int i = 0; i < num_time; i++) {
    call_number[i] = 0;
    runtime_us[i] = 0;
  }
  create_global_idx_list();
  create_global_log_list();
  create_global_mmio_list();
  create_global_table_list();
}
