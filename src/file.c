#define _GNU_SOURCE

#include "file.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/time.h>
#include <math.h>
#include "allocator.h"
#include "debug.h"
#include "file_hash.h"
#include "libnvmmio.h"
#include "lock.h"

extern struct timeval tv_begin[],tv_end[];
extern long long call_number[];
extern long long runtime_us[];

struct fops_struct posix;
file_t *fd_table[MAX_FD] = {
    0,
};

volatile bool initialized = false;
static bool is_child = false; /* made by fork, and has not opened a file for MGSP yet */
static pthread_mutex_t first_open = PTHREAD_MUTEX_INITIALIZER; /* in a child */

/* Runs in a child after fork. It has the descriptors, but the files and their logs are its parent's: here they belong to the kernel. */
static void forget_parent(void) {
  memset(fd_table, 0, sizeof(fd_table));
  /* There is only this thread now, and what others were just doing in the parent does not go on here. */
  first_open = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
  forget_lists();
  forget_tables();
  is_child = true;
}

/* A child that opens a file needs logs of its own, for it has a copy of the lists and would take the same logs as its parent. */
static void begin_again(void) {
  MUTEX_LOCK(&first_open);
  if (is_child) {
    init_allocator();
    init_file_hash();
    is_child = false;
  }
  MUTEX_UNLOCK(&first_open);
}

/* 0, or the error with which open has to fail */
static int libnvmmio_open(int fd, int flags, int mode) {
  struct stat statbuf;
  file_t *file;
  mmio_t *mmio;
  unsigned long ino;
  int s;
  if (__glibc_unlikely(is_child))
    begin_again();

  s = kernel_fstat(fd, &statbuf);
  if (__glibc_unlikely(s != 0)) {
    HANDLE_ERROR("fstat");
  }

  if (__glibc_unlikely((unsigned long)statbuf.st_size > TABLE_SIZE[LGD]))
    return EFBIG; /* the tables have no room for more */
  if (__glibc_unlikely(statbuf.st_size == 0 && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY))
    return 0; /* there is nothing to map, and nobody can write: the kernel says that it is empty */

  ino = statbuf.st_ino;
  mmio = get_mmio_hash(fd, statbuf.st_dev, ino, flags & O_TRUNC);
  if (__glibc_unlikely(mmio == NULL))
    return errno;
  PRINT("fd = %d mmio->fsize = %d",fd, mmio->fsize);
  file = (file_t *)malloc(sizeof(file_t));
  if (__glibc_unlikely(file == NULL)) {
    HANDLE_ERROR("malloc");
  }

  file->flags = flags;
  file->mode = mode;
  file->mmio = mmio;
  file->ino = ino;
  file->pos = 0;
  file->tid = (unsigned long)gettid();
  pthread_mutex_init(&file->mutex, NULL);

  PRINT("fd = %d",fd);
  fd_table[fd] = file;
  return 0;
}

void init_fops(void) {
  posix.open = dlsym(RTLD_NEXT, "open");
  if (__glibc_unlikely(posix.open == NULL)) {
    HANDLE_ERROR("dlsym(open)");
  }

  posix.open64 = dlsym(RTLD_NEXT, "open64");
  if (__glibc_unlikely(posix.open64 == NULL)) {
    HANDLE_ERROR("dlsym(open64)");
  }

  posix.read = dlsym(RTLD_NEXT, "read");
  if (__glibc_unlikely(posix.read == NULL)) {
    HANDLE_ERROR("dlsym(read)");
  }

  posix.write = dlsym(RTLD_NEXT, "write");
  if (__glibc_unlikely(posix.write == NULL)) {
    HANDLE_ERROR("dlsym(write)");
  }

  posix.pread = dlsym(RTLD_NEXT, "pread");
  if (__glibc_unlikely(posix.pread == NULL)) {
    HANDLE_ERROR("dlsym(pread)");
  }

  posix.pwrite = dlsym(RTLD_NEXT, "pwrite");
  if (__glibc_unlikely(posix.pwrite == NULL)) {
    HANDLE_ERROR("dlsym(pwrite)");
  }

  posix.pread64 = dlsym(RTLD_NEXT, "pread64");
  if (__glibc_unlikely(posix.pread64 == NULL)) {
    HANDLE_ERROR("dlsym(pread64)");
  }

  posix.pwrite64 = dlsym(RTLD_NEXT, "pwrite64");
  if (__glibc_unlikely(posix.pwrite64 == NULL)) {
    HANDLE_ERROR("dlsym(pwrite64)");
  }

  posix.fsync = dlsym(RTLD_NEXT, "fsync");
  if (__glibc_unlikely(posix.fsync == NULL)) {
    HANDLE_ERROR("dlsym(fsync)");
  }

  posix.fdatasync = dlsym(RTLD_NEXT, "fdatasync");
  if (__glibc_unlikely(posix.fdatasync == NULL)) {
    HANDLE_ERROR("dlsym(fdatasync)");
  }

  posix.lseek = dlsym(RTLD_NEXT, "lseek");
  if (__glibc_unlikely(posix.lseek == NULL)) {
    HANDLE_ERROR("dlsym(lseek)");
  }

  posix.truncate = dlsym(RTLD_NEXT, "truncate");
  if (__glibc_unlikely(posix.truncate == NULL)) {
    HANDLE_ERROR("dlsym(truncate)");
  }

  posix.ftruncate = dlsym(RTLD_NEXT, "ftruncate");
  if (__glibc_unlikely(posix.ftruncate == NULL)) {
    HANDLE_ERROR("dlsym(ftruncate)");
  }

  posix.ftruncate64 = dlsym(RTLD_NEXT, "ftruncate64");
  if (__glibc_unlikely(posix.ftruncate64 == NULL)) {
    HANDLE_ERROR("dlsym(ftruncate64)");
  }

  posix.close = dlsym(RTLD_NEXT, "close");
  if (__glibc_unlikely(posix.close == NULL)) {
    HANDLE_ERROR("dlsym(close)");
  }
}

/* The file of MGSP that has this descriptor, or NULL: also for numbers that are none or for which there is no room here */
static inline file_t *get_file(int fd) { return (unsigned int)fd < MAX_FD ? fd_table[fd] : NULL; }

/*
 * Opens a file for MGSP and returns the descriptor or -1. All descriptors of a file share one mapping, so the file is opened
 * for reading and writing whatever the program wants, which is checked at every call. A file that nobody may write to is
 * opened for reading. O_TRUNC is left to get_mmio_hash: the file may be open and mapped.
 */
static int take_over(int (*open_)(const char *pathname, int flags, ...), const char *pathname, int flags, int mode) {
  struct stat statbuf;
  int error, fd;

  fd = open_(pathname, (flags & ~(O_ACCMODE | O_TRUNC)) | O_RDWR, mode);
  if (fd < 0 && (flags & O_ACCMODE) == O_RDONLY && (errno == EACCES || errno == EPERM || errno == EROFS || errno == ETXTBSY || errno == EISDIR))
    fd = open_(pathname, flags, mode);
  if (fd < 0)
    return -1;
  if (__glibc_unlikely(kernel_fstat(fd, &statbuf) == 0 && !S_ISREG(statbuf.st_mode))) {
    /* A device, a pipe or a directory is the kernel's, opened just as the program wants it. */
    posix.close(fd);
    return open_(pathname, flags, mode);
  }
  error = fd < MAX_FD ? libnvmmio_open(fd, flags, mode) : EMFILE;
  if (error != 0) {
    posix.close(fd);
    errno = error;
    return -1;
  }
  return fd;
}

static inline bool may_read(const file_t *file) {
  if (__glibc_likely((file->flags & O_ACCMODE) != O_WRONLY))
    return true;
  errno = EBADF;
  return false;
}

static inline bool may_write(const file_t *file) {
  if (__glibc_likely((file->flags & O_ACCMODE) != O_RDONLY))
    return true;
  errno = EBADF;
  return false;
}

/* Is there a third argument, the mode of a new file? */
static inline bool has_mode(int flags) { return flags & O_CREAT || (flags & O_TMPFILE) == O_TMPFILE; }

int open(const char *pathname, int flags, ...) {
  int fd, mode = 0;
  if (has_mode(flags)) {
    va_list arg;
    va_start(arg, flags);
    mode = va_arg(arg, int);
    va_end(arg);
  }

  if (__glibc_unlikely(posix.open == NULL)) {
    posix.open = dlsym(RTLD_NEXT, "open");
    if (__glibc_unlikely(posix.open == NULL)) {
      HANDLE_ERROR("dlsym(open)");
    }
  }


  if (flags & O_ATOMIC)
    fd = take_over(posix.open, pathname, flags, mode);
  else
    fd = posix.open(pathname, flags, mode);
  PRINT("open pathname=%s, flags=%d, fd=%d tid = %d atomic = %d", pathname, flags, fd, gettid(), flags & O_ATOMIC);
  return fd;
}

int open64(const char *pathname, int flags, ...) {
  int fd, mode = 0;
  if (has_mode(flags)) {
    va_list arg;
    va_start(arg, flags);
    mode = va_arg(arg, int);
    va_end(arg);
  }

  if (__glibc_unlikely(posix.open64 == NULL)) {
    posix.open64 = dlsym(RTLD_NEXT, "open64");
    if (__glibc_unlikely(posix.open64 == NULL)) {
      HANDLE_ERROR("dlsym(open64)");
    }
  }
  if (flags & O_ATOMIC)
    fd = take_over(posix.open64, pathname, flags, mode);
  else
    fd = posix.open64(pathname, flags, mode);
  PRINT("open64 pathname=%s, flags=%d, fd=%d tid = %d atomic = %d", pathname, flags, fd, gettid(), flags & O_ATOMIC);
  return fd;
}

ssize_t read(int fd, void *buf, size_t len) {
  file_t *file;
  ssize_t ret;
  file = get_file(fd);

  if (__glibc_likely(file != NULL)) {
    if (!may_read(file))
      return -1;
    MUTEX_LOCK(&file->mutex);
    PRINT("read fd=%d, pos = %lu, len=%lu\n", fd, file->pos,len);
    ret = mmio_read_mgl(file->mmio, fd, file->pos, buf, len);
    file->pos += ret;
    PRINT("read end fd=%d, pos = %lu, len=%lu\n", fd, file->pos,len);
    MUTEX_UNLOCK(&file->mutex);

    return ret;
  }

  if (__glibc_unlikely(posix.read == NULL)) {
    posix.read = dlsym(RTLD_NEXT, "read");
    if (__glibc_unlikely(posix.read == NULL)) {
      HANDLE_ERROR("dlsym(read)");
    }
  }

  return posix.read(fd, buf, len);
}

/* Writes at *POS, or at the end of a file that is open with O_APPEND, and says in *POS where the write has begun. */
static inline ssize_t write_at(file_t *file, int fd, const void *buf, size_t len, off_t *pos) {
  if (__glibc_unlikely(file->flags & O_APPEND))
    return mmio_append(file->mmio, fd, pos, buf, len, file->tid);
  return mmio_write_mgl(file->mmio, fd, *pos, buf, len, file->tid);
}

ssize_t write(int fd, const void *buf, size_t len) {
  //call_number[0]++;
  //gettimeofday(&tv_begin[0], NULL);
  file_t *file;
  ssize_t ret;
  file = get_file(fd);
  if (__glibc_likely(file != NULL)) {
    if (!may_write(file))
      return -1;
    MUTEX_LOCK(&file->mutex);    
    PRINT("write fd=%d, pos = %u len=%lu tid = %d\n", fd, file->pos,len,fd_table[fd]->tid);
    ret = write_at(file, fd, buf, len, &file->pos);
    //gettimeofday(&tv_end[1], NULL);
    //runtime_us[1]+=((tv_end[1].tv_sec - tv_begin[1].tv_sec) * 1000000 + tv_end[1].tv_usec - tv_begin[1].tv_usec);
    if (ret > 0)
      file->pos += ret;
    MUTEX_UNLOCK(&file->mutex);    
    //gettimeofday(&tv_end[0], NULL);
    //runtime_us[0]+=((tv_end[0].tv_sec - tv_begin[0].tv_sec) * 1000000 + tv_end[0].tv_usec - tv_begin[0].tv_usec);
    PRINT("endwrite fd = %d tid = %d\n", fd, fd_table[fd]->tid);
    return ret;
  }

  if (__glibc_unlikely(posix.write == NULL)) {
    posix.write = dlsym(RTLD_NEXT, "write");
    if (__glibc_unlikely(posix.write == NULL)) {
      HANDLE_ERROR("dlsym(write)");
    }
  }

  return posix.write(fd, buf, len);
}

ssize_t pread64(int fd, void *buf, size_t count, off_t pos) {
  PRINT("pread64 fd=%d, pos = %lu, len=%lu\n", fd, pos,count);
  PRINT("call");

  file_t *file;
  ssize_t ret;
  file = get_file(fd);

  if (__glibc_likely(file != NULL)) {
    if (__glibc_unlikely(pos < 0)) {
      errno = EINVAL;
      return -1;
    }
    if (!may_read(file))
      return -1;
    MUTEX_LOCK(&file->mutex);
    PRINT("pread64 fd=%d, pos = %lu, len=%lu\n", fd, pos,count);
    ret = mmio_read_mgl(file->mmio, fd, pos, buf, count);
    MUTEX_UNLOCK(&file->mutex);

    return ret;
  }

  if (__glibc_unlikely(posix.pread64 == NULL)) {
    posix.pread64 = dlsym(RTLD_NEXT, "pread64");
    if (__glibc_unlikely(posix.pread64 == NULL)) {
      HANDLE_ERROR("dlsym(pread)");
    }
  }

  return posix.pread64(fd, buf, count, pos);
}

ssize_t pwrite64(int fd, const void *buf, size_t count, off_t pos) {
  PRINT("pwrite64 fd=%d, pos = %u len=%lu\n", fd, pos,count);
  PRINT("call");

  file_t *file;
  ssize_t ret;

  file = get_file(fd);

  if (__glibc_likely(file != NULL)) {
    if (__glibc_unlikely(pos < 0)) {
      errno = EINVAL;
      return -1;
    }
    if (!may_write(file))
      return -1;
    PRINT("pwrite64 fd=%d, pos = %u len=%lu\n", fd, pos,count);
    MUTEX_LOCK(&file->mutex);    
    ret = write_at(file, fd, buf, count, &pos);
    MUTEX_UNLOCK(&file->mutex);    
    PRINT("end pwrite64 fd = %d tid = %d\n", fd, fd_table[fd]->tid);
    return ret;
  }

  if (__glibc_unlikely(posix.pwrite64 == NULL)) {
    posix.pwrite64 = dlsym(RTLD_NEXT, "pwrite64");
    if (__glibc_unlikely(posix.pwrite64 == NULL)) {
      HANDLE_ERROR("dlsym(pwrite64)");
    }
  }
  return posix.pwrite64(fd, buf, count, pos);
}

ssize_t pread(int fd, void *buf, size_t count, off_t pos) {
  PRINT("pread fd=%d, pos = %u len=%lu\n", fd, pos,count);
  PRINT("call");

  file_t *file;
  ssize_t ret;
  file = get_file(fd);

  if (__glibc_likely(file != NULL)) {
    if (__glibc_unlikely(pos < 0)) {
      errno = EINVAL;
      return -1;
    }
    if (!may_read(file))
      return -1;
    MUTEX_LOCK(&file->mutex);
    ret = mmio_read_mgl(file->mmio, fd, pos, buf, count);
    MUTEX_UNLOCK(&file->mutex);

    return ret;
  }

  if (__glibc_unlikely(posix.pread == NULL)) {
    posix.pread = dlsym(RTLD_NEXT, "pread");
    if (__glibc_unlikely(posix.pread == NULL)) {
      HANDLE_ERROR("dlsym(pread)");
    }
  }

  return posix.pread(fd, buf, count, pos);
}

ssize_t pwrite(int fd, const void *buf, size_t count, off_t pos) {
  PRINT("pwrite fd=%d, pos = %u len=%lu\n", fd, pos,count);
  PRINT("call");

  file_t *file;
  ssize_t ret;

  file = get_file(fd);

  if (__glibc_likely(file != NULL)) {
    if (__glibc_unlikely(pos < 0)) {
      errno = EINVAL;
      return -1;
    }
    if (!may_write(file))
      return -1;
    MUTEX_LOCK(&file->mutex);    
    ret = write_at(file, fd, buf, count, &pos);
    MUTEX_UNLOCK(&file->mutex);    
    return ret;
  }

  if (__glibc_unlikely(posix.pwrite == NULL)) {
    posix.pwrite = dlsym(RTLD_NEXT, "pwrite");
    if (__glibc_unlikely(posix.pwrite == NULL)) {
      HANDLE_ERROR("dlsym(pwrite)");
    }
  }
  return posix.pwrite(fd, buf, count, pos);
}

/*
 * What a program calls instead that has been compiled with _FORTIFY_SOURCE, as most of a distribution are. The size of the
 * buffer comes with the call, and one that would write behind its end ends the program.
 */
extern void __chk_fail(void) __attribute__((noreturn));

ssize_t __read_chk(int fd, void *buf, size_t len, size_t size) {
  if (len > size)
    __chk_fail();
  return read(fd, buf, len);
}

ssize_t __pread_chk(int fd, void *buf, size_t count, off_t pos, size_t size) {
  if (count > size)
    __chk_fail();
  return pread(fd, buf, count, pos);
}

ssize_t __pread64_chk(int fd, void *buf, size_t count, off64_t pos, size_t size) {
  if (count > size)
    __chk_fail();
  return pread64(fd, buf, count, pos);
}

int __open_2(const char *pathname, int flags) {
  if (has_mode(flags)) /* it is missing */
    __chk_fail();
  return open(pathname, flags);
}

int __open64_2(const char *pathname, int flags) {
  if (has_mode(flags))
    __chk_fail();
  return open64(pathname, flags);
}

int fsync(int fd) {
  file_t *file;

  PRINT("fsync fd=%d", fd);
  file = get_file(fd);
  if (file != NULL) {
    PRINT("fsync fd=%d", fd);
    return 0;
  }

  if (__glibc_unlikely(posix.fsync == NULL)) {
    posix.fsync = dlsym(RTLD_NEXT, "fsync");
    if (__glibc_unlikely(posix.fsync == NULL)) {
      HANDLE_ERROR("dlsym(fsync)");
    }
  }

  return posix.fsync(fd);
}

int fdatasync(int fd){
  file_t *file;

  file = get_file(fd);
  if (file != NULL) {
    PRINT("fdatasync fd=%d\n", fd);
    PRINT("mmio = %p mmio->start = %p mmio->ino = %d", file->mmio, file->mmio->start, file->mmio->ino);
    PRINT("file=%p file_size = %d", file, file->mmio->fsize);
    return 0;
  }

  if (__glibc_unlikely(posix.fdatasync == NULL)) {
    posix.fdatasync = dlsym(RTLD_NEXT, "fdatasync");
    if (__glibc_unlikely(posix.fdatasync == NULL)) {
      HANDLE_ERROR("dlsym(fsync)");
    }
  }

  return posix.fdatasync(fd);
}

off_t lseek(int fd, off_t offset, int whence) {
  file_t *file;
  off_t ret;
  off_t fsize;

  PRINT("lseek fd=%d, offset=%ld, whence=%d", fd, offset, whence);

  file = get_file(fd);
  if (file != NULL) {
    PRINT("mmio = %p mmio->start = %p mmio->ino = %d", file->mmio, file->mmio->start, file->mmio->ino);
    MUTEX_LOCK(&file->mutex);
    fsize = file->mmio->fsize;

    /* A position behind the end is right: a write there makes the file longer. */
    switch (whence) {
      case SEEK_SET:
        ret = offset;
        break;
      case SEEK_CUR:
        ret = file->pos + offset;
        break;
      case SEEK_END:
        ret = fsize + offset;
        break;
      default:
        ret = -1;
        break;
    }
    if (ret >= 0) {
      file->pos = ret;
    } else {
      errno = EINVAL;
      ret = -1;
    }

    MUTEX_UNLOCK(&file->mutex);
    return ret;
  }

  if (__glibc_unlikely(posix.lseek == NULL)) {
    posix.lseek = dlsym(RTLD_NEXT, "lseek");
    if (__glibc_unlikely(posix.lseek == NULL)) {
      HANDLE_ERROR("dlsym(lseek)");
    }
  }

  return posix.lseek(fd, offset, whence);
}

off64_t lseek64(int fd, off64_t offset, int whence) {
  PRINT("call");
  return (off64_t)lseek(fd, (off_t)offset, whence);
}

int truncate(const char *path, off_t length) {
  PRINT("call");

  if (__glibc_unlikely(posix.truncate == NULL)) {
    posix.truncate = dlsym(RTLD_NEXT, "truncate");
    if (__glibc_unlikely(posix.truncate == NULL)) {
      HANDLE_ERROR("dlsym(truncate)");
    }
  }

  return posix.truncate(path, length);
}

int ftruncate(int fd, off_t length) {
  PRINT("ftruncate fd = %d length = %d\n",fd,length);
  file_t *file;
  file = get_file(fd);
  if (file != NULL) {
    if (!may_write(file))
      return -1;
    MUTEX_LOCK(&file->mutex);
    PRINT("ftruncate length = %d", length);
    int ret = mmio_truncate(file->mmio, fd, length);
    MUTEX_UNLOCK(&file->mutex);
    return ret;
  }
  if (__glibc_unlikely(posix.ftruncate == NULL)) {
    posix.ftruncate = dlsym(RTLD_NEXT, "ftruncate");
    if (__glibc_unlikely(posix.ftruncate == NULL)) {
      HANDLE_ERROR("dlsym(ftruncate)");
    }
  }

  PRINT("ftruncate fd = %d length = %d\n",fd,length);
  return posix.ftruncate(fd, length);
}

int ftruncate64(int fd, off_t length) {
  PRINT("ftruncate64 fd = %d length = %d\n",fd,length);
  file_t *file;
  file = get_file(fd);
  if (file != NULL) {
    if (!may_write(file))
      return -1;
    MUTEX_LOCK(&file->mutex);
    PRINT("file size = %d\n", length);
    int ret = mmio_truncate(file->mmio, fd, length);
    MUTEX_UNLOCK(&file->mutex);
    return ret;
  }
  if (__glibc_unlikely(posix.ftruncate64 == NULL)) {
    posix.ftruncate64 = dlsym(RTLD_NEXT, "ftruncate64");
    if (__glibc_unlikely(posix.ftruncate64 == NULL)) {
      HANDLE_ERROR("dlsym(ftruncate64)");
    }
  }

  int ret = posix.ftruncate64(fd, length);
  PRINT("ftruncate64 fd = %d length = %d, ret = %d errno = %d\n",fd,length,ret,errno);
  return ret;
}

/* What the kernel says about a file. fstat is a function of glibc since 2.33, and before that a call of __fxstat in the headers. */
int kernel_fstat(int fd, struct stat *statbuf) {
  if (__glibc_unlikely(posix.fstat == NULL && posix.__fxstat == NULL)) {
    posix.fstat = dlsym(RTLD_NEXT, "fstat");
    posix.__fxstat = dlsym(RTLD_NEXT, "__fxstat");
    if (posix.fstat == NULL && posix.__fxstat == NULL) {
      HANDLE_ERROR("dlsym(fstat)");
    }
  }
  return posix.fstat != NULL ? posix.fstat(fd, statbuf) : posix.__fxstat(1, fd, statbuf);
}

/* The same, but a file of MGSP has the length that the program has given it */
int fstat(int fd, struct stat *statbuf) {
  int ret = kernel_fstat(fd, statbuf);
  file_t *file = get_file(fd);
  if (ret == 0 && file != NULL) {
    MUTEX_LOCK(&file->mutex);
    statbuf->st_size = file->mmio->fsize;
    MUTEX_UNLOCK(&file->mutex);
  }
  return ret;
}

/* On 64-bit machines both structures are the same. */
int fstat64(int fd, struct stat64 *statbuf) { return fstat(fd, (struct stat *)statbuf); }

int __fxstat(int ver, int fd, struct stat *statbuf) {
  (void)ver;
  return fstat(fd, statbuf);
}

int __fxstat64(int ver, int fd, struct stat64 *statbuf) {
  (void)ver;
  return fstat(fd, (struct stat *)statbuf);
}

int close(int fd) {
  file_t *file;

  PRINT("tid = %d close fd = %d", gettid(),fd);
  file = get_file(fd);
  if (file != NULL && has_own_logs()) { /* a child made with vfork has the memory of its parent, and closes only its descriptor */
    PRINT("close fd = %d", fd);
    MUTEX_LOCK(&file->mutex);
    delete_mmio_hash(fd, file);
    MUTEX_UNLOCK(&file->mutex);
    PRINT("Free file fd = %d", fd);
    free(file);
    
    fd_table[fd] = NULL;
#ifdef Profile
  printf("close total_write_size = %lld total_flush_size = %llu total_fence_number = %lld\n", total_write_size, total_flush_size, total_fence_num);
  total_write_size = 0;
  total_flush_size = 0;
  total_fence_num = 0;
#endif
    PRINT("release the file sturcut");
  }

  if (__glibc_unlikely(posix.close == NULL)) {
    posix.close = dlsym(RTLD_NEXT, "close");
    if (__glibc_unlikely(posix.close == NULL)) {
      HANDLE_ERROR("dlsym(close)");
    }
  }

  return posix.close(fd);
}

/*
 * At the end of the program: the files that are still open are written back and cut to their length, as close does it. After
 * that their descriptors are the kernel's, for what other destructors may still do with them. The mutexes stay locked: a
 * thread that has been about to use a file waits until the process is gone.
 */
void finish_files(void) {
  static file_t *mine[MAX_FD];

  for (int fd = 0; fd < MAX_FD; fd++) {
    file_t *file = fd_table[fd];

    for (int i = 0; file != NULL && mine[fd] == NULL && i < 1000; i++) {
      if (pthread_mutex_trylock(&file->mutex) != 0) {
        usleep(1000);
        continue;
      }
      mine[fd] = file;
      file->mmio->ref--;
    }
    if (file != NULL && mine[fd] == NULL)
      fprintf(stderr, "MGSP: descriptor %d is in use, its file is not written back\n", fd);
  }
  for (int fd = 0; fd < MAX_FD; fd++) {
    if (mine[fd] == NULL || mine[fd]->mmio->ref != 0)
      continue;
    if (mine[fd]->mmio->ino != 0)
      write_back_mmio(mine[fd]->mmio, fd);
    mine[fd]->mmio->ino = 0; /* once for every file */
    posix.lseek(fd, mine[fd]->pos, SEEK_SET);
    fd_table[fd] = NULL;
  }
}

static void init_libnvmmio(void) {
  init_fops();
  init_allocator();
  init_file_hash();
  if (__glibc_unlikely(pthread_atfork(NULL, NULL, forget_parent) != 0)) {
    HANDLE_ERROR("pthread_atfork");
  }
}

void __attribute__((constructor)) load_libnvmmio(void) {
  if (__sync_bool_compare_and_swap(&initialized, false, true)) {
    PRINT("tid = %d initialized = %d", gettid(), initialized);
    init_libnvmmio();
    PRINT("initialized Libnvmmio");
  }
#ifdef Profile
  printf("constructor total_write_size = %lld total_flush_size = %llu total_fence_number = %lld\n", total_write_size, total_flush_size, total_fence_num);
  total_fence_num = 0;
  total_write_size = 0;
  total_flush_size = 0;
#endif
}
