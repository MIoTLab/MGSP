#ifndef LIBNVMMIO_MMAP_H
#define LIBNVMMIO_MMAP_H

#include <libpmem.h>
#include <pthread.h>

#include "radixlog.h"
#include "slist.h"
#include "bravo.h"

// #define Profile
#ifdef Profile
extern size_t total_write_size;
extern size_t total_flush_size;
extern size_t total_fence_num;
#endif

typedef enum { READOPT, WRITEOPT } policy_g_t;
typedef enum { FILELOCK, FINELOCK } policy_l_t;

typedef struct mmio_struct {
  bravo_rwlock_t rwlock;
  uint8_t lock;
  void *start;
  void *end;
  unsigned long ino;
  off_t old_end; /* between fsize and this there may be old contents, behind it are zeros */
  unsigned long dev;
  int writer; /* a descriptor of our own that may write to the file, or -1 */
  policy_g_t policy_g;
  policy_l_t policy_l;
  radix_root_t radixlog;
  bitmap_log_t bitmaplog;
  unsigned long read;
  unsigned long write;
  unsigned long read_size;
  unsigned long write_size;
  unsigned long mmap_size;
  off_t fsize;
  int ref;
} mmio_t;

#ifndef DIRECT_PMEM

#define NTSTORE(dst, src, n) pmem_memcpy_nodrain(dst, src, n)
#define FENCE() pmem_drain()
#define FLUSH(addr, n) pmem_flush(addr, n)

#else /* see the Makefile */

#include <immintrin.h>

#ifndef memmove_movnt_avx512f_clwb
void memmove_movnt_avx512f_clwb(char *dest, const char *src, size_t len);
#endif

#ifdef Profile
static inline void NTSTORE(void* dst, const void* src, size_t n) {
    memmove_movnt_avx512f_clwb(dst, src, n);
    total_write_size += n;
}
#else
#define NTSTORE(dst, src, n) memmove_movnt_avx512f_clwb(dst, src, n)
#endif

#ifdef Profile
static inline void FENCE() {
    _mm_sfence();
    total_fence_num++;
}
#else
#define FENCE() _mm_sfence()
#endif

static inline void FLUSH(void *buf, uint64_t len) {
    len += (uint64_t)buf & (64 - 1);
    for (uint64_t i = 0; i < len; i += 64)
         _mm_clwb((char *)buf + i);
#ifdef Profile
    total_flush_size+=len;
#endif
}

#endif /* DIRECT_PMEM */

ssize_t read_redolog(struct slist_head *entries_head, void *dst,
                     void *file_addr, unsigned long offset, unsigned long len);

ssize_t mmio_read_mgl(mmio_t *mmio, int fd, off_t offset, void *buf, size_t len);
ssize_t mmio_write_mgl(mmio_t *mmio, int fd, off_t offset, const void *buf,off_t len, unsigned long tid);
ssize_t mmio_append(mmio_t *mmio, int fd, off_t *offset, const void *buf, off_t len, unsigned long tid);

int mmio_truncate(mmio_t *mmio, int fd, off_t length);
void set_lock_policy(mmio_t *mmio, policy_l_t policy);
void forget_tables(void);

void create_checkpoint_thread(mmio_t *mmio);
void dfs_bitmap(log_table_t* table, void* dst, void* end);
void _checkpoint_mmio(mmio_t *mmio);
void checkpoint_mmio(mmio_t *mmio);
void commit_mmio(mmio_t *mmio);

#endif /* LIBNVMMIO_MMAP_H */
