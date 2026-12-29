#define _GNU_SOURCE
#include "mmio.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <math.h>

#include "allocator.h"
#include "config.h"
#include "debug.h"
#include "file.h"
#include "lock.h"

#define MAX_BITMAP_NUMBER 10

extern struct fops_struct posix;

extern struct timeval tv_begin[],tv_end[];
extern long long call_number[];
extern long long runtime_us[];
unsigned long write_size = 0;

#define LOCK_ENTRIES(type_, mmio_, offset_, len_, entries_head_)         \
  do {                                                                   \
    log_table_t *table_;                                                 \
    idx_entry_t *entry_;                                                 \
    log_size_t log_size_;                                                \
    unsigned long index_, log_offset_, log_len_;                         \
    int n_ = len_;                                                       \
    unsigned long off_ = offset_;                                        \
                                                                         \
    while (n_ > 0) {                                                     \
      table_ = get_log_table(&mmio_->radixlog, off_);                    \
      log_size_ = LOG_4K;                                                \
      PRINT("log_size=%lu", LOG_SIZE(log_size_));                        \
      index_ = TABLE_INDEX(log_size_, off_);                             \
      PRINT("TABLE index=%lu", index_);                                  \
                                                                         \
      do {                                                               \
        entry_ = get_page_entry(table_, index_);                         \
      } while (pthread_rwlock_try##type_##lock(entry_->rwlockp) != 0);   \
                                                                         \
      PRINT(#type_ "lock idx_entry, offset=%lu", offset_);               \
                                                                         \
      entry_->log_size = log_size_;                                      \
      slist_push(&entry_->list, &entries_head_);                         \
                                                                         \
      log_offset_ = off_ & (LOG_SIZE(log_size_) - 1);                    \
      log_len_ = LOG_SIZE(log_size_) - log_offset_;                      \
      n_ -= log_len_;                                                    \
      off_ += log_len_;                                                  \
    }                                                                    \
  } while (0)

#define UNLOCK_ENTRIES(entries_head_)                    \
  do {                                                   \
    idx_entry_t *entry_;                                 \
    SLIST_FOR_EACH_ENTRY(entry_, &entries_head_, list) { \
      RWLOCK_UNLOCK(entry_->rwlockp);                    \
      PRINT("unlock idx_entry");                         \
    }                                                    \
  } while (0)

static inline bool check_expend(mmio_t *mmio, off_t offset, size_t len) {
  // if (mmio->end <= (mmio->start + offset + len)) {
  if (mmio->mmap_size < offset + len) {
    return true;
  } else {
    return false;
  }
}

static inline void increase_counter(unsigned long *cnt) {
  unsigned long old, new;
  do {
    old = *cnt;
    new = *cnt + 1;
  } while (!__sync_bool_compare_and_swap(cnt, old, new));
}

static inline void increase_size(unsigned long *cnt, long size) {
  unsigned long old, new;
  do {
    old = *cnt;
    new = *cnt + size;
  } while (!__sync_bool_compare_and_swap(cnt, old, new));
}

/* One lock for the file or one for every block: nobody reads or writes while this changes, for neither kind knows of the other. */
void set_lock_policy(mmio_t *mmio, policy_l_t policy) {
  if (mmio->policy_l == policy)
    return;
  bravo_write_lock(&mmio->rwlock);
  mmio->policy_l = policy;
  bravo_write_unlock(&mmio->rwlock);
}

/* Makes the mapping, and the file below it, long enough for END. Nobody may use them meanwhile. 0 or an error. */
static int grow(mmio_t *mmio, int fd, unsigned long end) {
  const unsigned long most = get_max_length();
  unsigned long current_len = mmio->mmap_size, new_len = current_len, least;
  void *addr = MAP_FAILED;
  sigset_t before;
  int s;

  PRINT("expend memory-mapped file: %lu", mmio->end - mmio->start);
  if (end > most)
    return EFBIG;
  while (new_len < end)
    new_len = new_len >= BASIC_MMAP_SIZE ? new_len << 1 : BASIC_MMAP_SIZE;
  if (new_len > most)
    new_len = most;
  least = (end + TABLE_SIZE[TABLE] - 1) & ~(TABLE_SIZE[TABLE] - 1);
  if (least > new_len)
    least = new_len;

  hold_signals(&before);
  fd = descriptor_for_writing(mmio, fd);
  s = posix_fallocate(fd, 0, new_len);
  if (s == ENOSPC) { /* then no more than this write needs */
    new_len = least;
    s = posix_fallocate(fd, 0, new_len);
    if (s == 0) /* the first attempt may have taken all that was there */
      s = posix.ftruncate(fd, new_len) == 0 ? 0 : errno;
  }
  if (s == 0) {
    addr = mremap(mmio->start, current_len, new_len, MREMAP_MAYMOVE);
    s = addr == MAP_FAILED ? errno : 0;
  }
  if (__glibc_unlikely(s != 0)) {
    if (posix.ftruncate(fd, current_len) != 0)
      PRINT("ftruncate");
    let_signals(&before);
    return s;
  }
  mmio->start = addr;
  mmio->end = mmio->start + new_len;
  mmio->mmap_size = new_len;

  table_type_t new_skip_type = get_deepest_table_type(new_len - 1);
  PRINT("skip->type = %d", mmio->radixlog.skip->type);
  PRINT("bitmap = %x valid_bitmap = %x", mmio->radixlog.skip->bitmap, mmio->radixlog.skip->bitmap_valid);
  bool exist_log = !bitmap_empty(mmio->radixlog.skip->bitmap,PTRS_PER_TABLE) || !bitmap_empty(mmio->radixlog.skip->bitmap_valid,PTRS_PER_TABLE) ;
  PRINT("exist_log = %d",exist_log);
  while (mmio->radixlog.skip->type != new_skip_type) {
    mmio->radixlog.skip = mmio->radixlog.skip->parent;
    if (exist_log) {
      set_bit(0,mmio->radixlog.skip->bitmap); // 0 is the first bit
      FLUSH(mmio->radixlog.skip->bitmap,1);
    }
  }
  /* The next write begins above: the bit of the table where the last one has been may not be set. */
  mmio->radixlog.prev_table = mmio->radixlog.skip;
  PRINT("expend memory-mapped file: %lu", mmio->end - mmio->start);
  let_signals(&before);
  return 0;
}

static int expend_mmio(mmio_t *mmio, int fd, off_t offset, size_t len) {
  int s = 0;

  bravo_read_unlock(&mmio->rwlock);
  bravo_write_lock(&mmio->rwlock);
  if (check_expend(mmio, offset, len))
    s = grow(mmio, fd, offset + len);
  bravo_write_unlock(&mmio->rwlock);
  bravo_read_lock(&mmio->rwlock);
  return s;
}

/* Makes what has been cut off the file zero, in the file and in the logs that count. Nobody may use the file meanwhile. */
static void clear_old_end(mmio_t *mmio) {
  static const char zeros[PAGE_SIZE];
  unsigned long from = mmio->fsize;

  while (from < (unsigned long)mmio->old_end) {
    log_table_t *table = mmio->radixlog.skip;
    const unsigned long index = get_table_index(from, TABLE), offset = from & (PAGE_SIZE - 1), line = offset / MIN_SIZE;
    unsigned long n = PAGE_SIZE;

    while (table != NULL && table->type > TABLE)
      table = table->entries[get_table_index(from, table->type)];
    if (offset == 0) {
      if (table != NULL) { /* the block is in the file from now on */
        clear_bit(index, table->bitmap);
        clear_bit(index, table->bitmap_valid);
        FLUSH(table->bitmap_valid, BYTE_PER_LONG * 2);
      }
    } else {
      n = MIN_SIZE - offset % MIN_SIZE;
      if (table != NULL && (test_bit(index, table->bitmap) || test_bit(index, table->bitmap_valid))) {
        idx_entry_t *entry = table->entries[index];

        if (!test_bit(index, table->bitmap) || test_bit(line, entry->bitmap))
          NTSTORE(entry->log + offset, zeros, n);
      }
    }
    NTSTORE(mmio->start + from, zeros, n);
    from += n;
  }
  FENCE();
  mmio->old_end = 0;
}

/* Would there be something else than zeros between the end of the file and OFFSET? */
static inline bool has_old_end(mmio_t *mmio, off_t offset) {
  return mmio->fsize < offset && mmio->fsize < mmio->old_end;
}

/*
 * Changes the length of a file. The file itself is cut when it is closed: until then it has to be as long as its mapping.
 * What is cut off stays there, up to old_end. It is written over, or made zero when the file becomes longer in another way.
 */
int mmio_truncate(mmio_t *mmio, int fd, off_t length) {
  int s = 0;

  if (length < 0) {
    errno = EINVAL;
    return -1;
  }
  if (length == mmio->fsize) /* as SQLite does at every checkpoint */
    return 0;
  bravo_write_lock(&mmio->rwlock);
  if (length < mmio->fsize) {
    if (mmio->old_end < mmio->fsize)
      mmio->old_end = mmio->fsize;
  } else {
    if (check_expend(mmio, 0, length))
      s = grow(mmio, fd, length);
    if (s == 0 && has_old_end(mmio, length))
      clear_old_end(mmio);
  }
  if (s == 0)
    mmio->fsize = length;
  bravo_write_unlock(&mmio->rwlock);
  if (s != 0) {
    errno = s;
    return -1;
  }
  return 0;
}

void dfs_bitmap(log_table_t* table, void* dst, void* end) {
  unsigned long index1 = find_first_bit(table->bitmap,PTRS_PER_TABLE);
  unsigned long index2 = find_first_bit(table->bitmap_valid,PTRS_PER_TABLE);
  unsigned long index = index1 < index2 ? index1 : index2;
  unsigned long table_size = PAGE_SIZE << (BITS_PER_LEVEL * table->type);
  unsigned long next_size = table_size >> BITS_PER_LEVEL;
  unsigned long log_size;
  PRINT("table->type = %d",table->type);
  PRINT("end - dst = %lu",end-dst);
  PRINT("index = %ld, table_type = %d, table_size = %ld, next_size = %ld", index, table->type, table_size, next_size);
  unsigned long max_index = (end  - dst) % next_size ? (end  - dst) / next_size + 1 : (end  - dst) / next_size;
  max_index = max_index > 64 ? 64 : max_index;
  PRINT("max_index = %d",max_index);
  while (index < max_index) {
    PRINT("index = %lu", index);
    if (table->type > TABLE) {
      log_table_t* entry = table->entries[index];
      if (test_bit(index,table->bitmap_valid)) {
        log_size = next_size < (unsigned long)(end - dst) ? next_size : (unsigned long)(end - dst);
        PRINT("ntstore(%p, %p, %lu)", dst, entry->log, log_size);
        NTSTORE(dst, entry->log, log_size);
      }
      void* new_end = dst + next_size * (index + 1) > end ? end : dst + next_size * (index + 1);
      dfs_bitmap(entry,dst + next_size * index, new_end);
    } else {
      idx_entry_t* entry = table->entries[index];
      if (!test_bit(index,table->bitmap)) {
        log_size = (unsigned long)(end - (dst + PAGE_SIZE * index));
        log_size = PAGE_SIZE < log_size ? PAGE_SIZE : log_size;
        PRINT("ntstore(%p, %p, %lu)", dst + PAGE_SIZE * index, entry->log, log_size);
        NTSTORE(dst + PAGE_SIZE * index, entry->log, log_size);
      } else {
        log_size = MIN_SIZE;
        unsigned long page_index = find_first_bit(entry->bitmap,PTRS_PER_PAGE);
        while (page_index < PTRS_PER_PAGE) {
          log_size = (unsigned long)(end - (dst + PAGE_SIZE * index + MIN_SIZE * page_index));
          log_size = MIN_SIZE <  log_size ? MIN_SIZE : log_size;
          NTSTORE(dst + PAGE_SIZE * index + MIN_SIZE * page_index, entry->log + MIN_SIZE * page_index, log_size);
          clear_bit(page_index,entry->bitmap);
          page_index = find_first_bit(entry->bitmap,PTRS_PER_PAGE);
        }
      }
    }
    clear_bit(index,table->bitmap);
    clear_bit(index,table->bitmap_valid);
    index1 = find_first_bit(table->bitmap,PTRS_PER_TABLE);
    index2 = find_first_bit(table->bitmap_valid,PTRS_PER_TABLE);
    index = index1 < index2 ? index1 : index2;
  }
  FENCE();
}

void _checkpoint_mmio(mmio_t *mmio) {
  PRINT("start checkpointing: mmio->ino=%lu mmio->fsize = %d", mmio->ino,mmio->fsize);
  /* No lock: the caller has the mutexes of all descriptors. At the end of the program it may have the lock itself. */
  dfs_bitmap(mmio->radixlog.skip,mmio->start,mmio->start + mmio->fsize);
  PRINT("complete checkpointing mmio->ino=%lu", mmio->ino);
}

/*
 * Turns NBITS bits of a map around, from START on. With a lock for every block, threads that write to other blocks of the
 * same table change its map at the same time. SHARED: so do that atomically. The bits of a locked block are the thread's own.
 */
static inline void turn_bits(unsigned long *map, unsigned int start, unsigned int nbits, bool shared) {
  const unsigned long mask = (nbits < BITS_PER_LONG ? (1UL << nbits) - 1 : ~0UL) << start;

  if (shared)
    __sync_fetch_and_xor(map, mask);
  else
    *map ^= mask;
}

/* Blocks of TABLE that have been written as a whole no longer count line by line. SHARED as above */
static inline void forget_lines(log_table_t *table, unsigned int start, unsigned int nbits, bool shared) {
  const unsigned long mask = (nbits < BITS_PER_LONG ? (1UL << nbits) - 1 : ~0UL) << start;

  if (!(table->bitmap[0] & mask))
    return;
  if (shared)
    __sync_fetch_and_and(&table->bitmap[0], ~mask);
  else
    table->bitmap[0] &= ~mask;
}

static inline void log_bitmap(Log* blog, bitmap_Op_log* boplog, int* blog_index, unsigned long* bitmap, unsigned int start, unsigned int nbits) {
  PRINT("index = %d,bitmap = %p start = %d, nbits = %d",*blog_index,bitmap,start,nbits);
  PRINT("bitmap = %p index_bitmap = %p",bitmap,boplog[*blog_index].bitmap);
  if (bitmap == boplog[*blog_index].bitmap) {
    PRINT("old nbits = %u, nbits = %u",boplog[*blog_index].nbits,nbits);
    boplog[*blog_index].nbits += nbits;
    if (start < boplog[*blog_index].start)
      boplog[*blog_index].start = start;
  } else {
    if (*blog_index >= MAX_BITMAP_NUMBER) {
      for (int i = 0; i < *blog_index-1; i++) {
        PRINT("%p\n",boplog[*blog_index].bitmap);
      }
      HANDLE_ERROR("too many blog");
    }
    boplog[*blog_index].bitmap = bitmap;
    boplog[*blog_index].start = start;
    PRINT("old nbits = %u, nbits = %u",boplog[*blog_index].nbits,nbits);
    boplog[*blog_index].nbits = nbits;
    blog->bitmap[*blog_index] = *bitmap;
    blog->checksum += *bitmap;
  }
  PRINT("index = %d,bitmap = %p start = %d, nbits = %d\n",*blog_index,boplog[*blog_index].bitmap,boplog[*blog_index].start,boplog[*blog_index].nbits);
}

static inline void log_lock(bitmap_Op_log* boplog, int* blog_index, void* locked_entry, int type) {
  PRINT("log lock %d",*blog_index);
  if (boplog[*blog_index].locked_entry != NULL && boplog[*blog_index].locked_entry != locked_entry)
    (*blog_index) ++;
  if (boplog[*blog_index].locked_entry != locked_entry) {
    boplog[*blog_index].locked_entry = locked_entry;                                          
    boplog[*blog_index].type = type;           
    boplog[*blog_index].bitmap = NULL;           
    boplog[*blog_index].table = NULL;                                   
  }
}

#define SET_META_LOG(blog_,boplog_,mmio_,offset_,len_,tid_)                           \
  do {                                                                                \
    unsigned long index_ = tid % BMAP_SIZE;                                           \
    blog_ = (Log*)(mmio_->bitmaplog.log) + index_;                                    \
    while (blog_->len != 0 && blog_->tid != tid_) {                                   \
      index_ = (index_ + 1) % BMAP_SIZE;                                              \
      blog_ = (Log*)(mmio_->bitmaplog.log) + index_;                                  \
    }                                                                                 \
    blog_->checksum = 0;                                                              \
    blog_->inumber = mmio_->ino;                                                      \
    blog_->tid = tid_;                                                                \
    blog_->fsize = mmio_->fsize;                                                      \
    blog_->offset = offset_;                                                          \
    blog_->len = 0;                                                                   \
    for (int i = 0; i < MAX_BITMAP_NUMBER; i++) boplog_[i].locked_entry = NULL;                       \
  } while (0)                                                           
/*
static inline void lock_entry(idx_entry_t* entry, unsigned long left_index, unsigned long right_index, lock_type_t lock_type) {
  PRINT("LOCK ENTRY %p %lu %lu %d\n",entry,left_index,right_index,lock_type);
  unsigned long old,new,index_r,index_w,index;
  unsigned long* bitmap;
  unsigned long nbits = (left_index < 32 && right_index >= 32) ? 32 - left_index : right_index - left_index + 1;

  while (nbits > 0) {
    index_r = left_index % 32;
    index_w = index_r + 32;
    index = lock_type == RLOCK ? index_r : index_w;
    bitmap = &(entry->lock[left_index/32].united);
    PRINT("index_r = %lu index_w = %lu nbits = %lu,bitmap = %p",index_r,index_w,nbits,bitmap);
    do {
      old = *bitmap;
      new = old;
      if (new >> index_w % (1 << nbits)) continue;
      if (lock_type == WLOCK && new >> index_r % (1 << nbits)) continue;
      new = (new >> (index + nbits) << (index + nbits)) + (((1 << nbits) - 1) << index) + new % (1 << index);
    } while(!__sync_bool_compare_and_swap(bitmap, old, new));   
    nbits = (left_index < 32 && right_index >= 32) ? right_index - 32 + 1 : 0;
    left_index = 32;
  }
}

static inline void unlock_entry(idx_entry_t* entry, unsigned long left_index, unsigned long right_index, lock_type_t lock_type) {
  PRINT("UNLOCK ENTRY %p %lu %lu %d",entry,left_index,right_index,lock_type);
  PRINT("entry->log = %p",entry->log);
  unsigned long old,new,index_r, index;
  unsigned long* bitmap;
  unsigned long nbits = (left_index < 32 && right_index >= 32) ? 32 - left_index : right_index - left_index + 1;

  while (nbits > 0) {
    index_r = left_index % 32;
    index = lock_type == RLOCK ? index_r : index_r + 32;
    bitmap = &(entry->lock[left_index/32].united);
    do {
      old = *bitmap;
      new = old;
      new = (new >> (index + nbits) << (index + nbits)) + new % (1 << index);
    } while(!__sync_bool_compare_and_swap(bitmap, old, new));   
    nbits = (left_index < 32 && right_index >= 32) ? right_index - 32 + 1 : 0;
    left_index = 32;
  }
  PRINT("entry->log = %p",entry->log);
}
*/
#define EMPTY_LOCK 0
#define FULL_LOCK 63

#define TEST_IRLOCK(lock) ((*lock) & 128)
#define TEST_IWLOCK(lock) ((*lock) & 64)
#define TEST_RLOCK(lock) (((*lock) & 63) > 0 && ((*lock) & 63) < 63)
#define TEST_WLOCK(lock) (((*lock) & 63) == FULL_LOCK)
#define TEST_RWLOCK(lock) (TEST_RLOCK(lock) || TEST_WLOCK(lock))
#define TEST_IRIWLOCK(lock) (TEST_IRLOCK(lock) || TEST_IWLOCK(lock))
#define TEST_FULLRLOCK(lock) (((*lock) & 63) == (FULL_LOCK - 1))

#define SET_LOCK(lock, value) __sync_lock_test_and_set(lock, value)

/*
 * The lock of a block, or of a file with one descriptor: 0 if nobody has it, FULL_LOCK if a thread writes, else so many threads
 * read. A writer that has tried for long says so, and no more readers come in: without that many of them could keep it out
 * for ever. A reader that has tried for longer still comes in all the same, so that many writers cannot do that either.
 * TRIES counts for all the blocks of a read or write together.
 */
#define WRITER_WAITS 128
#define MANY_TRIES 1000           /* of a writer, about 0.1 ms */
#define VERY_MANY_TRIES 1000000   /* of a reader, some milliseconds, for it only looks */

static inline void SET_FULLLOCK(uint8_t *lock, int *tries) {
  for (; !__sync_bool_compare_and_swap(lock, EMPTY_LOCK, FULL_LOCK); *tries += *tries < MANY_TRIES) {
    const uint8_t now = *(volatile uint8_t *)lock;

    if (now == WRITER_WAITS) {
      if (__sync_bool_compare_and_swap(lock, WRITER_WAITS, FULL_LOCK))
        return;
    } else if (*tries == MANY_TRIES && now != EMPTY_LOCK && !(now & WRITER_WAITS)) {
      __sync_bool_compare_and_swap(lock, now, now | WRITER_WAITS);
    }
  }
}

static inline void CLEAN_FULLLOCK(uint8_t *lock) {
  if (__glibc_unlikely(!TEST_WLOCK(lock))) {
    HANDLE_ERROR("write unlock = %d", *lock);
  }
  __sync_fetch_and_and(lock, WRITER_WAITS); /* another writer may wait */
}

static inline void SET_READLOCK(uint8_t *lock, int *tries) {
  for (;; *tries += *tries < VERY_MANY_TRIES) {
    const uint8_t now = *(volatile uint8_t *)lock;

    if ((now & FULL_LOCK) < FULL_LOCK - 1 && (!(now & WRITER_WAITS) || *tries == VERY_MANY_TRIES) &&
        __sync_bool_compare_and_swap(lock, now, now + 1))
      return;
  }
}

static inline void CLEAN_READLOCK(uint8_t *lock) {
  if (__glibc_unlikely(!TEST_RLOCK(lock))) {
    HANDLE_ERROR("read unlock = %d", *lock);
  }
  __sync_fetch_and_sub(lock, 1);
}

static inline bool lock_table(log_table_t* table, unsigned long index, lock_type_t lock_type){
  int tries = 0;
  if (lock_type == RLOCK && table->type > TABLE) {
    PRINT("lock_table: table->type = %d\n",table->type);
  }
  PRINT("LOCK TABLE %p %lu %d",table,index,lock_type);
  uint8_t new, old;
  uint8_t* lock = &table->lock[index];
  do { 
    old = *lock;
    if ((old & 63) != 63 && (old & 63) > 32)
      HANDLE_ERROR("wrong lock value %d", old);
    new = old;
    PRINT("old = %d new = %d",old,new);
    switch (lock_type) {
      case RLOCK:
        PRINT("RLOCK %d, table = %p index = %d\n", *lock, table, index);
        if (TEST_WLOCK(lock) || TEST_FULLRLOCK(lock)) { PRINT("Wlock = %d fulllock = %d\n",TEST_WLOCK(lock), TEST_FULLRLOCK(lock));old = *lock - 1; new = old; continue;}
        if (TEST_IWLOCK(lock)) {
            PRINT("Rlock_table: TEST_IRIWLOCK\n");
            uint8_t old_value = *lock;
            if (__sync_bool_compare_and_swap(lock, old_value, FULL_LOCK)) {
              log_table_t* next_table = get_table_entry(table, index);
              for (int i = 0; i < (int)PTRS_PER_TABLE; i ++)
                SET_READLOCK(&next_table->lock[i],&tries);
              SET_LOCK(lock, 1);
              for (int i = 0; i < (int)PTRS_PER_TABLE; i ++)
                CLEAN_READLOCK(&next_table->lock[i]);
              return true;
            } else {
              old = 0; continue;
            }
        }
        new = old + 1;
        break;
      case WLOCK:
        if (TEST_IRIWLOCK(lock)) {
          PRINT("Wlock_table: TEST_IRIWLOCK\n");
          uint8_t old_value = *lock;
          if (__sync_bool_compare_and_swap(lock, old_value, FULL_LOCK)) {
            log_table_t* next_table = get_table_entry(table, index);
            for (int i = 0; i < (int)PTRS_PER_TABLE; i ++)
              SET_FULLLOCK(&next_table->lock[i],&tries);
            for (int i = 0; i < (int)PTRS_PER_TABLE; i ++)
              CLEAN_FULLLOCK(&next_table->lock[i]);
            return true;
          } else {
            old = 0; continue;
          }
        }
        old = EMPTY_LOCK;
        new = FULL_LOCK;
        break;
      case IRLOCK:
        if (TEST_WLOCK(lock)) {old = 0; continue;}
        if (TEST_IRLOCK(lock)) return true;
        new = old | 128;
        break;
      case IWLOCK:
        if (TEST_IWLOCK(lock)) return true;
        if (TEST_RWLOCK(lock)) {old = 0;continue;}
        new = old | 64;
        break;
      default:
        return false;
    }
    if ((new & 63) != 63 && (new & 63) > 32)
      HANDLE_ERROR("wrong lock value %d lock = %d old = %d table->type = %d lock_type = %d", new, *lock, old, table->type, lock_type);
  } while(!__sync_bool_compare_and_swap(lock, old, new)); 
  return true;
}

static int busy = 0; /* a thread is taking a table into use */

/* In a child after fork. The thread may be one that it does not have. */
void forget_tables(void) { busy = 0; }

/*
 * Takes a table into use. As long as the bit in its parent is not set nothing in it counts. The first thread that comes
 * empties the table and sets the bit, and the others wait for that.
 */
static inline void use_table(log_table_t *parent, unsigned long index) {
  if (__atomic_load_n(&parent->bitmap[0], __ATOMIC_ACQUIRE) >> index & 1)
    return;
  while (__sync_lock_test_and_set(&busy, 1))
    ;
  if (!test_bit(index, parent->bitmap)) {
    log_table_t *table = parent->entries[index];

    if (table != NULL && (table->bitmap[0] != 0 || table->bitmap_valid[0] != 0)) {
      table->bitmap[0] = table->bitmap_valid[0] = 0;
      FLUSH(table->bitmap_valid, BYTE_PER_LONG * 2);
    }
    __sync_fetch_and_or(&parent->bitmap[0], 1UL << index);
  }
  __sync_lock_release(&busy);
}

#define GET_NEXT_LEVEL_TABLE(table_,offset_)                                          \
  do {                                                                                \
    unsigned long index_ = get_table_index(offset_,table_->type);                     \
    PRINT("index = %d",index_);\
    log_table_t * next_level_table_ = table_->entries[index_];                        \
    if (next_level_table_ == NULL)                                                    \
      ALLOC_TABLE(next_level_table_, NEXT_TABLE_TYPE(table_->type), table_, index_);  \
    table_ = next_level_table_;                                                       \
  } while (0)                                                           

#define GET_NEXT_TABLE(table_,subtree_, dst_,dst_offset_,offset_,size_,lock_type)     \
  do {                                                                                \
    PRINT("table->type = %d offset = %d len = %d", table_->type, offset_, size_);     \
    unsigned long off_ = (offset_ << (BITS_PER_LEVEL * (LGD - table_->type))) & ((1UL << OFFSET_SHIFT) - 1); \
    if (!(                                                                            \
      table_->type > TABLE && \
        (offset_ >> (BITS_PER_LEVEL * (table_->type - TABLE) + PAGE_SHIFT)) ==          \
        ((offset_ + size_) >> (BITS_PER_LEVEL * (table_->type - TABLE) + PAGE_SHIFT)) &&(\
        (off_ << BITS_PER_LEVEL) & ((1UL << OFFSET_SHIFT) - 1) ||                     \
          (unsigned long)(size_) < PAGE_SIZE<<(BITS_PER_LEVEL*NEXT_TABLE_TYPE(table_->type))\
      ) ))                                                                            \
      break;                                                                          \
    bool valid_subtree = false;                                                       \
    while (true) {                                                                    \
      GET_NEXT_LEVEL_TABLE(table_,offset_);                                           \
      if (test_bit(table_->index,table_->parent->bitmap_valid)) {                     \
        dst_offset_ = offset_ & (TABLE_SIZE[table_->type] - 1);                       \
        dst_ = table_->log;                                                           \
        subtree_ = table_;                                                            \
        valid_subtree = true;                                                         \
      } else if (!valid_subtree)                                                      \
        subtree_ = table_;                                                            \
      if ((off_ << BITS_PER_LEVEL) & ((1UL << OFFSET_SHIFT) - 1))                     \
        off_ <<= BITS_PER_LEVEL;                                                      \
      PRINT("index = %d table = %p table->parent = %p\n", table_->index, table_, table_->parent);\
      use_table(table_->parent, table_->index);                                       \
      if (!(                                                                           \
      table_->type > TABLE && \
        (offset_ >> (BITS_PER_LEVEL * (table_->type - TABLE) + PAGE_SHIFT)) ==          \
        ((offset_ + size_) >> (BITS_PER_LEVEL * (table_->type - TABLE) + PAGE_SHIFT)) &&(\
        (off_ << BITS_PER_LEVEL) & ((1UL << OFFSET_SHIFT) - 1) ||                     \
          (unsigned long)(size_) < PAGE_SIZE<<(BITS_PER_LEVEL*NEXT_TABLE_TYPE(table_->type))\
      ) ))                                                                            \
        break;                                                                        \
        PRINT("test1 lock_type = %d\n",lock_type);\
      lock_table(table_->parent,table_->index,lock_type);                             \
      PRINT("test\n");\
    }                                                                                 \
  } while (0)                                      

#define WRITE_LARGE_SIZE(table,index,dst,dst_offset,src,log_len,blog,boplog,blog_index,fgl_,write_back_) \
  do {                                                                                \
    PRINT("WRITE_LARGE_SIZE");                                                        \
    log_table_t* table_ = table->entries[index];                                      \
    if (fgl_) lock_table(table,index,WLOCK);                                          \
    log_lock(boplog,&blog_index,table,table->type);                                   \
    if (table_ == NULL)                                                               \
      ALLOC_TABLE(table_,NEXT_TABLE_TYPE(table->type),table,index);                   \
    if (table_->log == NULL) {                                                        \
      table_->log = alloc_log_data(LARGER_SIZE);                                      \
      FLUSH(&table_->log,sizeof(table_->log));                                        \
    }                                                                                 \
    void* log_ = table_->log;                                                         \
    if (test_bit(index,table->bitmap_valid))                                          \
      NTSTORE(dst + dst_offset, src, log_len);                                        \
    else {                                                                            \
      NTSTORE(log_, src, log_len);                                                    \
      if (write_back_) memcpy(dst + dst_offset, src, log_len);                        \
    }                                                                                 \
    log_bitmap(blog,boplog,&blog_index,table->bitmap_valid,index,1);                  \
    if (test_bit(index,table->bitmap))                                                \
      clear_bit(index, table->bitmap);                                                \
  } while (0)                                                                         

//  if (fgl_) lock_table(table,index,WLOCK);                                            

#define WRITE_PAGE(table,index,log_,dst,dst_offset,src,blog,boplog,blog_index,fgl_,write_back_)   \
do {                                                                                  \
  PRINT("WRITE_PAGE");                                                                \
  log_lock(boplog,&blog_index,table,table->type);                                     \
  PRINT("write fd = %d tid = %d lock %p %d lock = %d\n", fd, tid, table, index, table->lock[index]); \
  if (fgl_) SET_FULLLOCK(&(table->lock[index]),&tries);                              \
  PRINT("fd = %d locked %p %d fgl = %d lock = %d\n", fd, table, index, fgl_, table->lock[index]); \
  if (test_bit(index,table->bitmap_valid)) {                                          \
    PRINT("dst ntstore(%p, %p, %lu)", dst + dst_offset, src, PAGE_SIZE);              \
    NTSTORE(dst + dst_offset, src, PAGE_SIZE);                                        \
  } else {                                                                            \
    PRINT("log ntstore(%p, %p, %lu)", log_, src ,PAGE_SIZE);                          \
    NTSTORE(log_, src,PAGE_SIZE);                                                     \
    PRINT("write_back = %d %p, %d,log memcpy(%p, %p, %lu)\n", write_back_, dst, dst_offset, dst + dst_offset, src ,PAGE_SIZE);\
    if (write_back_) memcpy(dst + dst_offset, src,PAGE_SIZE);                         \
    PRINT("log memcpy(%p, %d, %p, %lu)\n", dst, dst_offset, src ,PAGE_SIZE);          \
  }                                                                                   \
  log_bitmap(blog,boplog,&blog_index,table->bitmap_valid,index,1);                    \
} while(0) 


/*
 * The last part of a write that ends inside a line of 64 bytes: LEN bytes go to TO, and with them the rest of the line, which
 * is in REST until now. AT_END: the file ends with this write, and the rest is zeros. What REST has there may be what has been
 * cut off the file, and a log may have it from another file.
 */
static inline void write_end(void *to, const void *from, unsigned int len, const void *rest, unsigned int rest_len, bool at_end) {
  if (at_end) {
    char line[MIN_SIZE];

    memcpy(line, from, len);
    memset(line + len, 0, rest_len);
    NTSTORE(to, line, len + rest_len);
  } else {
    NTSTORE(to, from, len);
    NTSTORE(to + len, rest, rest_len);
  }
}

#define WRITE_SMALL_SIZE(left_index,log_entry,left_offset,dst,dst_offset,log_,log_offset \
        ,src,src_offset,log_len,at_end,blog,boplog,blog_index,write_back_)               \
do {                                                                                     \
  PRINT("WRITE_SMALL_SIZE\n");                                                          \
  if (test_bit(left_index,log_entry->bitmap)) {                                          \
    if (left_offset) {                                                                   \
      NTSTORE(dst + dst_offset - left_offset, log_ + log_offset - left_offset, left_offset);                     \
      PRINT("ntstore(%p, %p, %u)", dst + dst_offset - left_offset, log_ + log_offset - left_offset, left_offset);\
    }                                                                                    \
    if (right_offset)                                                                    \
      write_end(dst + dst_offset, src + src_offset, log_len, log_ + log_offset + log_len, MIN_SIZE - right_offset, at_end); \
    else                                                                                 \
      NTSTORE(dst + dst_offset, src + src_offset, log_len);                              \
    PRINT("ntstore(%p, %p, %lu)", dst + dst_offset, src + src_offset, log_len);          \
  } else {                                                                               \
    if (left_offset) {                                                                   \
      NTSTORE(log_ + log_offset - left_offset, dst + dst_offset - left_offset, left_offset);                     \
      if (write_back_) memcpy(dst + dst_offset - left_offset, log_ + log_offset - left_offset, left_offset);     \
      PRINT("ntstore(%p, %p, %u)", log_ + log_offset - left_offset, dst + dst_offset - left_offset, left_offset);\
    }                                                                                    \
    if (right_offset)                                                                    \
      write_end(log_ + log_offset, src + src_offset, log_len, dst + dst_offset + log_len, MIN_SIZE - right_offset, at_end); \
    else                                                                                 \
      NTSTORE(log_ + log_offset, src + src_offset, log_len);                             \
    if (write_back_) memcpy(dst + dst_offset, src + src_offset, log_len);                \
    PRINT("ntstore(%p, %p, %lu)", log_ + log_offset, src, log_len);                      \
  }                                                                                      \
  log_bitmap(blog,boplog,&blog_index,log_entry->bitmap,left_index,1);                    \
  left_index ++;                                                                         \
  PRINT("WRITE_SMALL_SIZE len = %d\n",log_len);                                                          \
} while(0)

#define WRITE_RIGHT_BLOCK(right_index,log_entry,right_offset,dst,dst_offset,log_,log_offset \
        ,src,src_offset,log_len,at_end,blog,boplog,blog_index,write_back_)                  \
do {                                                                                        \
  PRINT("WRITE_RIGHT_BLOCK");                                                               \
  if (test_bit(right_index,log_entry->bitmap)) {                                            \
    write_end(dst + dst_offset + log_len - right_offset, src + log_len - right_offset, right_offset, \
              log_ + log_offset + log_len, MIN_SIZE - right_offset, at_end);                \
    PRINT("right block: ntstore(%p, %p, %d)", dst + dst_offset + log_len - right_offset, src + log_len - right_offset, right_offset); \
  } else {                                                                                  \
    write_end(log_ + log_offset + log_len - right_offset, src + log_len - right_offset, right_offset, \
              dst + dst_offset + log_len, MIN_SIZE - right_offset, at_end);                 \
    if (write_back_) {memcpy(dst + dst_offset + log_len - right_offset, src + log_len - right_offset, right_offset);}\
    PRINT("right block log: ntstore(%p, %p, %d)", log_ + log_offset + log_len - right_offset,  src + log_len - right_offset, right_offset); \
  }                                                                                         \
  log_bitmap(blog,boplog,&blog_index,log_entry->bitmap,right_index,1);                      \
  right_index --;                                                                           \
  PRINT("WRITE_SMALL_SIZE len = %d\n",right_offset);                                                          \
} while(0)

#define WRITE_LEFT_BLOCK(left_index,log_entry,left_offset,dst,dst_offset,log_,log_offset   \
        ,src,src_offset,log_len,blog,boplog,blog_index,write_back_)                        \
do {                                                                                       \
  PRINT("WRITE_LEFT_BLOCK len = %d\n", MIN_SIZE - left_offset);                           \
  if (test_bit(left_index,log_entry->bitmap)) {                                            \
    PRINT("Bit setted");                                                                   \
    NTSTORE(dst + dst_offset - left_offset, log_ + log_offset - left_offset, left_offset); \
    NTSTORE(dst + dst_offset, src, MIN_SIZE - left_offset);                                \
    PRINT("left block: ntstore(%p, %p, %d)", dst + dst_offset - left_offset,  log_ + log_offset - left_offset, left_offset); \
    PRINT("left block: ntstore(%p, %p, %d)", dst + dst_offset, src,  MIN_SIZE - left_offset); \
  } else {                                                                                 \
    PRINT("log = %p, log_offset = %lu", log_ + log_offset, log_offset);                    \
    NTSTORE(log_ + log_offset - left_offset, dst + dst_offset - left_offset, left_offset); \
    PRINT("left block log: ntstore(%p, %p, %d)", log_ + log_offset - left_offset, dst + dst_offset - left_offset, left_offset); \
    if (write_back_) memcpy(dst + dst_offset - left_offset, log_ + log_offset - left_offset, left_offset);\
    NTSTORE(log_ + log_offset, src, MIN_SIZE - left_offset);                               \
    if(write_back_)  memcpy(dst + dst_offset, src, MIN_SIZE - left_offset);                \
    PRINT("left block log: ntstore(%p, %p, %d)", log_ + log_offset, src, MIN_SIZE - left_offset); \
  }                                                                                        \
  log_bitmap(blog,boplog,&blog_index,log_entry->bitmap,left_index,1);                      \
  left_index ++;                                                                           \
  dst_offset += (MIN_SIZE - left_offset);                                                  \
  log_offset += (MIN_SIZE - left_offset);                                                  \
  src_offset += (MIN_SIZE - left_offset);                                                  \
} while (0)

#define WRITE_MIDDLE_BLOCK(left_index,next,log_entry,right_index,dst,dst_off_,log_,log_offset \
        ,src,src_offset,log_len,blog,boplog,blog_index,write_back_)                        \
do {                                                                                       \
  PRINT("WRITE_MIDDLE_BLOCK");                                                             \
  int length;                                                                              \
  if (test_bit(left_index,log_entry->bitmap)) {                                            \
    bitmap = ~(~0UL >> (BITS_PER_LONG - left_index - 1) | log_entry->bitmap[0]);           \
    next = __ffs(bitmap);                                                                  \
    next = (next > right_index + 1 || next == 0 || bitmap == 0) ? right_index + 1 : next;   \
    length = next - left_index;                                                            \
    NTSTORE(dst + dst_off_, src + src_offset, length * MIN_SIZE);                           \
    PRINT("middle block: ntstore(%p, %p, %d)", dst + dst_off_, src + src_offset, length * MIN_SIZE); \
  } else {                                                                                 \
    bitmap = ~0UL << left_index & log_entry->bitmap[0];                                    \
    next = __ffs(bitmap);                                                                  \
    next = (next > right_index + 1 || next == 0 || bitmap == 0) ? right_index + 1 : next;   \
    length = next - left_index;                                                            \
    NTSTORE(log_ + log_offset, src + src_offset, length * MIN_SIZE);                       \
    PRINT("middle block log: ntstore(%p, %p, %d)", log_ + log_offset, src + src_offset, length * MIN_SIZE); \
    if (write_back_) memcpy(dst + dst_off_, src + src_offset, length * MIN_SIZE);           \
  }                                                                                        \
  log_bitmap(blog,boplog,&blog_index,log_entry->bitmap,left_index,length);                 \
  dst_off_ += length * MIN_SIZE;                                                         \
  log_offset += length * MIN_SIZE;                                                         \
  src_offset += length * MIN_SIZE;                                                         \
  PRINT("WRITE_MIDDLE_BLOCK len = %d\n", length * MIN_SIZE);                               \
} while (0)

/* ALONE: the thread has the reader-writer lock for writing already, and keeps it. */
static ssize_t write_part(mmio_t *mmio, int fd, off_t offset, const void *buf, off_t len, unsigned long tid, bool alone) {
  PRINT("tid = %d\n", tid);
  PRINT("mmio=%p, offset=%ld, buf=%p, len=%ld\n", mmio, offset, buf, len); 
  /*
   * Acquire the reader-locks of the mmio.
   */
  if (__glibc_likely(!alone))
    bravo_read_lock(&mmio->rwlock);
  PRINT("mmio->start=%p mmio->end=%p mmio->start + offset + len = %p, offset=%ld len=%ld", mmio,mmio->end,mmio->start+offset+len,offset,len);
  // printf("mmio = %p mmio->start=%p mmio->end=%p mmio->start + offset + len = %p, offset=%ld len=%ld\n", &mmio->lock, mmio->start,mmio->end,mmio->start+offset+len,offset,len);
  if (__glibc_unlikely(check_expend(mmio, offset, len))) {
    PRINT("mmio->start=%p mmio->end=%p mmio->start + offset + len = %p, offset=%ld len=%ld", mmio->start,mmio->end,mmio->start+offset+len,offset,len);
    // printf("mmio->start=%p mmio->end=%p mmio->start + offset + len = %p, offset=%ld len=%ld", mmio->start,mmio->end,mmio->start+offset+len,offset,len);
    int s = alone ? grow(mmio, fd, offset + len) : expend_mmio(mmio, fd, offset, len);
    if (__glibc_unlikely(s != 0)) {
      if (!alone)
        bravo_read_unlock(&mmio->rwlock);
      errno = s;
      return -1;
    }
    PRINT("mmio = %p mmio->start = %p mmio->end = %p", mmio, mmio->start, mmio->end);
    PRINT("mmio->start=%p mmio->end=%p mmio->start + offset + len = %p, offset=%ld len=%ld", mmio->start,mmio->end,mmio->start+offset+len,offset,len);
  }
  while (__glibc_unlikely(has_old_end(mmio, offset))) { /* the write leaves a hole behind the end of the file, so not ALONE */
    bravo_read_unlock(&mmio->rwlock);
    bravo_write_lock(&mmio->rwlock);
    if (has_old_end(mmio, offset))
      clear_old_end(mmio);
    bravo_write_unlock(&mmio->rwlock);
    bravo_read_lock(&mmio->rwlock);
  }
  PRINT("fd = %d mmio->end - mmio->start = %ld\n", fd, mmio->end - mmio->start);
  Log* blog;
  bitmap_Op_log boplog[MAX_BITMAP_NUMBER];
  int blog_index = 0;     
  SET_META_LOG(blog,boplog,mmio,offset,len,tid);
  void *dst, *src = (void*)buf;
  off_t off= offset, dst_offset;
  off_t ret = 0;
  log_table_t *table, *subtree = NULL;  
  log_table_t *prev_table = mmio->radixlog.prev_table;
  bool large_size = false;
  unsigned long log_offset = 0, log_len = 0, index = 0;
  log_size_t log_size;

  int tries = 0;
  bool fgl = (mmio->policy_l == FINELOCK);
  if (!fgl) {
    SET_FULLLOCK(&(mmio->lock),&tries);
  } else {
    //while (mmio->lock) PRINT("fd = %d lock = %d\n",fd ,mmio->lock);
  }
  if (prev_table->offset <= (unsigned long)offset && prev_table->offset + TABLE_SIZE[prev_table->type] >= (unsigned long)(offset + len)) {       
    PRINT("prev_table->offset = %d length = %d", prev_table->offset, TABLE_SIZE[prev_table->type]);
    subtree = prev_table;                                                                                        
  } else {
    if (prev_table->index!=63 && prev_table->offset + TABLE_SIZE[prev_table->type] <= (unsigned long)offset && prev_table->offset + 2 * TABLE_SIZE[prev_table->type] >= (unsigned long)(offset + len)) {
      PRINT("use next prev_table %d", prev_table->type);
      log_table_t* next = get_table_entry(prev_table->parent,prev_table->index + 1);
      use_table(prev_table->parent, prev_table->index + 1);
      subtree = next;
    } else {
      PRINT("use new table");
    }
  } 
  subtree = subtree ? subtree : mmio->radixlog.skip;
  //subtree = mmio->radixlog.skip;
  table = subtree;
  PRINT("subtree = %p table->type = %d",table,table->type);
  GET_NEXT_TABLE(table,subtree,dst,dst_offset,off,len,IWLOCK);
  PRINT("table = %p table->type = %d subtree = %p",table, table->type, subtree);
    
  dst = mmio->start;
  dst_offset = off;
  bool write_back = (mmio->policy_g == READOPT);

  while (len > ret) {   
    unsigned long dst_off = dst_offset;
    table = subtree;
    while (table->type >= TABLE) {
      log_size = TABLE_SIZE[NEXT_TABLE_TYPE(table->type)];
      log_offset = off & (log_size - 1);
      log_len = log_size - log_offset > (unsigned long)(len-ret) ? (unsigned long)(len-ret) : log_size - log_offset;                                           
      index = get_table_index(off, table->type);
      PRINT("index = %d",index);                           
      //if (table->type == TABLE || log_len > TABLE_SIZE[table->type - 2])
      if (table->type <= LMD && (table->type == TABLE || log_len > TABLE_SIZE[table->type - 1]) )
        break;  
      log_table_t *next = get_table_entry(table, index); /* before the bit says that it is there */
      use_table(table, index);
      if (fgl) lock_table(table,index,IWLOCK);
      PRINT("table = %p subtree = %p test bit bitmap = %d test valid = %d",table, subtree, test_bit(3, table->bitmap),test_bit(3, table->bitmap_valid));
      table = next;
    }
    PRINT("table = %p",table);
    PRINT("index = %lu, table->type = %d log_len = %lu", index, table->type, log_len);
    if (table->type > LMD)
      HANDLE_ERROR("Larger Write!");
    if (table->type > TABLE) {    
      large_size = true;
      WRITE_LARGE_SIZE(table,index,dst,dst_offset,src,log_len,blog,boplog,blog_index,fgl,write_back);
    } else {
      PRINT("log_entry = %p",table->entries[index]);
      idx_entry_t* log_entry = get_page_entry(table,index);
      PRINT("log_entry = %p", log_entry);
      PRINT("log = %p", log_entry->log);
      void* log_ = log_entry->log;
      if (log_len == PAGE_SIZE) {
        //call_number[2]++;
        //gettimeofday(&tv_begin[2], NULL);
        // printf("write 1\n"); fflush(stdout);
        WRITE_PAGE(table,index,log_,dst,dst_offset,src,blog,boplog,blog_index,fgl,write_back);
        // printf("write 2\n"); fflush(stdout);
        //gettimeofday(&tv_end[2], NULL);
        //runtime_us[2]+=((tv_end[2].tv_sec - tv_begin[2].tv_sec) * 1000000 + tv_end[2].tv_usec - tv_begin[2].tv_usec);
      } else {
        if (fgl) {
          SET_FULLLOCK(&(table->lock[index]),&tries);
        }
        /* asked for with the block locked: another thread that has written behind this has made the file longer before */
        bool at_end = mmio->fsize <= off + (off_t)log_len;
        log_lock(boplog,&blog_index,log_entry,-1);
        boplog[blog_index].table = table; 
        boplog[blog_index].index = index;  
        if (!test_bit(index,table->bitmap)) {
          if (!test_bit(index,table->bitmap_valid)) {
            if (!bitmap_empty(log_entry->bitmap,PTRS_PER_PAGE))
              bitmap_clear(log_entry->bitmap,0,PTRS_PER_PAGE);
          } else {
            unsigned long tmp = ~(log_entry->bitmap[0]);
            if (!bitmap_empty(&tmp,PTRS_PER_PAGE))
              bitmap_set(log_entry->bitmap,0,PTRS_PER_PAGE);
          }
          turn_bits(table->bitmap,index,1,fgl);
          //FLUSH(table->bitmap,BYTE_PER_LONG);
          PRINT("set index = %lu of table->type = %d", index, table->type);
        }
        PRINT("table = %p bitmap = %lu bitmap_valid = %lu",table, table->bitmap[0], table->bitmap_valid[0]);
        int left_index = log_offset / MIN_SIZE;
        int right_index = (log_offset + log_len - 1) / MIN_SIZE;
        unsigned int left_offset = log_offset % MIN_SIZE, right_offset = (log_offset + log_len) % MIN_SIZE;
        unsigned long bitmap;
        unsigned long src_offset = 0;
        
        //lock_entry(log_entry,left_index,right_index,WLOCK);
        //log_lock(boplog,&blog_index,log_entry,0);  
        /*Deal with the left most and right most half block*/
        PRINT("log_offset = %lu, log_len = %lu", log_offset, log_len); 
        PRINT("left_index = %d, left_offset = %d, right_index = %d, right_offset = %d", left_index, left_offset, right_index, right_offset); 
        if (left_index == right_index) {
          WRITE_SMALL_SIZE(left_index,log_entry,left_offset,dst,dst_off,log_,log_offset,src,src_offset,log_len,at_end,blog,boplog,blog_index,write_back);
        } else {
          if (right_offset) {
            WRITE_RIGHT_BLOCK(right_index,log_entry,right_offset,dst,dst_off,log_,log_offset,src,src_offset,log_len,at_end,blog,boplog,blog_index,write_back); 
          }
          if (left_offset) {
            WRITE_LEFT_BLOCK(left_index,log_entry,left_offset,dst,dst_off,log_,log_offset,src,src_offset,log_len,blog,boplog,blog_index,write_back); 
          }
        }
        /*Deal with the middle blocks*/
        PRINT("left_index = %d, right_index = %d", left_index, right_index); 
        int next;      
        while (left_index <= right_index) {
          WRITE_MIDDLE_BLOCK(left_index,next,log_entry,right_index,dst,dst_off,log_,log_offset,src,src_offset,log_len,blog,boplog,blog_index,write_back);
          left_index = next;
        }
        PRINT("table = %p bitmap = %lu bitmap_valid = %lu",table, table->bitmap[0], table->bitmap_valid[0]);
      } 
    }
    PRINT("Write %lu %ld",log_len,off); 
    ret += log_len;
    off += log_len;
    PRINT("dst_offset = %d",dst_offset);
    dst_offset += log_len;
    src += log_len;
  }
  //NTSTORE(mmio->start + offset,src,len);
  //if (offset > 1*len) NTSTORE(mmio->start + offset - 1*len, src, len*1); else NTSTORE(mmio->start + offset  +len, src, len*1);
  if (subtree != prev_table) {
    __sync_bool_compare_and_swap(&mmio->radixlog.prev_table,prev_table,subtree);
  }
  prev_table = mmio->radixlog.prev_table;
  PRINT("large_size = %d",large_size);
  while (large_size && subtree!=prev_table && prev_table->offset >= (unsigned long)offset && prev_table->offset + TABLE_SIZE[prev_table->type] <= (unsigned long)(offset + len)) { 
    __sync_bool_compare_and_swap(&mmio->radixlog.prev_table,prev_table,subtree);
    prev_table = mmio->radixlog.prev_table;
  }
  PRINT("table = %p bitmap = %lu bitmap_valid = %lu",table, table->bitmap[0], table->bitmap_valid[0]);
  PRINT("fsize = %ld offset = %ld ret = %ld",mmio->fsize,offset,ret); 

  blog->checksum += (tid + mmio->ino + mmio->fsize + offset + len);
  for (int i = 0; i < blog_index; i++) 
    blog->checksum += blog->bitmap[i];
  blog->len = len;
  
  if (blog_index <=2)
    FLUSH(blog,sizeof(*blog)/2);
  else
    FLUSH(blog,sizeof(*blog));
  
  FENCE();
  PRINT("mfence");
  PRINT("blog_index = %d\n",blog_index); 
  
  /* From here on the write counts. This comes after everything else, for the program may end at any place, see exit. */
  for (int i = 0; i <= blog_index; i++) {
    PRINT("i = %d bitmap = %p start = %d, nbits = %d",i, boplog[i].bitmap,boplog[i].start,boplog[i].nbits);
    turn_bits(boplog[i].bitmap,boplog[i].start,boplog[i].nbits,fgl && boplog[i].type >= TABLE);
    if (boplog[i].type >= TABLE)
      forget_lines(boplog[i].locked_entry,boplog[i].start,boplog[i].nbits,fgl);
    FLUSH(boplog[i].bitmap,sizeof(*boplog[i].bitmap));
  }
  /* Other threads may make the file longer at the same time: the greatest length counts. */
  for (off_t old = mmio->fsize; old < offset + ret; old = mmio->fsize)
    if (__sync_bool_compare_and_swap(&mmio->fsize, old, offset + ret)) {
      PRINT("update mmio->fsize=%lu ret = %lu", offset + ret,ret);
      break;
    }

  PRINT("before unlock\n");
  if (fgl) {
    for (int i = 0; i <= blog_index; i++) {
      if (boplog[i].type >= TABLE) {
        log_table_t* table = (log_table_t*)boplog[i].locked_entry;
        PRINT("table = %p start = %u end = %u",table,boplog[i].start,boplog[i].start + boplog[i].nbits);
        for (unsigned int j = boplog[i].start; j < boplog[i].start + boplog[i].nbits; j++) {
          PRINT("tid = %d unlock %p %d\n", tid, table, j);
          CLEAN_FULLLOCK(&(table->lock[j]));
        }
      } else if (boplog[i].type == 0){
        //unlock_entry((idx_entry_t*)boplog[i].locked_entry,boplog[i].start,boplog[i].start+boplog[i].nbits - 1,WLOCK);
      } else {
          PRINT("tid = %d unlock2 %p %d\n", tid, table,boplog[i].index);
        log_table_t* table = (log_table_t*)boplog[i].table;
        CLEAN_FULLLOCK(&(table->lock[boplog[i].index]));
      }
    }
  } else {
    CLEAN_FULLLOCK(&(mmio->lock));
  }
  PRINT("end write fd = %d fgl = %d\n",fd, fgl); 
  /*
  if (mmio->ref > 1) {
    increase_counter(&mmio->write);
    increase_size(&mmio->write_size,len);
  } else {
  */
    mmio->write++;
    mmio->write_size += len;
  //}
  blog->len = 0;
  //FLUSH(blog,sizeof(*blog));
  //FLUSH(&(blog->len),sizeof(blog->len));
  FENCE();
  /*
   * Release all writer-locks.
   */
  PRINT("mmio->write = %d mmio->read = %d",mmio->write,mmio->read);
  if (mmio->policy_g == READOPT && mmio->write >= 100) { /* threads count together, and none may see it at exactly 100 */
    //int write_size = (1.0 * mmio->write_size / mmio->write);
    //int size = ceil(log(write_size)/log(2));
    //int size = ceil(log2((1.0 * mmio->write_size / mmio->write)));
    //double thres = size > 10 ? 1 - (size - 10) * 0.1 : 1; 
    //PRINT("thres = %f", thres);
    mmio->policy_g = WRITEOPT;
    PRINT("change to write opt");
  }
  if (__glibc_likely(!alone))
    bravo_read_unlock(&mmio->rwlock);
  return (ssize_t)ret;
}

/*
 * How much of a write fits into one entry of the metadata log. That has room for MAX_BITMAP_NUMBER bitmaps: one for every
 * table and one for a part of a block at either end.
 */
static inline off_t part_for_one_entry(off_t offset, off_t len) {
  const off_t size = TABLE_SIZE[TABLE], tables = (offset + len - 1) / size - offset / size + 1;
  const int first = offset % PAGE_SIZE != 0, last = (offset + len) % PAGE_SIZE != 0;
  off_t whole = MAX_BITMAP_NUMBER - first; /* tables, up to the end of one of them */

  if (__glibc_likely(tables + first + last <= MAX_BITMAP_NUMBER))
    return len;
  if (whole > tables - 1)
    whole = tables - 1;
  return (offset / size + whole) * size - offset;
}

static ssize_t write_parts(mmio_t *mmio, int fd, off_t offset, const void *buf, off_t len, unsigned long tid, bool alone) {
  off_t ret = 0;

  while (len > ret) {
    ssize_t written = write_part(mmio, fd, offset + ret, buf + ret, part_for_one_entry(offset + ret, len - ret), tid, alone);

    if (written < 0)
      return ret > 0 ? ret : -1;
    ret += written;
  }
  return ret;
}

/* A write of up to 1.75 MB is always atomic. A longer one may take several entries, and then each of its parts is. */
ssize_t mmio_write_mgl(mmio_t *mmio, int fd, off_t offset, const void *buf, off_t len, unsigned long tid) {
  return write_parts(mmio, fd, offset, buf, len, tid, false);
}

/*
 * Writes at the end of the file, wherever that is now, and says in *OFFSET where that was. Nobody else may use the file
 * meanwhile: another write there would be lost, and a file that becomes shorter would get a hole.
 */
ssize_t mmio_append(mmio_t *mmio, int fd, off_t *offset, const void *buf, off_t len, unsigned long tid) {
  ssize_t ret;

  if (len == 0)
    return 0;
  bravo_write_lock(&mmio->rwlock);
  *offset = mmio->fsize;
  ret = write_parts(mmio, fd, *offset, buf, len, tid, true);
  bravo_write_unlock(&mmio->rwlock);
  return ret;
}

/* The lowest table that has all of the range, or the one above it if the range is a whole table */
static inline log_table_t *find_table(log_table_t *table, unsigned long offset, unsigned long len) {
  while (table->type > TABLE) {
    unsigned long index = get_table_index(offset, table->type);

    if (index != get_table_index(offset + len - 1, table->type) || len == TABLE_SIZE[NEXT_TABLE_TYPE(table->type)])
      break;
    lock_table(table, index, IRLOCK);
    table = get_table_entry(table, index);
  }
  return table;
}

/*
 * Locks all blocks of a range for reading, in the order in which a write locks its blocks, or releases them. A table that
 * is not there yet is made, so that a write that needs it has to wait.
 */
static void lock_blocks(mmio_t *mmio, unsigned long offset, unsigned long len, bool lock) {
  const unsigned long end = offset + len;
  int tries = 0;

  offset -= offset % PAGE_SIZE;
  while (offset < end) {
    log_table_t *table = mmio->radixlog.skip;

    while (table->type > TABLE) {
      unsigned long index = get_table_index(offset, table->type);
      log_table_t *next = table->entries[index];

      table = next != NULL ? next : get_table_entry(table, index);
    }
    for (unsigned long index = get_table_index(offset, TABLE); index < PTRS_PER_TABLE && offset < end; index++) {
      if (lock)
        SET_READLOCK(&table->lock[index], &tries);
      else
        CLEAN_READLOCK(&table->lock[index]);
      offset += PAGE_SIZE;
    }
  }
}

ssize_t mmio_read_mgl(mmio_t *mmio, int fd, off_t offset, void *buf, size_t len) {
  /*
   * Acquire the reader-locks of the mmio.
   */
  bravo_read_lock(&mmio->rwlock);
  /*
   * Check the file size to see if the requested read is possible.
   */
  const off_t fsize = *(volatile off_t *)&mmio->fsize; /* once: it can become longer at any time, and BUF does not */
  if (__glibc_unlikely(offset >= fsize || len > (size_t)(fsize - offset))) {
    PRINT("the requested length %ld + %lu exceeds the file size %ld.",
          offset,len,fsize);
    len = fsize > offset ? fsize - offset : 0;
    PRINT("the reset length = %lu",len);
    if (len == 0) {
      PRINT("Empty file, return");
      bravo_read_unlock(&mmio->rwlock);
      return 0;
    }
  }
  /*
   * Perform the read
   */                     
  PRINT("mmio_read_mgl start fd = %d", fd);
  log_table_t *prev_table = NULL;
  int tries = 0;
  bool finelock = (mmio->policy_l == FINELOCK);
  if (finelock)
    lock_blocks(mmio, offset, len, true);
  else
    SET_READLOCK(&mmio->lock, &tries);
  /* Asked for with the locks held: the policy has changed before the first write that is not in the file as well. */
  bool readopt = (mmio->policy_g == READOPT);
  if (!readopt) {
    prev_table = mmio->radixlog.prev_table;
    PRINT("fd = %d prev_table = %p prev_table->type = %d",fd, prev_table, prev_table->type);
    if (prev_table->offset <= (unsigned long)offset && prev_table->offset + TABLE_SIZE[prev_table->type] >= (unsigned long)(offset + len)) {
      PRINT("use prev_table offset = %d", offset);
    } else if (prev_table->index!=63 && prev_table->offset + TABLE_SIZE[prev_table->type] <= (unsigned long)offset && prev_table->offset + 2 * TABLE_SIZE[prev_table->type] >= (unsigned long)(offset + len)) {
      prev_table = get_table_entry(prev_table->parent,prev_table->index + 1);
    } else {
      prev_table = find_table(mmio->radixlog.skip, offset, len);
      PRINT("new prev_table = %p prev_table->type = %d prev_table->offset = %d",prev_table, prev_table->type, prev_table->offset);
    }
  }

  void *dst = (void *)buf, *src;
  off_t off = offset, src_offset;
  size_t ret = 0;
  //if (bitmap_empty(prev_table->bitmap,PTRS_PER_TABLE) && bitmap_empty(prev_table->bitmap_valid,PTRS_PER_TABLE)) {
  if (readopt) {
    PRINT("memcpy(%p,%p,%lu)",buf,mmio->start + offset, len);
    memcpy(buf,mmio->start + offset, len);
    ret = len;
    PRINT("len = %d ret = %d",len, ret);
  }
  unsigned long index, log_offset, log_len;     
  log_table_t *table;
  log_size_t log_size;
  PRINT("Begin read offset = %d fd = %d\n", offset, fd); 
  while (len > ret) {
    src = mmio->start;   
    src_offset = off;   
    table = prev_table;
    PRINT("prev_table->type = %d table->index = %d table->parent = %p",prev_table->type, prev_table->index, prev_table->parent);
    //table = mmio->radixlog.skip;
    PRINT("off = %ld, table->type = %d index = %d first = %d second = %d",off, table->type, (off >> LMD_SHIFT)&(PTRS_PER_TABLE - 1), (off >> LMD_SHIFT), PTRS_PER_TABLE - 1);
    index = get_table_index(off,table->type);
    PRINT("table = %p index = %d test bit bitmap = %d test valid = %d",table, index, test_bit(index, table->bitmap),test_bit(index, table->bitmap_valid));
    while (table->type > TABLE && (test_bit(index,table->bitmap) || test_bit(index,table->bitmap_valid))) {
      GET_NEXT_LEVEL_TABLE(table,off);     
      if (table->log != NULL && test_bit(table->index,table->parent->bitmap_valid)) {
        src_offset = off & (TABLE_SIZE[table->type] - 1);
        src = table->log;
      }
      index = get_table_index(off,table->type);
    }
    PRINT("table = %p table->type = %d table->index = %d",table, table->type, table->index);
    if (table->type > LMD && src != mmio->start)
      HANDLE_ERROR("Larger Read! table->type = %d",table->type);     
    log_size = TABLE_SIZE[NEXT_TABLE_TYPE(table->type)];
    if (table->type > TABLE || (table->type == TABLE && !((test_bit(index,table->bitmap) || test_bit(index,table->bitmap_valid))))) {
      unsigned long log_index1 = find_first_bit_from_index(table->bitmap,PTRS_PER_TABLE,index);
      unsigned long log_index2 = find_first_bit_from_index(table->bitmap_valid,PTRS_PER_TABLE,index);
      unsigned long log_index = log_index1 > log_index2 ? log_index2 : log_index1;
      if (log_index == index) /* another thread has just taken this table into use, for other blocks than ours */
        continue;
      PRINT("index = %lu, log_index = %lu src_offset = %lu len - ret = %lu",index, log_index, src_offset, len-ret);
      log_len = (log_index - index) * log_size - (off & (log_size - 1)); /* up to the beginning of that block */
      if (log_len > len - ret) log_len = len - ret;
      memcpy(dst, src + src_offset, log_len);
      PRINT("memcpy(%p,%p,%lu)",dst, src + src_offset, log_len);
    } else {      
      log_offset = off & (log_size - 1);
      log_len = log_size - log_offset > (len - ret) ? (len - ret) : log_size - log_offset;
      PRINT("log_offset = %lu log_len = %lu", log_offset, log_len); 
      void* log_;
      PRINT("index = %lu",index);
      idx_entry_t* log_entry = get_page_entry(table,index);
      log_ = log_entry->log;
      PRINT("index = %lu bitmap seted = %d valid bitmap seted = %d",index,test_bit(index,table->bitmap),test_bit(index,table->bitmap_valid));
      if (test_bit(index,table->bitmap)) {
        int left_index = log_offset / MIN_SIZE;
        int right_index = (log_offset + log_len - 1) / MIN_SIZE;
        unsigned int left_offset = log_offset % MIN_SIZE, right_offset = (log_offset + log_len) % MIN_SIZE, len, next;
        unsigned long bitmap;
        unsigned long dst_offset = 0;
        
        PRINT("left_index = %d right_index = %d left_offset = %u right_offset= %u", left_index, right_index, left_offset, right_offset); 
        PRINT("bitmap = %p",log_entry->bitmap);
        if (test_bit(left_index,log_entry->bitmap)) {
          PRINT("bit seted");
          if (left_index == right_index) {
            memcpy(dst, log_ + log_offset, log_len);
            PRINT("memcpy(%p,%p,%lu)",dst, log_ + log_offset, log_len);
          } else {
            if (left_offset != 0) {
              PRINT("memcpy(%p,%p,%lu)",dst, log_ + log_offset, MIN_SIZE - left_offset);  
              memcpy(dst, log_ + log_offset, MIN_SIZE - left_offset);  
            } 
          }
        } else {
          PRINT("bit not seted");
          if (left_index == right_index) {
            memcpy(dst, src + src_offset, log_len);
            PRINT("memcpy(%p,%p,%lu)",dst, src + src_offset, log_len);
          }
          else {
            if (left_offset != 0) {
              PRINT("memcpy(%p,%p,%lu)",dst, src + src_offset, MIN_SIZE - left_offset);
              memcpy(dst, src + src_offset, MIN_SIZE - left_offset);
            }
          }
        }

        if (left_index != right_index && right_offset != 0) {
          if (test_bit(right_index,log_entry->bitmap)) {
              PRINT("bit seted");
              PRINT("memcpy(%p,%p,%lu)",dst + log_len - right_offset, log_ + log_offset + log_len - right_offset, right_offset);  
              memcpy(dst + log_len - right_offset, log_ + log_offset + log_len - right_offset, right_offset);  
          } else {
              PRINT("bit not seted");
              PRINT("memcpy(%p,%p,%lu)",dst + log_len - right_offset, src + src_offset + log_len - right_offset, right_offset);
              memcpy(dst + log_len - right_offset, src + src_offset + log_len - right_offset, right_offset);
          }
        }

        if (left_index == right_index) 
          left_index++;
        if (left_offset != 0) {
            left_index++;        
            dst_offset += (MIN_SIZE - left_offset);
            log_offset += (MIN_SIZE - left_offset);
            src_offset += (MIN_SIZE - left_offset); 
          }
        if (right_offset != 0)
          right_index--;

        while (left_index <= right_index) {
          if (test_bit(left_index,log_entry->bitmap)) {
            PRINT("bit seted"); 
            bitmap = ~(~0UL >> (BITS_PER_LONG - left_index - 1) | log_entry->bitmap[0]);
            next = __ffs(bitmap);
            next = (next > (unsigned long)right_index + 1 || next == 0 || bitmap == 0) ? (unsigned long)right_index + 1 : next;
            len = next - left_index;
            memcpy(dst + dst_offset, log_ + log_offset, len * MIN_SIZE);
            PRINT("memcpy(%p,%p,%u)",dst + dst_offset, log_ + log_offset, len * MIN_SIZE);
          } else {
            PRINT("bit not seted");
            bitmap = ~0UL << left_index & log_entry->bitmap[0];
            next = __ffs(bitmap);
            next = (next > (unsigned long)right_index + 1 || next == 0 || bitmap == 0) ? (unsigned long)right_index + 1 : next;
            len = next - left_index;
            memcpy(dst + dst_offset, src + src_offset, len * MIN_SIZE);
            PRINT("memcpy(%p,%p,%u)",dst + dst_offset, src + src_offset, len * MIN_SIZE);
          }
          dst_offset += len * MIN_SIZE;
          log_offset += len * MIN_SIZE;     
          src_offset += len * MIN_SIZE;     
          left_index = next;
        }
      } else {
        memcpy(dst, log_ + log_offset, log_len);
        PRINT("memcpy(%p,%p,%lu)",dst,  log_ + log_offset, log_len);
      }
    }
    PRINT("Read %lu from %ld",log_len,off); 
    ret += log_len;
    off += log_len;
    dst += log_len;
  }
  /*
  if (mmio->ref > 1) {
    increase_counter(&mmio->read);
    increase_size(&mmio->read_size,len);
  } else {
  */
    mmio->read++;
    mmio->read_size += len;
  //}
  if (finelock)
    lock_blocks(mmio, offset, len, false);
  else
    CLEAN_READLOCK(&mmio->lock);
 /*
   * Release the reader-lock of the mmio.
   */
  bravo_read_unlock(&mmio->rwlock);
  
  return len;
}
