#include "file_hash.h"

#include <pthread.h>
#include <stdbool.h>
#include <string.h>

#include "allocator.h"
#include "config.h"
#include "debug.h"
#include "list.h"
#include "lock.h"
#include "mmio.h"

typedef struct hash_head_struct {
  pthread_mutex_t mutex;
  struct list_head head;
} hash_head_t;

typedef struct hash_node_struct {
  void *ptr;
  struct list_head list;
} hash_node_t;

extern struct fops_struct posix;

static hash_head_t file_hash[FILE_HASH_SIZE] = {
    0,
};

static inline int get_hash_index(unsigned long ino) {
  return ino % FILE_HASH_SIZE;
}

/*
 * The MMIO of a file that has just been opened, a new one if nobody else has the file open. All of this happens with the
 * list locked: threads that open a file at the same moment must get the same MMIO, and a file that is just being closed
 * has its length only after that. EMPTY: with O_TRUNC the file loses its contents. NULL if it cannot be mapped, for example
 * because there is no space, with the error in errno.
 */
mmio_t *get_mmio_hash(int fd, unsigned long dev, unsigned long ino, bool empty) {
  mmio_t *mmio;
  hash_node_t *hnode;
  struct stat statbuf;
  int index, s;

  index = get_hash_index(ino);
  PRINT("index = %d ino = %d",index, ino);
  /* Lock the list. */
  MUTEX_LOCK(&file_hash[index].mutex);

  if (!list_empty(&file_hash[index].head)) {
    LIST_FOR_EACH_ENTRY(hnode, &file_hash[index].head, list) {
      mmio = (mmio_t *)hnode->ptr;
      if (ino == mmio->ino && dev == mmio->dev) {
        s = allow_writing(mmio, fd);
        if (__glibc_likely(s == 0)) {
          mmio->ref++;
          set_lock_policy(mmio, FINELOCK);
          if (empty)
            mmio_truncate(mmio, fd, 0);
        }
        /* Unlock the list. */
        MUTEX_UNLOCK(&file_hash[index].mutex);
        if (__glibc_likely(s == 0))
          return mmio;
        errno = s;
        return NULL;
      }
    }
  }

  /* If the MMIO is not in the list, add a new one to the list. */
  mmio = NULL;
  if ((!empty || posix.ftruncate(fd, 0) == 0) && kernel_fstat(fd, &statbuf) == 0)
    mmio = get_new_mmio(fd, ino, statbuf.st_size);
  if (__glibc_unlikely(mmio == NULL)) {
    s = errno;
    MUTEX_UNLOCK(&file_hash[index].mutex);
    errno = s;
    return NULL;
  }
  mmio->dev = dev;
  mmio->ref = 1;
  FLUSH(mmio, sizeof(mmio_t));
  FENCE();
  hnode = (hash_node_t *)malloc(sizeof(hash_node_t));
  if (__glibc_unlikely(hnode == NULL)) {
    HANDLE_ERROR("malloc");
  }
  hnode->ptr = mmio;
  list_add(&hnode->list, &file_hash[index].head);

  PRINT("mmio = %p mmio->ref = %d",mmio, mmio->ref);
  /* Unlock the list. */
  MUTEX_UNLOCK(&file_hash[index].mutex);
  return mmio;
}

void delete_mmio_hash(int fd, file_t *file) {
  hash_node_t *hnode, *tmp;
  mmio_t *mmio;
  unsigned long ino;
  int index;

  ino = file->ino;
  index = get_hash_index(ino);
  PRINT("delete mmio hash");
  MUTEX_LOCK(&file_hash[index].mutex);

  if (!list_empty(&file_hash[index].head)) {
    LIST_FOR_EACH_ENTRY_SAFE(hnode, tmp, &file_hash[index].head, list) {
      mmio = (mmio_t *)hnode->ptr;
      if (mmio == file->mmio) {
        mmio->ref--;
        if (mmio->ref <= 0) {
          list_del(&hnode->list);
          free(hnode);
          release_mmio(mmio, fd);
        } else if (mmio->ref == 1) {
          set_lock_policy(mmio, FILELOCK);
        }
      }
    }
  }

  MUTEX_UNLOCK(&file_hash[index].mutex);
}

void init_file_hash(void) {
  int i, s;

  for (i = 0; i < FILE_HASH_SIZE; i++) {
    INIT_LIST_HEAD(&file_hash[i].head);
    s = pthread_mutex_init(&file_hash[i].mutex, NULL);
    if (s != 0) {
      HANDLE_ERROR("pthread_mutex_init");
    }
  }
  PRINT("OK");
}
