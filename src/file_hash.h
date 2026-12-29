#ifndef LIBNVMMIO_FILE_HASH_H
#define LIBNVMMIO_FILE_HASH_H

#include "mmio.h"
#include "file.h"

void init_file_hash(void);
mmio_t *get_mmio_hash(int fd, int flags, unsigned long dev, unsigned long ino);
void delete_mmio_hash(int fd, file_t *file);

#endif /* LIBNVMMIO_FILE_HASH_H */
