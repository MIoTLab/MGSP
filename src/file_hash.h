#ifndef LIBNVMMIO_FILE_HASH_H
#define LIBNVMMIO_FILE_HASH_H

#include "mmio.h"
#include "file.h"

void init_file_hash(void);
mmio_t *get_mmio_hash(int fd, unsigned long dev, unsigned long ino, bool empty);
void delete_mmio_hash(int fd, file_t *file);

#endif /* LIBNVMMIO_FILE_HASH_H */
