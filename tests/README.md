# Tests

```bash
$ ./run.sh /mnt/pmem
```

[run.sh](run.sh) builds a library with small logs and runs every case in a process of its own, about a minute altogether. A
directory on any file system will do. The tests look at what a program reads back. They say nothing about what is left after a
power failure, for MGSP has no program that recovers its files.

| Program | What it does |
|---|---|
| [contents.c](contents.c) | One thread writes parts of a file, of many sizes and at any place, and compares the file with a copy in memory. With one descriptor MGSP has a lock for the file, with two it has one for every block. |
| [lengths.c](lengths.c) | Files that become shorter and longer, and holes, which must read as zeros |
| [calls.c](calls.c) | Calls that must not end the program: wrong descriptors, empty and very large writes, positions behind the end |
| [access.c](access.c) | Descriptors for reading only, for writing only and for appending, also of the same file, and what is not a regular file |
| [threads.c](threads.c) | Eight threads that write to blocks of the same tables, to parts of the same blocks, and behind the end, also of a file that has been cut; that open the file at the same moment; that read while others write, and one that writes while many others read |
| [reopen.c](reopen.c) | Many files, one after the other: what a file has used must be there for the next one |
| [ending.c](ending.c) | Programs that end without closing their files, also while other threads use them, and programs with children |
| [interrupt.c](interrupt.c) | Programs that the handler of a signal ends in the middle of any call (the variable `RUNS` says how many), and a handler that uses files itself |
| [names.c](names.c) | A program that exports names which MGSP uses inside itself |
| [lock.c](lock.c) | The reader-writer lock alone |
