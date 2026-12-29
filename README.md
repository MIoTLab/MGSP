# Multi-Granularity Shadow Paging

**Multi-Granularity Shadow Paging (MGSP)** is a novel crash consistency mechanism for direct access memory-mapped I/O (DAX-MMIO) on Non-Volatile Memory (NVM). MGSP introduces the concept of **shadow log**, combining the advantages of shadow paging and logging. The shadow log avoids the double-write problem by switching the roles of data blocks between redo and undo logs when needed. In addition, a multi-granularity strategy is designed to provide high-performance updating and locking for reducing runtime overhead, where strong consistency is preserved with a lock-free metadata log. 

MGSP is implemented based on [Libnvmmio](https://www.usenix.org/conference/atc20/presentation/choi). This artifact provides the source code of MGSP, the baseline [Libnvmmio](https://www.usenix.org/conference/atc20/presentation/choi), and the benchmark [FIO](https://github.com/axboe/fio), along the scripts to compile the code and set up the underlying file system. We also provide the scripts to run the evaluation.

## Artifact Structure
```
MGSP
├──evaluation
│   ├── fio
│   │   ├── result
│   |   ├── script
│   │   ├── src
│   |   └── README.md
│   ├── libnvmmio
│   │   └── src
│   ├── ext4_config.sh
│   └── nova_config.sh
├── src
├── tests
├── LICENSE
└── README.md
```
## Prerequisites
### Hardware
* Inter Optane DC Persistent Memory (PM) and Intel Xeon CPU  
Our testbed is equipped with 4 Inter DCPMM 200 Series (512GB) and 2 Intel Xeon Gold 5317 (2.6GHz, 24 cores). If the PM device is not available, you can use the DRAM emulated PM device. Please refer to the [here](https://www.intel.com/content/www/us/en/developer/articles/training/how-to-emulate-persistent-memory-on-an-intel-architecture-server.html) for more details. 32GB DRAM emulated PM is enough for MGSP. But the Libnvmmio may need more for the mul-threads workloads. You can change the workload size or the [configuration](evaluation/libnvmmio/src/config.h) of Libnvmmio if needed. 
### Software
* PMDK. We use [PMDK](https://pmem.io/pmdk/) to access the PM device. To install PMDK on Ubuntu, you can run the following command.
```bash
$ sudo apt install libpmem-dev
```
* Other dependencies. We use make and gcc to compile the source code. The numactl is used to bind the process to the specific CPU core.
```bash
$ sudo apt install gcc make numactl
```
The OS of our testbed is Ubuntu 18.04 with kernel 5.1.0. We choose this setting for comparsion with NOVA. 
## Compile and setup
### Compile the benchmark and source code
```bash
$ cd evaluation/fio/src
$ ./configure && make
$ cd ../../libnvmmio/src && make
$ cd ../../../src && make
```
On processors with AVX-512, ```make PMEM2=/path/to/libpmem2.a``` calls the copying function of PMDK directly instead of asking first what the processor can do. The function ```memmove_movnt_avx512f_clwb``` has to be visible in that static library.
### Set up the file system
```bash
$ cd evaluation
$ sudo ./ext4_config.sh
or 
$ sudo ./nova_config.sh
```  

Before set up the file system, please make sure that the ```/dev/pmem0``` device exists. It can be the real PM device or DRAM emulated PM device. The default monut point is ```/mnt/pmem```. If you want to change it, please modify the ```PMEM_PATH``` variable in the ```ext4_config.sh``` or ```nova_config.sh``` script and ```evaluation/script/run.sh```.  
Before setting up the NOVA, you need to install the NOVA kernel. Please refer to [NOVA](https://www.github.com/NVSL/linux-nova) for more details.

## Run the evaluation
```bash
$ cd evaluation/fio/script
$ sudo ./run_all.sh
```

These scripts will run the evaluation for MGSP, Ext4-DAX and Libnvmmio. The results will be stored in ```evaluation/fio/result```. For NOVA, you can run the same scripts with ```NOVA``` attached to the script name after setting up the kernel. For example, ```sudo ./run_all.sh NOVA```. Example results are provided in ```evaluation/fio/result/example_result```. See more details about the evaluation and experiment customization in ```evaluation/fio/README.md```.

## Use MGSP in other programs
MGSP takes over the files that a program opens with the flag ```O_ATOMIC``` (```01000000000```, see [libnvmmio.h](src/libnvmmio.h)), and leaves all others to the kernel:
```bash
$ LD_PRELOAD=/path/to/mgsp.so PMEM_PATH=/mnt/pmem ./your_app
```
* ```open```, ```read```, ```write```, ```pread```, ```pwrite```, ```lseek```, ```ftruncate```, ```fsync```, ```fdatasync```, ```fstat``` and ```close``` work on these files, also with several descriptors and threads. Other calls, such as ```mmap```, ```dup```, ```readv``` or ```fallocate```, and the functions of ```stdio.h``` go past MGSP and must not be used on them. A child made with ```fork``` can open files for MGSP too, but must not go on using those of its parent.
* A file that is opened only for writing must be readable as well, for it is mapped. Descriptors must be below 512; ```open``` fails with ```EMFILE``` if it would get another one.
* Every write is made durable before it returns, and ```fsync``` has nothing left to do. A write of up to 1.75 MB is one entry of the metadata log, a longer one takes several.
* A file can have up to 64 GiB. MGSP keeps its logs in ```PMEM_PATH``` and needs about 12 GiB there and 4 GiB of memory while the program runs, as set in [config.h](src/config.h). It writes all files back and ends the program if they are full, that is after 4 GiB of different blocks have been written in files that are open, or 128 GiB read.
* The logs are written back when a file is closed or the program ends, but not when it is killed, calls ```_exit``` or replaces itself with ```exec```. There is no program that recovers files after a crash, and the logs stay in ```PMEM_PATH/.libnvmmio-PID``` then. Every program that is started with this ```LD_PRELOAD``` makes logs of its own, a shell too, so set it for the one program that needs it.
* The handler of a signal may call ```exit```. If it uses a file itself the call fails with ```EDEADLK``` if it has interrupted another one on the same file. Opening, closing and writing new blocks needs memory, so a handler must not do that if it may have interrupted ```malloc```. It must not leave an interrupted call with ```siglongjmp```.

## Tests
```bash
$ cd tests && ./run.sh /mnt/pmem
```
See [tests/README.md](tests/README.md).

## Changes since the artifact of 2022
The published version is the commit ```1fa3453```. If you compare with MGSP please use the current one, since the older one can return old contents.
* **Contents.** Reads that begin inside a block or go across several, writes across tables of 256 KiB, the last 64 bytes of a block, holes, and files that have been made shorter are right now. Large writes no longer end the program.
* **Several descriptors.** A file with more than one descriptor has a lock for every block, as described in the paper; before, this was only so if threads opened the file at the same moment. Threads that write to the same table, make the file longer or open it together no longer lose writes, and closing the file no longer hangs.
* **Resources.** Files and threads give back their logs and tables when they end, so programs that open many files do not run out of them.
* **Programs.** Descriptors for reading, for writing only and for appending work, files are written back when a program ends without closing them, children leave the files of their parent alone, and errors are returned instead of ending the program. The library exports nothing but the functions that it takes over; before, it shared variables with programs that had the same names, and MySQL crashed when it started.

[Pull request #1](https://github.com/MIoTLab/MGSP/pull/1) has one commit for each of these defects.

## Contact
If you have any questions, please contact us at ```hc.du@my.cityu.edu.hk```.

## License
This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## Acknowledgments
* [Libnvmmio](https://www.usenix.org/conference/atc20/presentation/choi)
* [FIO](https://github.com/axboe/fio)
* [NOVA](https://www.github.com/NVSL/linux-nova)
* [PMDK](https://pmem.io/pmdk/)
