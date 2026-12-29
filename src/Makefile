CFLAGS = -W -Wall -fPIC -Wno-pointer-to-int-cast -Wunused-parameter -O3 $(EXTRA)

#CFLAGS = -W -Wall -fPIC -g -DDEBUG -Wno-pointer-to-int-cast

LDFLAGS = -Wl,-z,defs -ldl -lpthread -lpmem -lm

# make PMEM2=/path/to/libpmem2.a: as in our own measurements, for processors with AVX-512. The function of PMDK that
# copies is called directly, without asking first what the processor can do. It has to be visible in that library.
ifdef PMEM2
CFLAGS += -march=native -mclwb -mavx512f -DDIRECT_PMEM
LDFLAGS = -Wl,-z,defs $(PMEM2) -ldl -lpthread -lm
endif

TARGET = mgsp.so

OBJECTS = $(patsubst %.c, %.o, $(wildcard *.c))

all : $(TARGET)

$(TARGET) : $(OBJECTS) mgsp.map
	$(CC) -shared -Wl,--version-script=mgsp.map -o $@ $(OBJECTS) $(LDFLAGS)

clean :
	$(RM) $(OBJECTS) $(TARGET)
