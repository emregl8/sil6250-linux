obj-m += sil6250_sim.o
SIL6250_KERNEL_DIR ?= $(src)/../../../kernel
ccflags-y += -I$(SIL6250_KERNEL_DIR)
KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) KCFLAGS=-Werror modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
