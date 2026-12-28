DIRTYDUCK_VERSION := 0.1.16-414
VERBOSE ?= 0

KP_DIR ?= ../kpm_work/KPatch-Next
TARGET_COMPILE ?= aarch64-linux-gnu-

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld

CFLAGS := -Wall -Wextra -Wno-unused-parameter -ffreestanding -fno-builtin \
          -fno-tree-loop-distribute-patterns -mgeneral-regs-only -ffixed-x18 \
          -O2 -fno-PIC -fno-PIE -fno-unwind-tables \
          -fno-asynchronous-unwind-tables -fno-stack-protector -fno-common \
          -mno-outline-atomics -std=gnu99
CFLAGS += -DDIRTYDUCK_VERSION_VALUE=$(DIRTYDUCK_VERSION) \
          -DDIRTYDUCK_VERBOSE=$(VERBOSE)

INCLUDE_DIRS := . include patch/include linux linux/include \
                linux/security/selinux/include \
                linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

ifeq ($(VERBOSE),1)
OUT := dirtyduck_414_$(DIRTYDUCK_VERSION)-debug.kpm
else
OUT := dirtyduck_414_$(DIRTYDUCK_VERSION).kpm
endif

OBJDUMP := $(TARGET_COMPILE)objdump
READELF := $(TARGET_COMPILE)readelf

.PHONY: all normal debug audit clean

all: $(OUT)

normal:
	$(MAKE) VERBOSE=0

debug:
	$(MAKE) VERBOSE=1

audit: $(OUT)
	@echo "=== Safety audit: $(OUT) ==="
	@printf "x18/w18 refs : "; $(OBJDUMP) -d $(OUT) | grep -Ec '\b[xw]18\b' || true
	@printf "ldxr/atomics : "; $(OBJDUMP) -d $(OUT) | grep -Ec '\b(ldxr|stxr|ldaxr|stlxr|ldadd|stadd|cas|swp)' || true
	@printf "FP/SIMD ops  : "; $(OBJDUMP) -d $(OUT) | grep -Ec '\b(fmov|fadd|fsub|fmul|dup|movi|ld1|st1)\b|[,\t ][vq][0-9]+' || true
	@echo "UND symbols  :"
	@$(READELF) -sW $(OUT) | awk '$$7=="UND" && $$8!="" {print "  " $$8}'
	@echo "SHA-256      :"
	@sha256sum $(OUT)

$(OUT): dirtyduck_414.o
	$(LD) -r -o $@ $^

dirtyduck_414.o: dirtyduck_414.c
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

clean:
	rm -f *.o *.kpm
