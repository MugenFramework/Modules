# Build every pack under demon/ and tengu/ that has a makefile/Makefile.
PACKS := $(shell find demon tengu -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort)

.PHONY: all UPDATE $(PACKS)

all: UPDATE $(PACKS)

UPDATE:
	@ echo "Updating submodules"
	@ git submodule update --init --recursive

$(PACKS):
	@ if [ -f $@/makefile ] || [ -f $@/Makefile ]; then \
		echo "Building $@"; \
		$(MAKE) -C $@; \
	else \
		echo "Skipping $@ (Makefile not found)"; \
	fi