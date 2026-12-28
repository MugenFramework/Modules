CC     = gcc
CFLAGS = -c -O2 -std=c99 -nostdlib -fno-stack-protector -fno-builtin -Iinclude -Wall -Wno-implicit-function-declaration
SRCDIR = src
OUTDIR = ObjectFiles

BOFS = \
	sysinfo \
	who \
	lsmod \
	suidscan \
	capsdump \
	nsdetect \
	sshagent \
	ssh-list \
	ssh-spray \
	cron-list \
	persist-ldpreload \
	persist-profiled \
	persist-xdg \
	escape-vectors \
	netstat \
	arp \
	route \
	ifconfig \
	harvest \
	privesc \
	portscan

.PHONY: all clean

all: $(OUTDIR) $(patsubst %,$(OUTDIR)/%.x64.o,$(BOFS))

$(OUTDIR):
	mkdir -p $(OUTDIR)

$(OUTDIR)/%.x64.o: $(SRCDIR)/%.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f $(OUTDIR)/*.o
