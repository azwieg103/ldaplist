CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wformat=2 -fstack-protector-strong
LDLIBS += $(shell pkg-config --libs ldap libsasl2) -lresolv
PREFIX ?= /usr
.PHONY: all clean install check
all: ldaplist
ldaplist: src/ldaplist.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)
check: ldaplist
	./ldaplist -V
	./ldaplist -? >/dev/null
	./ldaplist --test-table | awk '{ line=$$0; p=""; mark=(NR==2?"+":"|"); for(i=1;i<=length(line);i++) if(substr(line,i,1)==mark) p=p " " i; if(NR==1) { expected=p; width=length(line); if(split(p,a," ")!=6) bad=1 } else if(p!=expected || length(line)!=width) bad=1 } END { exit(bad || NR!=3) }'
install: ldaplist
	install -D -m 0755 ldaplist $(DESTDIR)$(PREFIX)/bin/ldaplist
	install -D -m 0644 man/ldaplist.1 $(DESTDIR)$(PREFIX)/share/man/man1/ldaplist.1
clean:
	rm -f ldaplist
