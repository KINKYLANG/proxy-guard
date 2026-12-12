NAME    := proxy-guard
VERSION := $(shell dpkg-parsechangelog -SVersion 2>/dev/null || echo 2.0.0)

.PHONY: all test build lint clean install

all: test

test:
	bash tests/test-proxy.sh

build:
	dpkg-buildpackage -us -uc -b

lint:
	lintian ../$(NAME)_$(VERSION)_all.deb

install:
	install -Dm0755 proxy.sh $(DESTDIR)/usr/bin/proxy
	install -Dm0644 man/proxy.1 $(DESTDIR)/usr/share/man/man1/proxy.1
	install -Dm0644 debian/proxy-guard.service \
		$(DESTDIR)/lib/systemd/system/proxy-guard.service

clean:
	rm -rf debian/proxy-guard debian/.debhelper debian/debhelper-build-stamp \
		debian/files debian/*.substvars debian/*.debhelper.log
	rm -f ../$(NAME)_$(VERSION)_*.build ../$(NAME)_$(VERSION)_*.changes \
		../$(NAME)_$(VERSION)_*.deb ../$(NAME)_$(VERSION)_*.dsc \
		../$(NAME)_$(VERSION).tar.*
