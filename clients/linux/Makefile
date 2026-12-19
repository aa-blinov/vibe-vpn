CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wno-deprecated-declarations
GTK_CFLAGS != pkg-config --cflags gtk4
GTK_LIBS   != pkg-config --libs gtk4
DESTDIR ?=
PREFIX  ?= /usr

vibe-vpn-ui: main.c
	$(CC) $(CFLAGS) $(GTK_CFLAGS) -o $@ main.c $(GTK_LIBS)

install: vibe-vpn-ui
	install -Dm755 vibe-vpn-ui $(DESTDIR)$(PREFIX)/bin/vibe-vpn-ui
	install -Dm644 vibe-vpn-ui.desktop $(DESTDIR)$(PREFIX)/share/applications/vibe-vpn-ui.desktop

clean:
	rm -f vibe-vpn-ui

.PHONY: install clean
