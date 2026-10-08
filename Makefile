CC := xcrun clang
CFLAGS := -std=c11 -O2 -g -Wall -Wextra -Werror -pthread
LDFLAGS := -framework IOKit -framework CoreFoundation

.PHONY: all clean test
all: build/odyssey-fuzz build/odyssey-surface build/odyssey-kqueue build/odyssey-machvm build/odyssey-machport build/odyssey-unixsock build/odyssey-imageio build/known-44285 build/known-27815 build/known-20637 build/known-84530

build/odyssey-fuzz: src/odyssey.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

build/odyssey-surface: src/surface.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ -framework IOSurface -framework CoreFoundation

build/odyssey-kqueue: src/kqueue.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@

build/odyssey-machvm: src/machvm.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@

build/odyssey-machport: src/machport.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@

build/odyssey-unixsock: src/unixsock.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@

build/odyssey-imageio: src/imageio.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ -framework ImageIO -framework CoreGraphics -framework CoreFoundation

build/known-44285: src/known_44285.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

build/known-27815: src/known_27815.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@

build/known-20637: src/known_20637.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

build/known-84530: src/known_84530.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ -lproc

test: build/odyssey-fuzz build/odyssey-surface build/odyssey-kqueue build/odyssey-machvm build/odyssey-machport build/odyssey-unixsock build/odyssey-imageio build/known-44285 build/known-27815 build/known-20637 build/known-84530
	./build/odyssey-fuzz selftest
	./build/odyssey-surface selftest
	./build/odyssey-kqueue selftest
	./build/odyssey-machvm selftest
	./build/odyssey-machport selftest
	./build/odyssey-unixsock selftest
	./build/odyssey-imageio selftest
	./build/known-44285 --selftest
	./build/known-27815 --selftest
	./build/known-20637 --selftest
	./build/known-84530 --selftest

clean:
	rm -rf build
