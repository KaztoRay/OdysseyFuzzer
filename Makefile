CC := xcrun clang
CFLAGS := -std=c11 -O2 -g -Wall -Wextra -Werror -pthread
LDFLAGS := -framework IOKit -framework CoreFoundation

.PHONY: all clean test
all: build/odyssey-fuzz build/odyssey-surface

build/odyssey-fuzz: src/odyssey.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

build/odyssey-surface: src/surface.c
	mkdir -p build
	$(CC) $(CFLAGS) $< -o $@ -framework IOSurface -framework CoreFoundation

test: build/odyssey-fuzz build/odyssey-surface
	./build/odyssey-fuzz selftest
	./build/odyssey-surface selftest

clean:
	rm -rf build
