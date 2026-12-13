# sudo apt install build-essential libssl-dev

CC      := gcc
CFLAGS  := -Wall -Wextra -O2 -Iinclude
LDFLAGS := -lcrypto

SRC := $(wildcard src/*.c)
OBJ := $(SRC:.c=.o)
BIN := rkd
TESTLIB := tests/hide_readdir.so

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(OBJ) -o $@ $(LDFLAGS)

src/%.o: src/%.c include/rkd.h
	$(CC) $(CFLAGS) -c $< -o $@

tests: $(TESTLIB)

$(TESTLIB): tests/hide_readdir.c
	$(CC) -Wall -Wextra -O2 -shared -fPIC $< -o $@ -ldl

clean:
	rm -f $(OBJ) $(BIN) $(TESTLIB)

.PHONY: all clean tests
