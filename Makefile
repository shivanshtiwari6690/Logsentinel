CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -pedantic -O2 -Iinclude

SRCS = src/main.c src/parser.c src/detector.c src/report.c
OBJS = $(SRCS:.c=.o)
TARGET = logsentinel
TEST_TARGET = test_suite

.PHONY: all run demo clean test

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c include/logsentinel.h
	$(CC) $(CFLAGS) -c $< -o $@

run: $(TARGET)
	./$(TARGET)

demo: $(TARGET)
	./$(TARGET) --demo

test: tests/test_suite.c src/parser.c src/detector.c src/report.c
	$(CC) $(CFLAGS) -o $(TEST_TARGET) tests/test_suite.c src/parser.c src/detector.c src/report.c
	./$(TEST_TARGET)

clean:
	rm -f $(OBJS) $(TARGET) $(TEST_TARGET) security_report.txt
