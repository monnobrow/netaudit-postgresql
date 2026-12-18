CXX = clang++
CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -Iinclude -isystem third_party
LDFLAGS = -pthread
PG_CFLAGS = -I$(shell pg_config --includedir)
PG_LIBS = -L$(shell pg_config --libdir) -lpq

TARGET = netaudit
HASH_TEST = hash_test

SOURCES = src/main.cpp src/server.cpp src/auth.cpp src/storage.cpp src/record.cpp \
          src/parsers/log_parser.cpp src/parsers/config_parser.cpp \
          src/analyzers/event_analyzer.cpp src/analyzers/config_checker.cpp src/analyzers/correlator.cpp \
          src/utils/hash.cpp src/utils/ip_utils.cpp

HEADERS = include/record.h include/storage.h include/auth.h include/server.h \
          include/parsers/log_parser.h include/parsers/config_parser.h \
          include/analyzers/rules.h include/analyzers/event_analyzer.h include/analyzers/config_checker.h include/analyzers/correlator.h \
          include/utils/hash.h include/utils/ip_utils.h

all: $(TARGET)

$(TARGET): $(SOURCES) $(HEADERS) Makefile
	$(CXX) $(CXXFLAGS) -DCPPHTTPLIB_OPENSSL_SUPPORT $(PG_CFLAGS) $(SOURCES) -o $@ $(LDFLAGS) $(PG_LIBS) -lssl -lcrypto

cert:
	mkdir -p -m 700 certs
	umask 077 && mkcert -cert-file certs/cert.pem -key-file certs/key.pem localhost 127.0.0.1 ::1

test: tests/hash_test.cpp src/utils/hash.cpp include/utils/hash.h
	$(CXX) $(CXXFLAGS) tests/hash_test.cpp src/utils/hash.cpp -o $(HASH_TEST)
	./$(HASH_TEST)

format:
	clang-format --style=Google --dry-run --Werror $(SOURCES) $(HEADERS)

lint:
	cppcheck --std=c++17 --enable=warning,performance,portability --error-exitcode=1 -Iinclude $(SOURCES)

clean:
	rm -f $(TARGET) $(HASH_TEST)

.PHONY: cert all test format lint clean
