# Makefile - hedwig 运行时沙箱构件
# 需要支持 Landlock 和 Seccomp 的 Linux 内核
CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -fPIC
LDFLAGS ?=
PKG_CONFIG ?= pkg-config
JSON_C_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags json-c)
JSON_C_LIBS ?= $(shell $(PKG_CONFIG) --libs json-c)
SECCOMP_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags libseccomp)
SECCOMP_LIBS ?= $(shell $(PKG_CONFIG) --libs libseccomp)

all: sbx interpose.so

sbx: sbx.c rule_json.h
	$(CC) $(CPPFLAGS) $(JSON_C_CFLAGS) $(SECCOMP_CFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS) $(JSON_C_LIBS) $(SECCOMP_LIBS) -ldl

interpose.so: interpose.c rule_json.h
	$(CC) $(CPPFLAGS) $(JSON_C_CFLAGS) $(CFLAGS) -shared -o $@ $< $(LDFLAGS) $(JSON_C_LIBS) -ldl

install: all
	install -d /opt/hedwig/bin
	install -m 0755 sbx /opt/hedwig/bin/sbx
	install -m 0755 interpose.so /opt/hedwig/bin/interpose.so

clean:
	rm -f sbx interpose.so

.PHONY: all install clean
