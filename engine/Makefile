CC ?= cc
CLANG ?= clang
BUILD ?= build
CFLAGS ?= -O3 -fstack-protector-strong -D_FORTIFY_SOURCE=2
WARN = -std=c11 -Wall -Wextra -Werror -Wvla -Wpedantic
CPPFLAGS += -Iinclude -Isrc
TARGET := $(shell $(CC) -dumpmachine)
STATIC ?= $(if $(findstring darwin,$(TARGET)),,-static)
OS := $(if $(or $(findstring mingw,$(TARGET)),$(findstring windows,$(TARGET))),win,posix)
CORE = open json value shell scan decide path reason sha256
LIB = $(CORE) hook log os_$(OS)
OBJ = $(addprefix $(BUILD)/,$(addsuffix .o,$(LIB)))
HEADERS = $(wildcard src/*.h include/*.h src/*.inc)
.PHONY: all test sanitize lint fuzz clean
all: $(BUILD)/libtgengine.a $(BUILD)/tg-hook $(BUILD)/tg-batch
$(BUILD):
	mkdir -p $@
	printf '*\n' > $@/.gitignore
$(BUILD)/%.o: src/%.c $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -c $< -o $@
$(BUILD)/libtgengine.a: $(OBJ)
	$(AR) rcs $@ $^
$(BUILD)/tg-hook: src/main.c $(BUILD)/libtgengine.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STATIC) $^ $(LDFLAGS) -o $@
$(BUILD)/tg-batch: tests/batch.c $(BUILD)/libtgengine.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $^ $(LDFLAGS) -o $@
$(BUILD)/%: tests/%.c $(BUILD)/libtgengine.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $^ $(LDFLAGS) -o $@
clean:
	rm -rf $(BUILD)

, := ,
SAN = -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all
sanitize:
	$(MAKE) BUILD=$(BUILD)/san CC=$(CLANG) STATIC= CFLAGS="$(SAN)" test
lint:
	@! grep -nE '(\.|->)s\[|\*[a-z]+((\.|->)[a-z]+)*(\.|->)s([^a-z_]|$$)' src/shell.c | grep -v ' peek(str s' || \
	  { echo 'src/shell.c: peek() reads every byte of a text'; exit 1; }
	@set -e; for cc in $(CC) $(CLANG); do \
	  for src in $(addprefix src/,$(addsuffix .c,$(LIB))); do \
	    $$cc $(CFLAGS) $(WARN) $(CPPFLAGS) -Wframe-larger-than=32768 -c $$src -o /dev/null; \
	  done; \
	done
	$(CC) $(WARN) $(CPPFLAGS) -fsyntax-only $(addprefix src/,$(addsuffix .c,$(LIB))) src/main.c tests/*.c
	$(CLANG) $(WARN) $(CPPFLAGS) -fsyntax-only $(addprefix src/,$(addsuffix .c,$(LIB))) src/main.c tests/*.c
FUZZ_SECONDS ?= 120
LEFTOVER = -include sanitizer/msan_interface.h '-DTG_LEFTOVER(p,n)=__msan_poison(p,(n)<65536?(n):65536)'
FUZZ = $(CLANG) $(WARN) $(CPPFLAGS) $(if $(findstring memory,$*),$(subst address$(,)undefined,memory,$(SAN)) $(LEFTOVER),$(SAN)) \
	-fsanitize=fuzzer $(filter %.c,$^) -o $@
$(BUILD)/fuzz-path%: tests/fuzz_path.c $(addprefix src/,$(addsuffix .c,$(CORE))) $(HEADERS) | $(BUILD)
	$(FUZZ)
$(BUILD)/fuzz-%: tests/fuzz.c $(addprefix src/,$(addsuffix .c,$(CORE))) $(HEADERS) | $(BUILD)
	$(FUZZ) $(if $(filter open,$*),,-DFUZZ_CALL)
fuzz: $(addprefix $(BUILD)/fuzz-,open call memory paths path-memory)
	mkdir -p $(BUILD)/files $(BUILD)/calls $(BUILD)/names
	python3 tests/fixture.py $(BUILD)/files/table
	python3 tests/fixture.py $(BUILD)/files/prog prog
	cp ../testdata/engine/agents/*.json $(BUILD)/calls/
	printf '%s\n' '{"tool_name":"run","parameters":{"x":["!",1.5],"items":[1,2]}}' >$(BUILD)/calls/sample
	printf '%s' '{"tool_name":"run","parameters":{"x":"!"}}' >$(BUILD)/calls/simple
	python3 tests/shell/cases.py -calls $(BUILD)/calls
	printf '\020\0\003\046\0\377/c/out/../x\377C:/out\377C:\\safe\377C:/safe\377/x' >$(BUILD)/names/windows
	printf '\020\0\003\046\0\377/proc/cygdrive/c/x\377C:/out\377C:\\safe\377C:/x\377/x' >$(BUILD)/names/cygdrive
	printf '\0\0\003\046\0\377\\\\?\\UNC\\s\\c$$\\x\377C:/out\377C:\\safe\377C:/x\377\\\\s\\d' >$(BUILD)/names/share
	printf '\001\0\001\154\0\377link/../x\377/out\377/safe\377/safe\377/out' >$(BUILD)/names/posix
	printf '\0\0\001\146\0\377C:\\a\\..\\b\\x\377/out\377/safe\377C:/a\377**/x' >$(BUILD)/names/guest
	@export TG_FUZZ_POLICY=$(BUILD)/files/prog; pids=; \
	for t in "open 65536 files" "call 1048576 calls" "memory 1048576 calls" "paths 512 names" "path-memory 512 names"; do set -- $$t; \
	  $(BUILD)/fuzz-$$1 -max_total_time=$(FUZZ_SECONDS) -timeout=15 -artifact_prefix=$(BUILD)/ -print_final_stats=1 \
	    -max_len=$$2 $(BUILD)/$$3 >$(BUILD)/$$1.log 2>&1 & pids="$$pids $$!"; done; echo "pids$$pids"; \
	status=0; for p in $$pids; do wait $$p || status=1; done; \
	tail -n 6 $(addprefix $(BUILD)/,open.log call.log memory.log paths.log path-memory.log); exit $$status
$(BUILD)/sample.tgp: tests/fixture.py ../crates/tg-policy/agents/shell.json | $(BUILD)
	python3 $< $@
test: all $(BUILD)/numbers $(BUILD)/unit $(BUILD)/order $(BUILD)/values $(BUILD)/sample.tgp $(BUILD)/limits $(BUILD)/limits.tgp
	$(BUILD)/numbers </dev/null
	$(BUILD)/unit $(BUILD)/sample.tgp
	$(BUILD)/order $(BUILD)/sample.tgp
	$(BUILD)/limits $(BUILD)/limits.tgp
ifneq ($(OS),win)
	python3 tests/check.py $(BUILD)
	python3 tests/shell/builtins.py
endif
	python3 tests/shell/cases.py $(BUILD)
$(BUILD)/limits.tgp: tests/fixture.py ../crates/tg-policy/agents/shell.json | $(BUILD)
	PYTHONPATH=tests python3 -c "from fixture import *; Path('$@').write_bytes(fixture(kind='prog',negate=True,plugin=(Path('tests/fixture.py').absolute(),100,256)))"
