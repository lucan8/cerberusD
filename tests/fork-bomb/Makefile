SRC_DIRS    := ./src
BUILD_DIR   := ./build
BIN_DIR     := ./bin

CC          := clang
CFLAGS      := -g -Wall -Wextra -O2 -std=gnu23
CPPFLAGS    := -MMD -MP # For dependency tracking

TEST_SRCS    := $(shell find $(SRC_DIRS) -name "*.c")

TARGETS     := $(patsubst $(SRC_DIRS)/%.c, $(BIN_DIR)/%, $(TEST_SRCS))

OBJS        := $(patsubst $(SRC_DIRS)/%.c, $(BUILD_DIR)/%.o, $(TEST_SRCS))
DEPS        := $(OBJS:.o=.d)

.PHONY: all clean format

all: $(TARGETS)

run-%: $(BIN_DIR)/%
	@echo "Running $*..."
	@./$<

$(BIN_DIR)/%: $(BUILD_DIR)/%.o
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@
	@echo "Built binary: $@"

$(BUILD_DIR)/%.o: $(SRC_DIRS)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

-include $(DEPS)

clean:
	@rm -rf $(BUILD_DIR) $(BIN_DIR)
	@echo "Cleaned up build artifacts."

format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format -i

check-format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format --dry-run --Werror -i

tidy:
	find . \( -iname "*.cpp" -o -iname "*.hpp" \) -print0 | xargs -0 -r clang-tidy -p build -fix

test:
	echo "TODO"
