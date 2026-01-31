TARGET_NAME := cerberusd-daemon
SRC_DIRS    := ./src
BUILD_DIR   := ./build
BIN_DIR     := ./bin

CXX         := clang
CC          := clang

CFLAGS      := -g -Wall -Wextra -O2 -std=gnu23
CXXFLAGS    := -g -Wall -Wextra -O2 -std=c++17
LDFLAGS     := -L/usr/local/lib
LDLIBS      := -lbpf -lelf -lz

SRCS_CPP    := $(shell find $(SRC_DIRS) -name "*.cpp")
SRCS_C      := $(shell find $(SRC_DIRS) -name "*.c")

OBJS        := $(SRCS_CPP:$(SRC_DIRS)/%.cpp=$(BUILD_DIR)/%.o) \
               $(SRCS_C:$(SRC_DIRS)/%.c=$(BUILD_DIR)/%.o)

DEPS        := $(OBJS:.o=.d)

TARGET      := $(BIN_DIR)/$(TARGET_NAME)

.PHONY: build clean format

build: $(TARGET)

run:
	./$(TARGET)

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS) $(LDLIBS)
	@echo "Build successful: $@"

# Compile C++ source
$(BUILD_DIR)/%.o: $(SRC_DIRS)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@

# Compile C source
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
