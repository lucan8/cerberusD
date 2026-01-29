.PHONY: fork-bomb

fork-bomb:
	$(MAKE) -C $@ run

format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format -i

check-format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format --dry-run --Werror -i

tidy:
	find . \( -iname "*.cpp" -o -iname "*.hpp" \) -print0 | xargs -0 -r clang-tidy -p build -fix
