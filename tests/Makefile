SUBDIRS := fork-bomb out-of-memory

.PHONY: format check-format tidy clean $(SUBDIRS)

out-of-memory:
	$(MAKE) -C $@ run-$@

fork-bomb:
	$(MAKE) -C $@ run-$@

format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format -i

check-format:
	find . -iname "*.hpp" -o -iname "*.cpp" -o -iname "*.h" -o -iname "*.c" | xargs clang-format --dry-run --Werror -i

tidy:
	find . \( -iname "*.cpp" -o -iname "*.hpp" \) -print0 | xargs -0 -r clang-tidy -p build -fix

clean:
	@for dir in $(SUBDIRS); do \
		$(MAKE) -C $$dir clean; \
	done

test:
	echo "TODO"
