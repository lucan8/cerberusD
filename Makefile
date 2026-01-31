SUBDIRS := monitor daemon sandbox

.PHONY: clean $(SUBDIRS) build check-format format tidy load-monitor run-cluster run-sandbox run-daemon

build:
	@for dir in $(SUBDIRS); do $(MAKE) -C $$dir build || exit 1; done

test:
	@for dir in $(SUBDIRS) trust; do $(MAKE) -C $$dir test || exit 1; done

load-monitor:
	cd monitor && make load

run-cluster:
	cd trust && uv run python3 main.py

run-cli:
	cd cli && make run

run-sandbox:
	cd sandbox && make run

run-daemon:
	cd daemon && make run

check-format:
	@for dir in $(SUBDIRS); do $(MAKE) -C $$dir format || exit 1; done

format:
	@for dir in $(SUBDIRS); do $(MAKE) -C $$dir format || exit 1; done

tidy:
	@for dir in $(SUBDIRS); do $(MAKE) -C $$dir tidy || exit 1; done

clean:
	@for dir in $(SUBDIRS); do \
		$(MAKE) -C $$dir clean; \
	done
