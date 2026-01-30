SUBDIRS := monitor daemon sandbox

.PHONY: all clean $(SUBDIRS)

load-monitor:
	cd monitor && make load

run-cluster:
	cd trust && uv run python3 train_cluster.py && uv run python3 load_cluster.py

run-sandbox:
	cd sandbox && make run

run-daemon:
	cd daemon && make run

build:
	@for dir in $(SUBDIRS); do $(MAKE) -C $$dir build || exit 1; done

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
