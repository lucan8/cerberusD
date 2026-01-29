SUBDIRS := monitor daemon sandbox

.PHONY: all clean $(SUBDIRS)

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
