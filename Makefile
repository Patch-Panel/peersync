# Available commands
.PHONY: format build clean setup start stop status reset help

# Configuration file used by the peersync setup driver (see peersync.conf).
# Override with:  make setup CONF=/path/to/peer-key.conf
CONF ?= $(PEERSYNC_CONF)
CONF ?= peersync.conf

# Format all C++ source and header files
format:
	@echo "Formatting C++ files..."
	@find . -type f \( -name '*.cpp' -o -name '*.h' -o -name '*.hpp' \) \
		-not -path './build/*' \
		-exec clang-format -i {} +
	@echo "Formatting complete!"

# Configure and build the project
build:
	@echo "Configuring project..."
	@cmake -S . -B build -DPEERSYNC_TESTS=OFF
	@echo "Compiling..."
	@cmake --build build
	@echo "Build complete!"

# Remove generated build files
clean:
	@echo "Cleaning build directory..."
	@rm -rf build
	@echo "Clean complete!"

# Initialise folder + identity + group (create or join) + trust.
# Values read from $(CONF); generated values are written back to it.
setup:
	@./scripts/setup.sh setup "$(CONF)"

# Start the sync daemon (background)
start:
	@./scripts/setup.sh start "$(CONF)"

# Stop the sync daemon
stop:
	@./scripts/setup.sh stop "$(CONF)"

# Show folder / group / files / daemon state
status:
	@./scripts/setup.sh status "$(CONF)"

# Forget generated group/peer ids and local metadata for a clean re-setup
reset:
	@./scripts/setup.sh reset "$(CONF)"

help:
	@echo "make build    - build the C++ client"
	@echo "make setup    - fill peersync.conf, then run: make setup"
	@echo "make start    - start the sync daemon"
	@echo "make stop     - stop the sync daemon"
	@echo "make status   - show sync state"
	@echo "make reset    - clear generated ids for a clean re-setup"
	@echo "make clean    - remove the build directory"
