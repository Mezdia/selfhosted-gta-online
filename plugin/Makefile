BUILD_DIR ?= build
CMAKE ?= cmake

.PHONY: core test ps4 package clean

core:
	$(CMAKE) -S . -B $(BUILD_DIR) -DLSO_BUILD_PS4=OFF -DLSO_BUILD_TESTS=ON
	$(CMAKE) --build $(BUILD_DIR)

test: core
	ctest --test-dir $(BUILD_DIR) --output-on-failure

ps4:
	@test -n "$$OO_PS4_TOOLCHAIN" || (echo "Set OO_PS4_TOOLCHAIN first" && exit 1)
	$(CMAKE) -S . -B $(BUILD_DIR)-ps4 \
		-DLSO_BUILD_PS4=ON \
		-DLSO_BUILD_TESTS=OFF \
		-DCMAKE_TOOLCHAIN_FILE=cmake/ps4-toolchain.cmake
	$(CMAKE) --build $(BUILD_DIR)-ps4

package: ps4
	node tools/make-param-sfo.mjs --out package/sce_sys/param.sfo
	@echo "Package the PRX, param.sfo, and versions/*.json into the installer layout."

clean:
	rm -rf $(BUILD_DIR) $(BUILD_DIR)-ps4
