SIGN_ID := $(or $(SIGN_ID),-)
NAME      := TouchPIN
BIN       := .build/release/$(NAME)
APP       := build/$(NAME).app
DEST      := /Applications/$(NAME).app
RESOURCES := $(filter-out Resources/Info.plist,$(wildcard Resources/*))

.PHONY: all install lint clean

all:
	swift build -c release
	rm -rf $(APP)
	mkdir -p $(APP)/Contents/MacOS $(APP)/Contents/Resources
	cp $(BIN) $(APP)/Contents/MacOS/$(NAME)
	cp Resources/Info.plist $(APP)/Contents/Info.plist
	@# The minimum macOS comes from the deployment target SwiftPM compiled into the binary.
	MIN_MACOS=$$(vtool -show-build $(BIN) | awk '/minos/ {print $$2}') && \
	  [ -n "$$MIN_MACOS" ] || { echo "Could not read the minimum macOS from $(BIN)"; exit 1; }; \
	  plutil -replace LSMinimumSystemVersion -string "$$MIN_MACOS" $(APP)/Contents/Info.plist
	cp $(RESOURCES) $(APP)/Contents/Resources/
	codesign --force --options runtime --sign "$(SIGN_ID)" $(APP)
	@echo "Built $(APP)"

install: all
	pkill -x $(NAME) 2>/dev/null || true
	rm -rf $(DEST)
	cp -R $(APP) $(DEST)
	open $(DEST)
	@echo "Installed to $(DEST)"

lint:
	swift format lint --strict --recursive --parallel Package.swift Sources

clean:
	rm -rf .build build
