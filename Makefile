SIGN_ID := $(or $(SIGN_ID),-)
VERSION     ?= 1.0
BUILD       ?= 1
NAME      := TouchPIN
BIN       := .build/release/$(NAME)
APP       := build/$(NAME).app
ZIP       := build/$(NAME)-$(VERSION).zip
DEST      := /Applications/$(NAME).app
RESOURCES := $(filter-out Resources/Info.plist Resources/AppIcon.icns,$(wildcard Resources/*))

.PHONY: all zip install test lint clean

all:
	swift build -c release
	rm -rf $(APP)
	mkdir -p $(APP)/Contents/MacOS $(APP)/Contents/Resources
	cp $(BIN) $(APP)/Contents/MacOS/$(NAME)
	cp Resources/Info.plist $(APP)/Contents/Info.plist
	plutil -replace CFBundleShortVersionString -string "$(VERSION)" $(APP)/Contents/Info.plist
	plutil -replace CFBundleVersion -string "$(BUILD)" $(APP)/Contents/Info.plist
	@# The minimum macOS comes from the deployment target SwiftPM compiled into the binary.
	MIN_MACOS=$$(vtool -show-build $(BIN) | awk '/minos/ {print $$2}') && \
	  [ -n "$$MIN_MACOS" ] || { echo "Could not read the minimum macOS from $(BIN)"; exit 1; }; \
	  plutil -replace LSMinimumSystemVersion -string "$$MIN_MACOS" $(APP)/Contents/Info.plist
	cp $(RESOURCES) $(APP)/Contents/Resources/
	@# Icon Composer icon: actool writes Assets.car (masked by macOS) and an AppIcon.icns fallback.
	xcrun actool Icon/AppIcon.icon --compile $(APP)/Contents/Resources --platform macosx \
	  --minimum-deployment-target "$$(vtool -show-build $(BIN) | awk '/minos/ {print $$2}')" \
	  --app-icon AppIcon --output-partial-info-plist build/icon-partial.plist \
	  --output-format human-readable-text --errors --warnings
	codesign --force --options runtime --sign "$(SIGN_ID)" $(APP)
	@echo "Built $(APP)"

zip: all
	rm -f $(ZIP)
	ditto -c -k --keepParent $(APP) $(ZIP)
	@echo "Built $(ZIP)"

install: all
	pkill -x $(NAME) 2>/dev/null || true
	rm -rf $(DEST)
	cp -R $(APP) $(DEST)
	open $(DEST)
	@echo "Installed to $(DEST)"

test:
	swift test

lint:
	swift format lint --strict --recursive --parallel Package.swift Sources Tests

clean:
	rm -rf .build build
