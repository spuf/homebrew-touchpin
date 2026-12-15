# make            → builds build/TouchPIN.app
# make install    → also copies it to /Applications and launches it
# make clean      → removes all build output
#
# Optional: make install SIGN_ID="Apple Development: you@example.com (TEAMID)"
#   A stable signing identity keeps the Accessibility permission across rebuilds.
#   Without it the app is ad-hoc signed and you must re-enable Accessibility after each rebuild.

SIGN_ID := $(or $(SIGN_ID),-)
APP     := build/TouchPIN.app

.PHONY: all install clean

all:
	swift build -c release
	rm -rf $(APP)
	mkdir -p $(APP)/Contents/MacOS $(APP)/Contents/Resources
	cp "$$(swift build -c release --show-bin-path)/TouchPIN" $(APP)/Contents/MacOS/TouchPIN
	cp Resources/Info.plist $(APP)/Contents/Info.plist
	cp Resources/AppIcon.icns Resources/MenuBarIcon.tiff Resources/MenuBarIconBusy.tiff $(APP)/Contents/Resources/
	@# Hardened runtime: no debugger attach or dylib injection, so other processes cannot read the PIN.
	codesign --force --options runtime --sign "$(SIGN_ID)" $(APP)
	@echo "Built $(APP)"

install: all
	pkill -x TouchPIN 2>/dev/null || true
	rm -rf /Applications/TouchPIN.app
	cp -R $(APP) /Applications/
	open /Applications/TouchPIN.app
	@echo "Installed to /Applications/TouchPIN.app"

clean:
	rm -rf .build build
