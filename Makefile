# Beebank Build System
# Builds native libraries for all target platforms

CARGO = cargo
RUST_TARGETS_IOS = aarch64-apple-ios x86_64-apple-ios aarch64-apple-ios-sim
RUST_TARGETS_ANDROID = aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
RUST_TARGETS_MACOS = aarch64-apple-darwin x86_64-apple-darwin

FFI_CRATE = crates/nine-s-ffi
LIB_NAME = libnine_s_ffi

# Output directories
OUT_DIR = target/release
IOS_OUT = ../beebank_ffi/ios/Frameworks
ANDROID_OUT = ../beebank_ffi/android/src/main/jniLibs
MACOS_OUT = ../beebank_ffi/macos/Frameworks

.PHONY: all clean test ios android macos

all: test ios android macos

test:
	$(CARGO) test --workspace --features wallet

# iOS builds
ios: ios-device ios-sim
	@echo "Creating iOS XCFramework..."
	mkdir -p $(IOS_OUT)
	xcodebuild -create-xcframework \
		-library target/aarch64-apple-ios/release/$(LIB_NAME).a -headers $(FFI_CRATE)/bindings.h \
		-library target/ios-sim-universal/$(LIB_NAME).a -headers $(FFI_CRATE)/bindings.h \
		-output $(IOS_OUT)/NineSFfi.xcframework

ios-device:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target aarch64-apple-ios

ios-sim:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target aarch64-apple-ios-sim
	$(CARGO) build --release --features wallet -p nine-s-ffi --target x86_64-apple-ios
	mkdir -p target/ios-sim-universal
	lipo -create \
		target/aarch64-apple-ios-sim/release/$(LIB_NAME).a \
		target/x86_64-apple-ios/release/$(LIB_NAME).a \
		-output target/ios-sim-universal/$(LIB_NAME).a

# Android builds
android: android-arm64 android-arm android-x86_64 android-x86
	@echo "Copying Android libraries..."
	mkdir -p $(ANDROID_OUT)/arm64-v8a
	mkdir -p $(ANDROID_OUT)/armeabi-v7a
	mkdir -p $(ANDROID_OUT)/x86_64
	mkdir -p $(ANDROID_OUT)/x86
	cp target/aarch64-linux-android/release/$(LIB_NAME).so $(ANDROID_OUT)/arm64-v8a/
	cp target/armv7-linux-androideabi/release/$(LIB_NAME).so $(ANDROID_OUT)/armeabi-v7a/
	cp target/x86_64-linux-android/release/$(LIB_NAME).so $(ANDROID_OUT)/x86_64/
	cp target/i686-linux-android/release/$(LIB_NAME).so $(ANDROID_OUT)/x86/

android-arm64:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target aarch64-linux-android

android-arm:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target armv7-linux-androideabi

android-x86_64:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target x86_64-linux-android

android-x86:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target i686-linux-android

# macOS builds
macos: macos-arm64 macos-x86_64
	@echo "Creating macOS universal library..."
	mkdir -p $(MACOS_OUT)
	lipo -create \
		target/aarch64-apple-darwin/release/$(LIB_NAME).dylib \
		target/x86_64-apple-darwin/release/$(LIB_NAME).dylib \
		-output $(MACOS_OUT)/$(LIB_NAME).dylib
	cp $(FFI_CRATE)/bindings.h $(MACOS_OUT)/

macos-arm64:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target aarch64-apple-darwin

macos-x86_64:
	$(CARGO) build --release --features wallet -p nine-s-ffi --target x86_64-apple-darwin

# Development builds (host platform only)
dev:
	$(CARGO) build --features wallet -p nine-s-ffi

# Generate C header
header:
	cd $(FFI_CRATE) && cbindgen --config cbindgen.toml --crate nine-s-ffi --output bindings.h

clean:
	$(CARGO) clean
	rm -rf $(IOS_OUT) $(ANDROID_OUT) $(MACOS_OUT)
