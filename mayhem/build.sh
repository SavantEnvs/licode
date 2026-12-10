#!/usr/bin/env bash
#
# mayhem/build.sh — builds licode's erizo fuzz targets and the known-answer selftest.
#
# Upstream builds erizo as one shared liberizo with conan (boost, abseil, ...) plus
# OpenSSL/libsrtp/libnice/FFmpeg built from source; none of that is needed by the packet
# parsers we fuzz. This compiles the erizo sources those parsers live in directly, against
# Debian's log4cxx and boost (installed by mayhem/Dockerfile), so the build is offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
ERIZO="$SRC/erizo/src/erizo"
OUT="$SRC/build/mayhem"          # build/ is gitignored upstream
mkdir -p "$OUT/fuzz-obj" "$OUT/test-obj" "$OUT/bin"

# The erizo sources the targets reach (RtpVP8Parser.h uses uint8_t without <cstdint>).
SOURCES=(
  media/Depacketizer.cpp
  rtp/RtpVP8Parser.cpp
  rtp/RtpVP9Parser.cpp
  rtp/RtpH264Parser.cpp
  rtp/RtpUtils.cpp
  rtp/RtpExtensionProcessor.cpp
  rtp/RtcpForwarder.cpp
  SdpInfo.cpp
  StringUtil.cpp
)
CXXSTD=(-std=c++17 -include cstdint -I"$ERIZO" -DBOOST_THREAD_PROVIDES_FUTURE -DBOOST_THREAD_PROVIDES_FUTURE_CONTINUATION)
# UBSan's alignment check is relaxed (only it; the rest of UBSan and ASan stay halting):
# erizo casts every DataPacket::data (a char[1500] at offset 4) to RtpHeader/RtcpHeader, which
# need 8-byte alignment, so every RTCP packet trips it before any parsing (benign on x86).
RELAX_FLAGS=(-fno-sanitize=alignment)
LIBS=(-llog4cxx -lboost_thread -lboost_system -lpthread)

compile_set() {  # <objdir> <flags...>
  local objdir="$1"; shift
  local pids=() f
  for f in "${SOURCES[@]}"; do
    "$CXX" "${CXXSTD[@]}" "$@" -c "$ERIZO/$f" -o "$objdir/$(basename "${f%.cpp}").o" &
    pids+=($!)
    if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
  done
  for p in "${pids[@]}"; do wait "$p"; done
}

# 1) erizo sources, instrumented (sanitizers + DWARF 3) for the fuzz targets.
compile_set "$OUT/fuzz-obj" $SANITIZER_FLAGS "${RELAX_FLAGS[@]}" $DEBUG_FLAGS -fsanitize=fuzzer-no-link
FUZZ_OBJS=("$OUT"/fuzz-obj/*.o)

"$CXX" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
"$CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 1b) The vendored webrtc (erizo/src/third_party/webrtc, built by upstream as a static lib
#     against abseil) for the FEC and transport-feedback targets; instrumented too, since it is
#     the code those targets fuzz. base64.cc is left out: it does not compile against its own
#     header and nothing the targets reach uses it.
WEBRTC="$SRC/erizo/src/third_party/webrtc/src"
WEBRTC_FLAGS=(-I"$WEBRTC" -DWEBRTC_POSIX -DWEBRTC_LINUX)
mkdir -p "$OUT/webrtc-obj"
pids=()
while IFS= read -r f; do
  o="$OUT/webrtc-obj/$(echo "${f#$WEBRTC/}" | tr / _).o"
  if [[ $f == *.c ]]; then
    "$CC" $SANITIZER_FLAGS "${RELAX_FLAGS[@]}" $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${WEBRTC_FLAGS[@]}" -c "$f" -o "$o" &
  else
    "$CXX" -std=c++17 $SANITIZER_FLAGS "${RELAX_FLAGS[@]}" $DEBUG_FLAGS -fsanitize=fuzzer-no-link "${WEBRTC_FLAGS[@]}" -c "$f" -o "$o" &
  fi
  pids+=($!)
  if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
done < <(find "$WEBRTC/webrtc" \( -name '*.cc' -o -name '*.c' \) ! -name base64.cc | LC_ALL=C sort)
for p in "${pids[@]}"; do wait "$p"; done
rm -f "$OUT/libwebrtc.a"
"${AR:-ar}" rcs "$OUT/libwebrtc.a" "$OUT"/webrtc-obj/*.o
ABSL_LIBS=($(pkg-config --libs absl_strings absl_str_format absl_synchronization absl_time absl_optional absl_variant absl_base absl_int128))

# 2) Each harness twice: libFuzzer binary and run-once standalone reproducer.
TARGETS=(depacketizer_fuzzer rtp_payload_fuzzer rtcp_utils_fuzzer rtp_extension_fuzzer rtcp_forwarder_fuzzer
         ulpfec_fuzzer transport_feedback_fuzzer)
for t in "${TARGETS[@]}"; do
  "$CXX" "${CXXSTD[@]}" "${WEBRTC_FLAGS[@]}" $SANITIZER_FLAGS "${RELAX_FLAGS[@]}" $DEBUG_FLAGS $LIB_FUZZING_ENGINE \
    "$SRC/mayhem/harnesses/$t.cc" "${FUZZ_OBJS[@]}" "$OUT/lsan_off.o" "$OUT/libwebrtc.a" "${ABSL_LIBS[@]}" "${LIBS[@]}" \
    -o "$OUT/bin/$t"
  "$CXX" "${CXXSTD[@]}" "${WEBRTC_FLAGS[@]}" $SANITIZER_FLAGS "${RELAX_FLAGS[@]}" $DEBUG_FLAGS \
    "$SRC/mayhem/harnesses/$t.cc" "$OUT/standalone_main.o" "${FUZZ_OBJS[@]}" "$OUT/lsan_off.o" "$OUT/libwebrtc.a" \
    "${ABSL_LIBS[@]}" "${LIBS[@]}" -o "$OUT/bin/$t-standalone"
done

# 3) The known-answer selftest, from a separate build with normal flags (no sanitizers).
compile_set "$OUT/test-obj" -O1 -g $COVERAGE_FLAGS
"$CXX" "${CXXSTD[@]}" -O1 -g $COVERAGE_FLAGS "$SRC/mayhem/selftest/erizo_selftest.cc" \
  "$OUT"/test-obj/*.o "${LIBS[@]}" -o "$OUT/bin/erizo_selftest"
echo "built: ${TARGETS[*]} erizo_selftest"
