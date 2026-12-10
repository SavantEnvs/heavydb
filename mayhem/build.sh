#!/usr/bin/env bash
#
# mayhem/build.sh — heavydb fuzz harnesses + a subset of upstream's own gtest suite.
#
# heavydb's full CMake build needs its own dependency stack (LLVM, Arrow, Thrift, GDAL, Java/Calcite,
# ... built by scripts/mapd-deps-ubuntu.sh over hours), so the harnesses compile only the upstream
# translation units that parse untrusted text (Shared/, Logger/, ImportExport/, Utils/ and the
# vendored muparserx) directly against Debian -dev packages, all with $SANITIZER_FLAGS.
# The test suite (Tests/StringTransformTest.cpp, Tests/UtilTest.cpp) is built the same way with
# normal flags.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/build"          # gitignored (mayhem/.gitignore)
GEN="$OUT/gen"                   # stands in for CMake's generated include dir
mkdir -p "$GEN/Shared" "$OUT/fuzz" "$OUT/test" "$OUT/bin"
# upstream CMake copies this header into the binary dir unchanged
cp -f Shared/funcannotations.h "$GEN/Shared/funcannotations.h"

CPR=/opt/toolchains/deps/cpr-1.11.2
INC="-I$SRC -I$CPR/include -I$GEN -I$SRC/QueryEngine -I$SRC/ThirdParty/muparserx -I$SRC/ThirdParty/muparserx/muparserx -I/usr/include/gdal"
DEFS="-DBOOST_LOG_DYN_LINK -DRAPIDJSON_HAS_STDSTRING=1"
LIBS="-lboost_log_setup -lboost_log -lboost_filesystem -lboost_program_options -lboost_regex -lboost_thread -lboost_system -lpthread -ldl"

COMMON_SRCS="Shared/Datum.cpp Shared/DateTimeParser.cpp Shared/StringTransform.cpp Shared/timedate.cpp
  Shared/misc.cpp Shared/StackTrace.cpp Shared/DbObjectKeys.cpp Shared/heavyai_fs.cpp Logger/Logger.cpp"
DELIM_SRCS="ImportExport/DelimitedParserUtils.cpp"
META_SRCS="ImportExport/MetadataColumn.cpp ImportExport/ExpressionParser.cpp $(ls ThirdParty/muparserx/muparserx/*.cpp | sort | tr '\n' ' ')"
LIKE_SRCS="Utils/StringLike.cpp Utils/Regexp.cpp"
STROPS_SRCS="StringOps/StringOps.cpp StringOps/StringOpInfo.cpp Shared/base64.cpp"
GEO_SRCS="Geospatial/Types.cpp Geospatial/GeosValidation.cpp Geospatial/Compression.cpp"
TEST_SRCS="Shared/JsonUtils.cpp"
ALL_SRCS="$COMMON_SRCS $DELIM_SRCS $META_SRCS $LIKE_SRCS $STROPS_SRCS $GEO_SRCS $TEST_SRCS"

# compile <objdir> <flags...> : every source in $ALL_SRCS -> <objdir>/<path>.o (parallel)
compile() {
  local objdir="$1"; shift
  local flags="$*"
  printf '%s\n' $ALL_SRCS | xargs -P "$MAYHEM_JOBS" -I{} bash -c \
    'mkdir -p "$(dirname "$0/$2.o")" && $CXX -std=c++20 -w $1 -c "$2" -o "$0/$2.o"' \
    "$objdir" "$flags" {}
}
objs() { local d="$1"; shift; for s in "$@"; do printf '%s ' "$d/$s.o"; done; }

# 1) sanitized, fuzz-instrumented project objects
FFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link $INC $DEFS"
compile "$OUT/fuzz/obj" $FFLAGS
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/fuzz/standalone_main.o"

O="$OUT/fuzz/obj"
COMMON_O=$(objs "$O" $COMMON_SRCS)
declare -A EXTRA=(
  [fuzz_string_to_datum]=""
  [fuzz_sql_string_transform]=""
  [fuzz_delimited_parser]="$(objs "$O" $DELIM_SRCS)"
  [fuzz_metadata_columns]="$(objs "$O" $META_SRCS)"
  [fuzz_string_like]="$(objs "$O" $LIKE_SRCS)"
  [fuzz_geo_wkt]="$(objs "$O" $GEO_SRCS) -lgdal"
  [fuzz_string_ops]="$(objs "$O" $STROPS_SRCS $LIKE_SRCS) $CPR/lib/libcpr.a -lcurl -lssl -lcrypto"
)
for t in "${!EXTRA[@]}"; do
  $CXX -std=c++20 -w $FFLAGS -c "mayhem/harnesses/$t.cpp" -o "$OUT/fuzz/$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/$t.o" ${EXTRA[$t]} $COMMON_O \
    "$OUT/fuzz/lsan_off.o" $LIBS -o "$OUT/bin/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/fuzz/standalone_main.o" "$OUT/fuzz/$t.o" ${EXTRA[$t]} $COMMON_O \
    "$OUT/fuzz/lsan_off.o" $LIBS -o "$OUT/bin/$t-standalone"
done

# 2) upstream gtest suites, normal flags
TFLAGS="-O1 $COVERAGE_FLAGS $INC $DEFS"
compile "$OUT/test/obj" $TFLAGS
T="$OUT/test/obj"
for t in StringTransformTest UtilTest; do
  $CXX -std=c++20 -w $TFLAGS -c "Tests/$t.cpp" -o "$OUT/test/$t.o"
  $CXX $COVERAGE_FLAGS "$OUT/test/$t.o" $(objs "$T" $COMMON_SRCS $LIKE_SRCS $TEST_SRCS) \
    -lgtest $LIBS -ltbb -o "$OUT/test/$t"
done
