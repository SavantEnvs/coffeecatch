#!/usr/bin/env bash
# mayhem/build.sh — coffeecatch fuzz harnesses + upstream test suite.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1+2) Fuzz build. coffeecatch is one source file; it is compiled with the sanitizers into each
#      harness. -DUSE_UNWIND -funwind-tables is upstream's own Linux CI leg (ci.yml): it turns on
#      the _Unwind_Backtrace backtrace and its nested-fault guard, which glibc builds otherwise omit.
LIBFLAGS="-D_REENTRANT -D_GNU_SOURCE -DUSE_UNWIND -funwind-tables -pthread -I$SRC"
mkdir -p "$SRC/mayhem/out"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$SRC/mayhem/out/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$SRC/mayhem/out/standalone_main.o"
for t in api threads; do
  extra=""
  [ "$t" = threads ] && extra="-DCOFFEE_FUZZ_THREADS"
  for v in fuzz standalone; do
    if [ "$v" = fuzz ]; then link="$LIB_FUZZING_ENGINE"; out="/mayhem/fuzz_coffeecatch_$t"
    else link="$SRC/mayhem/out/standalone_main.o"; out="/mayhem/fuzz_coffeecatch_$t-standalone"; fi
    $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIBFLAGS $extra \
      "$SRC/mayhem/harnesses/fuzz_coffeecatch.c" "$SRC/coffeecatch.c" \
      $link "$SRC/mayhem/out/lsan_off.o" -lstdc++ -ldl -o "$out"
  done
done

# 3) Upstream suites for mayhem/test.sh, in two of upstream's CI configurations, each stashed under
#    mayhem/out/oracle/<leg>/: "default" (plain `make check`) and "unwind" (the ci.yml `unwind` job:
#    -DUSE_UNWIND -funwind-tables, the configuration fuzzed above, plus `check-jni`).
JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
ORACLE="$SRC/mayhem/out/oracle"
rm -rf "$ORACLE"; mkdir -p "$ORACLE/default" "$ORACLE/unwind"
clean_suites() { rm -f ./*.o libcoffeecatch.a libcoffeecatch.so tests tests_cxx tests_jni; }
clean_suites
make -j"$MAYHEM_JOBS" tests tests_cxx CFLAGS="-O3 -g $COVERAGE_FLAGS" CXXFLAGS="-O3 -g $COVERAGE_FLAGS" \
  LDFLAGS="$COVERAGE_FLAGS"
mv tests tests_cxx "$ORACLE/default/"
clean_suites
make -j"$MAYHEM_JOBS" tests tests_cxx tests_jni CPPFLAGS=-DUSE_UNWIND JAVA_HOME="$JAVA_HOME" \
  CFLAGS="-O2 -g -funwind-tables $COVERAGE_FLAGS" CXXFLAGS="-O3 -g $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS"
mv tests tests_cxx tests_jni "$ORACLE/unwind/"
clean_suites
