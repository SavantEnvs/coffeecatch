/* libFuzzer harness for coffeecatch's public API (COFFEE_TRY / COFFEE_CATCH /
 * COFFEE_END and the coffeecatch_get_* queries).
 *
 * coffeecatch parses no data: its input surface is the order in which a host
 * program opens and closes catch blocks, faults inside them, and queries the
 * crash report. The fuzz input is that program, read as an op stream:
 *
 *   op % 8 == 0  open a nested COFFEE_TRY (recursive frame, depth <= 8)
 *            1  leave the current TRY body normally (COFFEE_END runs)
 *            2  fault inside the current TRY (kind = next byte: delivery
 *               method, sender si_code, call depth before the fault); a no-op
 *               at depth 0, where a fault is by design fatal
 *            3  coffeecatch_get_signal / get_message / get_backtrace_size
 *            4  coffeecatch_get_backtrace(index = next byte, signed)
 *            5  coffeecatch_get_backtrace_info
 *            6  coffeecatch_cancel_pending_alarm
 *            7  (threaded build) pthread_exit() from inside a TRY, without
 *               COFFEE_END: the thread-exit destructor must release the session
 *
 * Library contract checked after every input (a violation aborts, outside any
 * catch block, so libFuzzer reports it):
 *   - the CATCH block sees the signal of the fault that was raised;
 *   - once the outermost COFFEE_END has run, coffeecatch_inside() == 0
 *     (the reentry count is balanced after a fault collapses nested blocks);
 *   - a fresh COFFEE_TRY still catches a fault (handlers are re-installable).
 *
 * Faults are SIGSTKFLT only; see FAULT_SIG below for why.
 *
 * State kept across inputs: coffeecatch's one-time global init (pthread key,
 * mutex). Every input leaves
 * no session open, the process handlers restored and no pending library timer,
 * so each input's result depends only on that input.
 *
 * Every caught signal makes coffeecatch arm its own 30 s deadlock guard; the
 * CATCH block disarms it with coffeecatch_cancel_pending_alarm(), the library's
 * documented contract for callers that resume after a crash.
 *
 * alarm() shares ITIMER_REAL with libFuzzer's -timeout watchdog, so the harness
 * adds no timer: it saves the engine's ITIMER_REAL on entry and puts it back
 * before returning, after the library's last alarm(0).
 */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include "coffeecatch.h"

#define NOINLINE __attribute__((noinline))
#define MAX_DEPTH 8
#define MAX_THREADS 4

/* Per-thread interpreter state: a caught fault jumps back to the outermost
 * TRY frame, so the cursor must live outside the abandoned frames. */
struct cursor {
  const uint8_t *p;
  size_t n;
  int depth;
  int expected_sig;
  int bad;          /* contract violation seen in a CATCH block */
  int threaded;
};
static __thread struct cursor cur;

static volatile uintptr_t sink;

static int next_byte(int *out) {
  if (cur.n == 0) return 0;
  *out = *cur.p++;
  cur.n--;
  return 1;
}

static void bt_cb(void *arg, const char *module, uintptr_t addr,
                  const char *function, uintptr_t offset) {
  size_t *acc = (size_t *)arg;
  *acc += addr + offset;
  if (module) *acc += strlen(module);
  if (function) *acc += strlen(function);
}

static void query_all(void) {
  size_t acc = 0;
  const char *msg = coffeecatch_get_message();
  if (msg) acc += strlen(msg);
  acc += (size_t)coffeecatch_get_signal();
  acc += coffeecatch_get_backtrace_size();
  coffeecatch_get_backtrace_info(bt_cb, &acc);
  sink = acc;
}

/* The fault signal. coffeecatch catches SIGABRT, SIGILL, SIGTRAP, SIGBUS,
 * SIGFPE, SIGSEGV and (on Linux) SIGSTKFLT through one handler and one code
 * path. The harness raises only SIGSTKFLT, delivered to the calling thread:
 * Mayhem's tracers report every SIGSEGV/SIGABRT/SIGFPE/... a process takes as
 * a crash, even one the program catches by design, so a harness that faults
 * with those signals turns every input into a false defect. A thread-directed
 * SIGSTKFLT drives the same handler, siglongjmp, reentry accounting, backtrace
 * capture and message formatting without looking like a crash. */
#define FAULT_SIG SIGSTKFLT

static NOINLINE void deliver(int how) {
  cur.expected_sig = FAULT_SIG;
  switch ((unsigned)how % 4) {
  case 0: raise(FAULT_SIG); break;
  case 1: pthread_kill(pthread_self(), FAULT_SIG); break;
  case 2: syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), FAULT_SIG); break;
  default: {
    /* queued to this thread with a fuzzer-chosen sender code: reaches
     * coffeecatch_desc_sig's si_code handling (SI_USER/SI_QUEUE/SI_TKILL...) */
    static const int codes[] = { SI_USER, SI_QUEUE, SI_TIMER, SI_MESGQ,
                                 SI_ASYNCIO, SI_SIGIO, SI_TKILL };
    int b = 0;
    siginfo_t si;
    next_byte(&b);
    memset(&si, 0, sizeof(si));
    si.si_signo = FAULT_SIG;
    si.si_code = codes[(unsigned)b % (sizeof(codes) / sizeof(codes[0]))];
    si.si_pid = getpid();
    si.si_uid = getuid();
    if (syscall(SYS_rt_tgsigqueueinfo, getpid(), (pid_t)syscall(SYS_gettid),
                FAULT_SIG, &si) != 0)
      raise(FAULT_SIG);
    break;
  }
  }
  cur.expected_sig = 0;
}

/* Fault from a deeper call chain, so the captured backtrace length varies. */
static NOINLINE void deep(int frames, int how) {
  volatile char pad[16];
  pad[0] = (char)frames;
  if (frames > 0) deep(frames - 1, how);
  else deliver(how);
  sink += (uintptr_t)pad[0];
}

static NOINLINE void fault(void) {
  int kind = 0;
  next_byte(&kind);
  if ((unsigned)kind & 0x80) deep((kind >> 2) & 0x1f, kind);
  else deliver(kind);
}

static NOINLINE void run_ops(void);

/* One TRY level. Returns when its body ends (op 1 / end of input) or after
 * its CATCH ran (a fault in this or any nested level lands here if it is the
 * outermost one). */
static NOINLINE void try_level(void) {
  cur.depth++;
  COFFEE_TRY() {
    run_ops();
  } COFFEE_CATCH() {
    const int sig = coffeecatch_get_signal();
    if (cur.expected_sig != 0 && sig != cur.expected_sig) cur.bad = 1;
    if (!coffeecatch_inside()) cur.bad = 2;
    cur.expected_sig = 0;
    query_all();
    coffeecatch_cancel_pending_alarm();
    /* the jump abandoned every nested frame: this is the outermost level */
    cur.depth = 1;
  } COFFEE_END();
  cur.depth--;
}

static NOINLINE void run_ops(void) {
  int op;
  while (next_byte(&op)) {
    switch (op % 8) {
    case 0:
      if (cur.depth < MAX_DEPTH) try_level();
      break;
    case 1:
      if (cur.depth > 0) return;
      break;
    case 2:
      if (cur.depth > 0) fault();
      break;
    case 3: {
      const char *m = coffeecatch_get_message();
      sink = (uintptr_t)coffeecatch_get_signal() + coffeecatch_get_backtrace_size() +
             (m ? strlen(m) : 0);
      break;
    }
    case 4: {
      int b = 0;
      next_byte(&b);
      sink = coffeecatch_get_backtrace((ssize_t)(int8_t)b);
      break;
    }
    case 5: {
      size_t acc = 0;
      coffeecatch_get_backtrace_info(bt_cb, &acc);
      sink = acc;
      break;
    }
    case 6:
      coffeecatch_cancel_pending_alarm();
      break;
    case 7:
      if (cur.threaded && cur.depth > 0) pthread_exit(NULL);
      break;
    }
  }
}

static void fail(const char *what) {
  fprintf(stderr, "coffeecatch contract violated: %s\n", what);
  abort();
}

static NOINLINE void check_fresh_try(void) {
  volatile int caught = 0;
  COFFEE_TRY() {
    raise(FAULT_SIG);
  } COFFEE_CATCH() {
    caught = coffeecatch_get_signal() == FAULT_SIG;
    coffeecatch_cancel_pending_alarm();
  } COFFEE_END();
  if (!caught) fail("a fresh COFFEE_TRY did not catch the fault signal");
  if (coffeecatch_inside()) fail("inside() after a fresh TRY/END");
}

/* Run one op stream on the calling thread; returns the violation code. */
static int run_stream(const uint8_t *data, size_t size, int threaded) {
  memset(&cur, 0, sizeof(cur));
  cur.p = data;
  cur.n = size;
  cur.threaded = threaded;
  run_ops();
  if (cur.bad == 1) fail("CATCH saw a different signal than the fault raised");
  if (cur.bad == 2) fail("coffeecatch_inside() == 0 inside a CATCH block");
  if (coffeecatch_inside()) fail("coffeecatch_inside() != 0 after the outermost COFFEE_END");
  return 0;
}

/* Put back libFuzzer's ITIMER_REAL, which coffeecatch's alarm(30)/alarm(0)
 * replaced; called once no library alarm is pending. */
static void restore_engine_timer(const struct itimerval *saved) {
  setitimer(ITIMER_REAL, saved, NULL);
}

#ifdef COFFEE_FUZZ_THREADS
struct job {
  const uint8_t *data;
  size_t size;
  pthread_barrier_t *barrier;
};

static void *thread_main(void *arg) {
  struct job *j = (struct job *)arg;
  pthread_barrier_wait(j->barrier);
  run_stream(j->data, j->size, 1);
  check_fresh_try();
  return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pthread_t th[MAX_THREADS];
  struct job jobs[MAX_THREADS];
  pthread_barrier_t barrier;
  size_t nthreads, chunk, i;

  struct itimerval engine_timer;

  if (size < 1) return 0;
  getitimer(ITIMER_REAL, &engine_timer);
  nthreads = 1 + data[0] % MAX_THREADS;
  data++;
  size--;
  chunk = size / nthreads;
  pthread_barrier_init(&barrier, NULL, (unsigned)nthreads);
  for (i = 0; i < nthreads; i++) {
    jobs[i].data = data + i * chunk;
    jobs[i].size = (i + 1 == nthreads) ? size - i * chunk : chunk;
    jobs[i].barrier = &barrier;
    if (pthread_create(&th[i], NULL, thread_main, &jobs[i]) != 0) abort();
  }
  for (i = 0; i < nthreads; i++) pthread_join(th[i], NULL);
  pthread_barrier_destroy(&barrier);
  /* every thread is gone, some without COFFEE_END: the main thread holds no
   * session and the global handlers can still be installed and removed */
  if (coffeecatch_inside()) fail("main thread inside() after joining workers");
  check_fresh_try();
  restore_engine_timer(&engine_timer);
  return 0;
}
#else
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct itimerval engine_timer;

  getitimer(ITIMER_REAL, &engine_timer);
  run_stream(data, size, 0);
  check_fresh_try();
  restore_engine_timer(&engine_timer);
  return 0;
}
#endif
