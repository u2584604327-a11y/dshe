package com.dsh.android.p50;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/** Exercises the worker's actual deadline with real Node child exits. */
public final class MainStartupDeadlineTest {
  private static void require(boolean condition, String message) {
    if (!condition) throw new AssertionError(message);
  }

  private static Process waitingNode(String node) throws Exception {
    return new ProcessBuilder(node, "--eval", "process.stdin.on('end',()=>process.exit(17));process.stdin.resume()").start();
  }

  private static void dispose(Process child) throws InterruptedException {
    child.destroyForcibly();
    require(child.waitFor(5, TimeUnit.SECONDS), "child cleanup");
  }

  @FunctionalInterface
  public interface Checkpoint {
    void verify(int seconds) throws Exception;
  }

  /** Host control with the same 90-second policy and the caller's real HTTP checks. */
  public static void verifyLongLifetime(Process child, Checkpoint checkpoint) throws Exception {
    P50OriginalNodeFixedChild.MainStartupDeadline deadline =
        new P50OriginalNodeFixedChild.MainStartupDeadline(child, TimeUnit.SECONDS.toNanos(90));
    ExecutorService waiter = Executors.newSingleThreadExecutor();
    Future<Boolean> exit = waiter.submit(deadline::awaitExit);
    try {
      require(deadline.confirm(), "HTTP-verified process receives the live lease");
      long confirmedAt = System.nanoTime();
      for (int seconds : new int[]{120, 180, 195}) {
        long remaining = TimeUnit.SECONDS.toNanos(seconds) - (System.nanoTime() - confirmedAt);
        if (remaining > 0) require(!child.waitFor(remaining, TimeUnit.NANOSECONDS), "long child exited early");
        require(child.isAlive() && !exit.isDone(), "verified child remains alive without startup timeout");
        checkpoint.verify(seconds);
      }
    } finally {
      waiter.shutdownNow();
    }
  }

  public static void main(String[] args) throws Exception {
    String node = args[0];
    Process unverified = waitingNode(node);
    long shortBoot = TimeUnit.MILLISECONDS.toNanos(150);
    P50OriginalNodeFixedChild.MainStartupDeadline expired =
        new P50OriginalNodeFixedChild.MainStartupDeadline(unverified, shortBoot);
    try {
      require(!expired.awaitExit(), "unverified live child must time out");
      require(!expired.confirm(), "late proof must not revive the expired lease");
    } finally {
      dispose(unverified);
    }

    Process verified = waitingNode(node);
    ExecutorService waits = Executors.newSingleThreadExecutor();
    try {
      P50OriginalNodeFixedChild.MainStartupDeadline live =
          new P50OriginalNodeFixedChild.MainStartupDeadline(verified, TimeUnit.SECONDS.toNanos(1));
      Future<Boolean> done = waits.submit(live::awaitExit);
      require(live.confirm(), "first proof grants live lifetime");
      require(!live.confirm(), "proof is single use");
      require(!verified.waitFor(1250, TimeUnit.MILLISECONDS) && !done.isDone(),
          "verified process must outlive its boot timeout");
      verified.getOutputStream().close();
      require(done.get(5, TimeUnit.SECONDS) && verified.exitValue() == 17,
          "runtime reports real exit after stdin EOF");
    } finally {
      try { dispose(verified); } finally { waits.shutdownNow(); }
    }

    Process early = new ProcessBuilder(node, "--eval", "process.exit(13)").start();
    try {
      P50OriginalNodeFixedChild.MainStartupDeadline boot =
          new P50OriginalNodeFixedChild.MainStartupDeadline(early, TimeUnit.SECONDS.toNanos(5));
      require(boot.awaitExit() && early.exitValue() == 13, "pre-Ready exit is preserved");
      require(!boot.confirm(), "exited child cannot acquire live lifetime");
    } finally {
      dispose(early);
    }
    System.out.println("WEB_MAIN_BOOT_DEADLINE_AND_VERIFIED_LIFETIME=PASS_HOST");
  }
}
