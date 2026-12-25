package dev.maplesu.manager.runtime.ultra;

import java.util.concurrent.CancellationException;

/** One pure caller seam; the extra cleanup method compiles against both interface generations. */
public final class IdleGuardPort implements UltraIdleRecoveryAttempt.Port {
    public boolean guard;
    public boolean blockedAfterMark;
    public boolean falseAfterMark;
    public boolean throwDuringMark;
    public boolean throwAfterMark;
    public boolean throwDuringSubmit;
    public int marks;
    public int clears;
    public int submits;
    public final CancellationException cancellation = new CancellationException("fixture cancellation");
    public RuntimeException cleanupFailure;

    @Override public String blockedReason() {
        if (marks > 0 && throwAfterMark) throw cancellation;
        return marks > 0 && blockedAfterMark ? "SDK_IDENTITY_SCOPE_CHANGED" : null;
    }
    @Override public boolean alreadySubmitted() { return guard; }
    @Override public boolean idleVerified() { return true; }
    @Override public boolean helperVerified() { return true; }
    @Override public boolean channelVerified() { return true; }
    @Override public boolean markSubmitted() {
        marks++;
        guard = true;
        if (throwDuringMark) throw cancellation;
        return !falseAfterMark;
    }
    public void clearUnsubmitted() {
        clears++;
        if (cleanupFailure != null) throw cleanupFailure;
        guard = false;
    }
    @Override public String prepare() { return null; }
    @Override public boolean submit() {
        submits++;
        if (throwDuringSubmit) throw cancellation;
        return true;
    }
    @Override public boolean running() { return true; }
    @Override public boolean functionalityVerified() { return true; }
}
