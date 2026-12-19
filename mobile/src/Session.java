package dev.apisentry;

/** No key or report data is held by the lock. */
final class Session {
    private long hiddenAt = -1;
    private long generation;
    void hide(long now) { hiddenAt = now; generation++; }
    boolean locked() { return hiddenAt >= 0; }
    boolean expired(long now) { return locked() && (now < hiddenAt || now - hiddenAt >= 300000); }
    long token() { return generation; }
    boolean resume(long attempt, long now) {
        if (!locked() || attempt != generation || expired(now)) return false;
        clear();
        return true;
    }
    void clear() { generation++; hiddenAt = -1; }
}
