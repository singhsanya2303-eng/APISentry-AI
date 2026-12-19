package dev.apisentry;

public final class SessionTest {
    static void check(boolean valid){ if(!valid) throw new AssertionError(); }
    public static void main(String[] args) {
        Session s = new Session();
        check(!s.locked());
        check(!s.resume(s.token(),5));
        s.hide(100);
        long old=s.token();
        check(s.locked() && !s.expired(300099));
        check(s.expired(300100) && !s.resume(old,300100));
        s.clear();
        s.hide(500000);
        check(!s.resume(old,500001));
        check(s.locked());
        check(s.resume(s.token(),500002));
        check(!s.locked());
        long previous=s.token();
        s.hide(600000);
        check(!s.resume(previous,600000));
        check(!s.resume(s.token(),599999));
        System.out.println("10 lock, expiry and outdated callback checks passed");
    }
}
