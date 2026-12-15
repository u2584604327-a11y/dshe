package com.dsh.android.engine;

/** Fixed at compile time. Never selected by an Intent, Binder, account or preference. */
public final class WorkspaceBuild {
    private WorkspaceBuild() {}
    public static final String PACKAGE = "com.dsh.android.next";
    static final String PRIVATE_PREFIX = "next";
    static final String GRANT_DOMAIN = "DSH Next Platform grant v1\n";
    static final String DISPLAY = "DSH Next";
    static final boolean ORIGINAL = false;
}
