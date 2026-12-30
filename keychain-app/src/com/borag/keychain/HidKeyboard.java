package com.borag.keychain;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;

/**
 * Pure Java USB HID 1.11 Boot Keyboard scancode injector over /dev/hidg*.
 * Supports ES-LATAM, ES-ES, and US layouts with full dead-key sequencing
 * (acute, diaeresis, circumflex, grave) plus optional host Unicode fallbacks:
 *   - UNICODE_LINUX:   ISO 14755 Ctrl+Shift+U <hex> Space (all Unicode codepoints)
 *   - UNICODE_WINDOWS: Alt + Numpad 0xxx (full Windows-1252 / KeePass High-ANSI)
 *   - UNICODE_OFF:     Strict physical/dead keys only (BIOS / GRUB / TTY)
 */
public final class HidKeyboard {

    public static final int LAYOUT_LATAM = 0;
    public static final int LAYOUT_ES    = 1;
    public static final int LAYOUT_US    = 2;

    public static final int UNICODE_LINUX   = 0;
    public static final int UNICODE_WINDOWS = 1;
    public static final int UNICODE_OFF     = 2;

    public static final byte MOD_NONE   = 0x00;
    public static final byte MOD_LCTRL  = 0x01;
    public static final byte MOD_LSHIFT = 0x02;
    public static final byte MOD_LALT   = 0x04;
    public static final byte MOD_RALT   = 0x40; // AltGr

    public static final byte KEY_ENTER     = 0x28;
    public static final byte KEY_ESC       = 0x29;
    public static final byte KEY_BACKSPACE = 0x2A;
    public static final byte KEY_TAB       = 0x2B;
    public static final byte KEY_SPACE     = 0x2C;

    private static final byte KEY_U        = 0x18;
    private static final byte KEY_KP_1     = 0x59;
    private static final byte KEY_KP_0     = 0x62;

    public static final class TypeResult {
        public final int typed;
        public final int skipped;
        public TypeResult(int typed, int skipped) {
            this.typed = typed;
            this.skipped = skipped;
        }
    }

    private static final class KeyStroke {
        byte deadMod;
        byte deadCode;
        byte mod;
        byte code;
        boolean flushDeadWithSpace;
    }

    public static File findHidDevice() {
        // Direct stat only (never list /dev directory, which triggers SELinux avc denied on untrusted_app)
        File f0 = new File("/dev/hidg0");
        if (f0.exists()) return f0;
        File f1 = new File("/dev/hidg1");
        if (f1.exists()) return f1;
        return null;
    }

    public static boolean isHidReady() {
        return findHidDevice() != null;
    }

    /**
     * Opens a root-privileged stdin pipe to /dev/hidg* (executes in u:r:magisk:s0 under SELinux Enforcing).
     * Keystrokes stream as raw 8-byte binary frames over stdin — never exposed in argv, ps, or Magisk logs.
     */
    public static final class NoDeviceException extends IOException {
        public NoDeviceException() { super("/dev/hidg* not found"); }
    }

    public static final class WriteFailedException extends IOException {
        public final int exitCode;
        public WriteFailedException(int exitCode) {
            super("HID write failed (exit " + exitCode + ")");
            this.exitCode = exitCode;
        }
    }

    private static final class HidSink implements AutoCloseable {
        final OutputStream os;
        final Process proc; // null when using direct no-root FileOutputStream

        HidSink(OutputStream os, Process proc) {
            this.os = os;
            this.proc = proc;
        }

        @Override
        public void close() throws IOException {
            try {
                if (os != null) {
                    os.flush();
                    os.close();
                }
            } finally {
                if (proc != null) {
                    try {
                        int rc = proc.waitFor();
                        if (rc != 0) {
                            throw new WriteFailedException(rc);
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        proc.destroy();
                    }
                }
            }
        }

        void abort() {
            try { if (os != null) os.close(); } catch (Exception ignored) {}
            if (proc != null) proc.destroy();
        }
    }

    /**
     * Opens /dev/hidg* directly via FileOutputStream when permitted by SELinux (no-root Air-Gap build),
     * or falls back to a root stdin pipe (su -c "cat > /dev/hidg*") on rooted builds.
     */
    private static HidSink openHidSink() throws IOException {
        File dev = findHidDevice();
        if (dev == null) {
            throw new NoDeviceException();
        }
        try {
            return new HidSink(new FileOutputStream(dev), null);
        } catch (IOException | SecurityException directErr) {
            if (!RootShell.hasSu()) {
                throw directErr;
            }
            ProcessBuilder pb = new ProcessBuilder(RootShell.findSu(), "-c", "cat > " + dev.getAbsolutePath());
            pb.redirectErrorStream(true);
            Process p = pb.start();
            return new HidSink(p.getOutputStream(), p);
        }
    }

    private static void sleepMs(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    private static void sendReport(OutputStream os, byte[] report) throws IOException {
        os.write(report);
        os.flush();
    }

    private static void sendKey(OutputStream os, byte mod, byte code, long delayMs) throws IOException {
        if (delayMs < 5) delayMs = 5;
        if (delayMs > 200) delayMs = 200;
        long modD = Math.max(5L, delayMs / 2L);

        byte[] modOnly = new byte[] { mod, 0, 0, 0, 0, 0, 0, 0 };
        byte[] down    = new byte[] { mod, 0, code, 0, 0, 0, 0, 0 };
        byte[] up      = new byte[] { 0, 0, 0, 0, 0, 0, 0, 0 };

        if (mod != 0) {
            sendReport(os, modOnly);
            sleepMs(modD);
            sendReport(os, down);
            sleepMs(delayMs);
            sendReport(os, modOnly);
            sleepMs(modD);
            sendReport(os, up);
            sleepMs(delayMs);
        } else {
            long hold = (code == KEY_ENTER && delayMs < 60) ? 60 : delayMs;
            sendReport(os, down);
            sleepMs(hold);
            sendReport(os, up);
            sleepMs(delayMs);
        }
    }

    /**
     * ISO 14755 Unicode input on Linux (GTK / Qt / IBus / fcitx5 / Chromium / Firefox):
     * Ctrl+Shift+U -> hex codepoint digits -> Space.
     * Hex digits 0-9 and a-f share identical USB HID keycodes across US, LATAM, and ES.
     */
    private static boolean sendUnicodeLinux(OutputStream os, int cp, long delayMs) throws IOException {
        if (cp < 0x20 || cp > 0x10FFFF) return false;
        long uD   = Math.max(25L, delayMs);
        long hexD = Math.max(20L, delayMs);

        // Let any preceding keystroke settle before invoking IBus/GTK ISO 14755 preedit
        sleepMs(Math.max(45L, delayMs * 2L));
        sendKey(os, (byte) (MOD_LCTRL | MOD_LSHIFT), KEY_U, uD);
        sleepMs(Math.max(65L, delayMs * 3L));

        String hex = Integer.toHexString(cp);
        for (int i = 0; i < hex.length(); i++) {
            char c = hex.charAt(i);
            byte code;
            if (c >= 'a' && c <= 'f') {
                code = (byte) (0x04 + (c - 'a'));
            } else if (c >= '1' && c <= '9') {
                code = (byte) (0x1e + (c - '1'));
            } else {
                code = 0x27; // '0'
            }
            sendKey(os, MOD_NONE, code, hexD);
        }
        sendKey(os, MOD_NONE, KEY_SPACE, hexD);
        // Wait for async IBus/Wayland D-Bus commit to finish before the next key or next Ctrl+Shift+U
        sleepMs(Math.max(85L, delayMs * 4L));
        return true;
    }

    /**
     * Maps a Unicode codepoint to its Windows-1252 single-byte value (128..255),
     * covering 100% of KeePass High-ANSI characters, or -1 if unrepresentable.
     */
    private static int unicodeToWin1252(int cp) {
        if (cp >= 0xA0 && cp <= 0xFF) return cp;
        switch (cp) {
            case 0x20AC: return 128; // €
            case 0x201A: return 130; // ‚
            case 0x0192: return 131; // ƒ
            case 0x201E: return 132; // „
            case 0x2026: return 133; // …
            case 0x2020: return 134; // †
            case 0x2021: return 135; // ‡
            case 0x02C6: return 136; // ˆ
            case 0x2030: return 137; // ‰
            case 0x0160: return 138; // Š
            case 0x2039: return 139; // ‹
            case 0x0152: return 140; // Œ
            case 0x017D: return 142; // Ž
            case 0x2018: return 145; // ‘
            case 0x2019: return 146; // ’
            case 0x201C: return 147; // “
            case 0x201D: return 148; // ”
            case 0x2022: return 149; // •
            case 0x2013: return 150; // –
            case 0x2014: return 151; // —
            case 0x02DC: return 152; // ˜
            case 0x2122: return 153; // ™
            case 0x0161: return 154; // š
            case 0x203A: return 155; // ›
            case 0x0153: return 156; // œ
            case 0x017E: return 158; // ž
            case 0x0178: return 159; // Ÿ
            default:     return -1;
        }
    }

    /**
     * Windows Alt + Numpad 0xxx entry (keeps Left Alt held continuously across all 4 keypad digits).
     */
    private static boolean sendUnicodeWindows(OutputStream os, int cp, long delayMs) throws IOException {
        int w = unicodeToWin1252(cp);
        if (w < 0) return false;

        long d = Math.max(20L, delayMs);
        sleepMs(Math.max(30L, delayMs * 2L));
        int[] digits = new int[] { 0, (w / 100) % 10, (w / 10) % 10, w % 10 };
        byte[] altHold = new byte[] { MOD_LALT, 0, 0, 0, 0, 0, 0, 0 };
        byte[] up      = new byte[] { 0, 0, 0, 0, 0, 0, 0, 0 };

        sendReport(os, altHold);
        sleepMs(d);
        for (int digit : digits) {
            byte kp = (digit == 0) ? KEY_KP_0 : (byte) (KEY_KP_1 + (digit - 1));
            sendReport(os, new byte[] { MOD_LALT, 0, kp, 0, 0, 0, 0, 0 });
            sleepMs(d);
            sendReport(os, altHold);
            sleepMs(d);
        }
        sendReport(os, up);
        sleepMs(Math.max(60L, delayMs * 3L));
        return true;
    }

    public static void sendSpecialKey(byte mod, byte code, long delayMs) throws IOException {
        HidSink sink = openHidSink();
        try {
            sendKey(sink.os, mod, code, delayMs);
            sink.close();
            sink = null;
        } finally {
            if (sink != null) sink.abort();
        }
    }

    /**
     * Types a char[] buffer over USB HID and wipes the buffer immediately in finally{}.
     * Returns number of characters typed (legacy overload using Linux Unicode fallback).
     */
    public static int typeCharsAndWipe(char[] buf, int layout, long delayMs, boolean appendEnter) throws IOException {
        return typeCharsAndWipe(buf, layout, UNICODE_LINUX, delayMs, appendEnter).typed;
    }

    /**
     * Types a char[] buffer over USB HID with configurable Unicode fallback and wipes the buffer in finally{}.
     */
    public static TypeResult typeCharsAndWipe(
            char[] buf, int layout, int unicodeMode, long delayMs, boolean appendEnter) throws IOException {
        int typed = 0;
        int skipped = 0;
        HidSink sink = null;
        try {
            sink = openHidSink();
            KeyStroke ks = new KeyStroke();
            for (int i = 0; i < buf.length; ) {
                int cp = Character.codePointAt(buf, i);
                i += Character.charCount(cp);
                if (cp == '\r') continue;

                if (lookupKey(layout, cp, ks)) {
                    if (cp == '\n' && typed > 0) sleepMs(200);
                    if (ks.deadCode != 0) {
                        sendKey(sink.os, ks.deadMod, ks.deadCode, delayMs);
                    }
                    sendKey(sink.os, ks.mod, ks.code, delayMs);
                    if (ks.flushDeadWithSpace) {
                        sendKey(sink.os, MOD_NONE, KEY_SPACE, delayMs);
                    }
                    typed++;
                } else if (unicodeMode == UNICODE_LINUX && sendUnicodeLinux(sink.os, cp, delayMs)) {
                    typed++;
                } else if (unicodeMode == UNICODE_WINDOWS && sendUnicodeWindows(sink.os, cp, delayMs)) {
                    typed++;
                } else {
                    skipped++;
                }
            }
            if (appendEnter) {
                if (typed > 0) sleepMs(150);
                sendKey(sink.os, MOD_NONE, KEY_ENTER, delayMs);
            }
            sink.close();
            sink = null;
            return new TypeResult(typed, skipped);
        } finally {
            Arrays.fill(buf, '\0');
            if (sink != null) sink.abort();
        }
    }

    private static boolean lookupKey(int layout, int cp, KeyStroke k) {
        k.deadMod = 0;
        k.deadCode = 0;
        k.mod = 0;
        k.code = 0;
        k.flushDeadWithSpace = false;

        if (cp >= 'a' && cp <= 'z') { k.code = (byte) (0x04 + (cp - 'a')); return true; }
        if (cp >= 'A' && cp <= 'Z') { k.mod = MOD_LSHIFT; k.code = (byte) (0x04 + (cp - 'A')); return true; }
        if (cp >= '1' && cp <= '9') { k.code = (byte) (0x1e + (cp - '1')); return true; }
        if (cp == '0')  { k.code = 0x27; return true; }
        if (cp == ' ')  { k.code = KEY_SPACE; return true; }
        if (cp == '\t') { k.code = KEY_TAB; return true; }
        if (cp == '\n') { k.code = KEY_ENTER; return true; }
        if (cp == '\r') { return false; }

        if (layout == LAYOUT_US) {
            switch (cp) {
                case '!': k.mod = MOD_LSHIFT; k.code = 0x1e; return true;
                case '@': k.mod = MOD_LSHIFT; k.code = 0x1f; return true;
                case '#': k.mod = MOD_LSHIFT; k.code = 0x20; return true;
                case '$': k.mod = MOD_LSHIFT; k.code = 0x21; return true;
                case '%': k.mod = MOD_LSHIFT; k.code = 0x22; return true;
                case '^': k.mod = MOD_LSHIFT; k.code = 0x23; return true;
                case '&': k.mod = MOD_LSHIFT; k.code = 0x24; return true;
                case '*': k.mod = MOD_LSHIFT; k.code = 0x25; return true;
                case '(': k.mod = MOD_LSHIFT; k.code = 0x26; return true;
                case ')': k.mod = MOD_LSHIFT; k.code = 0x27; return true;
                case '-': k.code = 0x2d; return true;
                case '_': k.mod = MOD_LSHIFT; k.code = 0x2d; return true;
                case '=': k.code = 0x2e; return true;
                case '+': k.mod = MOD_LSHIFT; k.code = 0x2e; return true;
                case '[': k.code = 0x2f; return true;
                case '{': k.mod = MOD_LSHIFT; k.code = 0x2f; return true;
                case ']': k.code = 0x30; return true;
                case '}': k.mod = MOD_LSHIFT; k.code = 0x30; return true;
                case '\\': k.code = 0x31; return true;
                case '|': k.mod = MOD_LSHIFT; k.code = 0x31; return true;
                case ';': k.code = 0x33; return true;
                case ':': k.mod = MOD_LSHIFT; k.code = 0x33; return true;
                case '\'': k.code = 0x34; return true;
                case '"': k.mod = MOD_LSHIFT; k.code = 0x34; return true;
                case '`': k.code = 0x35; return true;
                case '~': k.mod = MOD_LSHIFT; k.code = 0x35; return true;
                case ',': k.code = 0x36; return true;
                case '<': k.mod = MOD_LSHIFT; k.code = 0x36; return true;
                case '.': k.code = 0x37; return true;
                case '>': k.mod = MOD_LSHIFT; k.code = 0x37; return true;
                case '/': k.code = 0x38; return true;
                case '?': k.mod = MOD_LSHIFT; k.code = 0x38; return true;
                default: return false;
            }
        }

        // Common symbols for ES-LATAM and ES-ES
        switch (cp) {
            case '!': k.mod = MOD_LSHIFT; k.code = 0x1e; return true;
            case '"': k.mod = MOD_LSHIFT; k.code = 0x1f; return true;
            case '$': k.mod = MOD_LSHIFT; k.code = 0x21; return true;
            case '%': k.mod = MOD_LSHIFT; k.code = 0x22; return true;
            case '&': k.mod = MOD_LSHIFT; k.code = 0x23; return true;
            case '/': k.mod = MOD_LSHIFT; k.code = 0x24; return true;
            case '(': k.mod = MOD_LSHIFT; k.code = 0x25; return true;
            case ')': k.mod = MOD_LSHIFT; k.code = 0x26; return true;
            case '=': k.mod = MOD_LSHIFT; k.code = 0x27; return true;
            case '\'': k.code = 0x2d; return true;
            case '?': k.mod = MOD_LSHIFT; k.code = 0x2d; return true;
            case '+': k.code = 0x30; return true;
            case '*': k.mod = MOD_LSHIFT; k.code = 0x30; return true;
            case ',': k.code = 0x36; return true;
            case ';': k.mod = MOD_LSHIFT; k.code = 0x36; return true;
            case '.': k.code = 0x37; return true;
            case ':': k.mod = MOD_LSHIFT; k.code = 0x37; return true;
            case '-': k.code = 0x38; return true;
            case '_': k.mod = MOD_LSHIFT; k.code = 0x38; return true;
            case '<': k.code = 0x64; return true;
            case '>': k.mod = MOD_LSHIFT; k.code = 0x64; return true;
            case 0x00F1: k.code = 0x33; return true; // ñ
            case 0x00D1: k.mod = MOD_LSHIFT; k.code = 0x33; return true; // Ñ
        }

        // Full native dead-key compositions for ES-LATAM and ES-ES:
        // acute (´), diaeresis (¨), circumflex (^), and grave (`)
        byte acuteKey = (layout == LAYOUT_LATAM) ? (byte) 0x2f : (byte) 0x34;
        byte circMod  = (layout == LAYOUT_LATAM) ? MOD_RALT    : MOD_LSHIFT;
        byte circKey  = (layout == LAYOUT_LATAM) ? (byte) 0x34 : (byte) 0x2f;
        byte graveMod = (layout == LAYOUT_LATAM) ? MOD_RALT    : MOD_NONE;
        byte graveKey = (layout == LAYOUT_LATAM) ? (byte) 0x31 : (byte) 0x2f;

        switch (cp) {
            // Acute (´) — ý/Ý handled via Unicode fallback for Windows compatibility
            case 0x00E1: k.deadCode = acuteKey; k.code = 0x04; return true; // á
            case 0x00E9: k.deadCode = acuteKey; k.code = 0x08; return true; // é
            case 0x00ED: k.deadCode = acuteKey; k.code = 0x0c; return true; // í
            case 0x00F3: k.deadCode = acuteKey; k.code = 0x12; return true; // ó
            case 0x00FA: k.deadCode = acuteKey; k.code = 0x18; return true; // ú
            case 0x00C1: k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x04; return true; // Á
            case 0x00C9: k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x08; return true; // É
            case 0x00CD: k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x0c; return true; // Í
            case 0x00D3: k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x12; return true; // Ó
            case 0x00DA: k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x18; return true; // Ú

            // Diaeresis (¨) — Ÿ handled via Unicode fallback for Windows compatibility
            case 0x00E4: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.code = 0x04; return true; // ä
            case 0x00EB: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.code = 0x08; return true; // ë
            case 0x00EF: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.code = 0x0c; return true; // ï
            case 0x00F6: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.code = 0x12; return true; // ö
            case 0x00FC: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.code = 0x18; return true; // ü
            case 0x00FF: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.code = 0x1c; return true; // ÿ
            case 0x00C4: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x04; return true; // Ä
            case 0x00CB: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x08; return true; // Ë
            case 0x00CF: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x0c; return true; // Ï
            case 0x00D6: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x12; return true; // Ö
            case 0x00DC: k.deadMod = MOD_LSHIFT; k.deadCode = acuteKey; k.mod = MOD_LSHIFT; k.code = 0x18; return true; // Ü

            // Circumflex (^)
            case 0x00E2: k.deadMod = circMod; k.deadCode = circKey; k.code = 0x04; return true; // â
            case 0x00EA: k.deadMod = circMod; k.deadCode = circKey; k.code = 0x08; return true; // ê
            case 0x00EE: k.deadMod = circMod; k.deadCode = circKey; k.code = 0x0c; return true; // î
            case 0x00F4: k.deadMod = circMod; k.deadCode = circKey; k.code = 0x12; return true; // ô
            case 0x00FB: k.deadMod = circMod; k.deadCode = circKey; k.code = 0x18; return true; // û
            case 0x00C2: k.deadMod = circMod; k.deadCode = circKey; k.mod = MOD_LSHIFT; k.code = 0x04; return true; // Â
            case 0x00CA: k.deadMod = circMod; k.deadCode = circKey; k.mod = MOD_LSHIFT; k.code = 0x08; return true; // Ê
            case 0x00CE: k.deadMod = circMod; k.deadCode = circKey; k.mod = MOD_LSHIFT; k.code = 0x0c; return true; // Î
            case 0x00D4: k.deadMod = circMod; k.deadCode = circKey; k.mod = MOD_LSHIFT; k.code = 0x12; return true; // Ô
            case 0x00DB: k.deadMod = circMod; k.deadCode = circKey; k.mod = MOD_LSHIFT; k.code = 0x18; return true; // Û

            // Grave (`)
            case 0x00E0: k.deadMod = graveMod; k.deadCode = graveKey; k.code = 0x04; return true; // à
            case 0x00E8: k.deadMod = graveMod; k.deadCode = graveKey; k.code = 0x08; return true; // è
            case 0x00EC: k.deadMod = graveMod; k.deadCode = graveKey; k.code = 0x0c; return true; // ì
            case 0x00F2: k.deadMod = graveMod; k.deadCode = graveKey; k.code = 0x12; return true; // ò
            case 0x00F9: k.deadMod = graveMod; k.deadCode = graveKey; k.code = 0x18; return true; // ù
            case 0x00C0: k.deadMod = graveMod; k.deadCode = graveKey; k.mod = MOD_LSHIFT; k.code = 0x04; return true; // À
            case 0x00C8: k.deadMod = graveMod; k.deadCode = graveKey; k.mod = MOD_LSHIFT; k.code = 0x08; return true; // È
            case 0x00CC: k.deadMod = graveMod; k.deadCode = graveKey; k.mod = MOD_LSHIFT; k.code = 0x0c; return true; // Ì
            case 0x00D2: k.deadMod = graveMod; k.deadCode = graveKey; k.mod = MOD_LSHIFT; k.code = 0x12; return true; // Ò
            case 0x00D9: k.deadMod = graveMod; k.deadCode = graveKey; k.mod = MOD_LSHIFT; k.code = 0x18; return true; // Ù
        }

        if (layout == LAYOUT_LATAM) {
            switch (cp) {
                case '|': k.code = 0x35; return true;
                case '@': k.mod = MOD_RALT; k.code = 0x14; return true;
                case '#': k.mod = MOD_LSHIFT; k.code = 0x20; return true;
                case '~': k.mod = MOD_RALT; k.code = 0x30; return true;
                case '\\': k.mod = MOD_RALT; k.code = 0x2d; return true;
                case 0x00BF: k.code = 0x2e; return true; // ¿
                case 0x00A1: k.mod = MOD_LSHIFT; k.code = 0x2e; return true; // ¡
                case '{': k.code = 0x34; return true;
                case '[': k.mod = MOD_LSHIFT; k.code = 0x34; return true;
                case '^': k.mod = MOD_RALT; k.code = 0x34; k.flushDeadWithSpace = true; return true;
                case '}': k.code = 0x31; return true;
                case ']': k.mod = MOD_LSHIFT; k.code = 0x31; return true;
                case '`': k.mod = MOD_RALT; k.code = 0x31; k.flushDeadWithSpace = true; return true;
                case 0x00B0: k.mod = MOD_LSHIFT; k.code = 0x35; return true; // °
                case 0x00AC: k.mod = MOD_RALT; k.code = 0x35; return true; // ¬
            }
        } else if (layout == LAYOUT_ES) {
            switch (cp) {
                case '|': k.mod = MOD_RALT; k.code = 0x1e; return true;
                case '@': k.mod = MOD_RALT; k.code = 0x1f; return true;
                case '#': k.mod = MOD_RALT; k.code = 0x20; return true;
                case '~': k.mod = MOD_RALT; k.code = 0x21; return true;
                case '\\': k.mod = MOD_RALT; k.code = 0x35; return true;
                case 0x00A1: k.code = 0x2e; return true; // ¡
                case 0x00BF: k.mod = MOD_LSHIFT; k.code = 0x2e; return true; // ¿
                case '`': k.code = 0x2f; k.flushDeadWithSpace = true; return true;
                case '^': k.mod = MOD_LSHIFT; k.code = 0x2f; k.flushDeadWithSpace = true; return true;
                case '[': k.mod = MOD_RALT; k.code = 0x2f; return true;
                case ']': k.mod = MOD_RALT; k.code = 0x30; return true;
                case '{': k.mod = MOD_RALT; k.code = 0x34; return true;
                case '}': k.mod = MOD_RALT; k.code = 0x31; return true;
                case 0x00E7: k.code = 0x31; return true; // ç
                case 0x00C7: k.mod = MOD_LSHIFT; k.code = 0x31; return true; // Ç
                case 0x00BA: k.code = 0x35; return true; // º
                case 0x00AA: k.mod = MOD_LSHIFT; k.code = 0x35; return true; // ª
                case 0x00B7: k.mod = MOD_LSHIFT; k.code = 0x20; return true; // ·
            }
        }
        return false;
    }
}
