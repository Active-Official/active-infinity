package ai.activeinfinity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Active Infinity for the JVM (Java, Kotlin, Scala).
 *
 * <p>One canonicalizer: validation, content hash, canonical re-encode and
 * redacted JSON call the Rust reference through JNI.
 */
public final class ActiveInfinity {
    public static final int ABI = 1;

    /** A stable {@code infinity/...} failure from the reference codec. */
    public static final class Error extends RuntimeException {
        private final String code;
        private final int status;

        Error(String code, int status) {
            super(code + " (status " + status + ")");
            this.code = code;
            this.status = status;
        }

        public String code() {
            return code;
        }

        public int status() {
            return status;
        }
    }

    private ActiveInfinity() {}

    public static void checkAbi() {
        if (Native.abiVersion() != ABI) {
            throw new Error("infinity/abi-mismatch", -1);
        }
    }

    static void check(int status) {
        if (status != 0) {
            throw new Error(Native.lastError(), status);
        }
    }

    public static void validate(byte[] image) {
        checkAbi();
        check(Native.validate(image));
    }

    // INF-POLY-03: `validate` already proves the canonical form (INF-02);
    // this states the requirement explicitly.
    public static void validateCanonical(byte[] image) {
        checkAbi();
        check(Native.validateCanonical(image));
    }

    // INF-FFI-02: the limits-parameterized form of validateCanonical. A null
    // limits means the library defaults.
    public static void validateWithLimits(byte[] image, Limits limits) {
        checkAbi();
        check(Native.validateWithLimits(image, limits == null ? null : limits.toArray()));
    }

    // INF-FFI-02: the limits-parameterized form of reencode.
    public static byte[] decodeWithLimits(byte[] image, Limits limits) {
        checkAbi();
        long[] values = limits == null ? null : limits.toArray();
        int[] length = {0};
        int probe = Native.decodeWithLimits(image, values, null, length);
        if (probe != -2) {
            check(probe);
            return new byte[0];
        }
        byte[] output = new byte[length[0]];
        int[] capacity = {output.length};
        check(Native.decodeWithLimits(image, values, output, capacity));
        return Arrays.copyOf(output, capacity[0]);
    }

    public static byte[] contentHash(byte[] image) {
        checkAbi();
        byte[] hash = new byte[32];
        check(Native.hash(image, hash));
        return hash;
    }

    public static String contentHashHex(byte[] image) {
        StringBuilder builder = new StringBuilder(64);
        for (byte value : contentHash(image)) {
            builder.append(String.format("%02x", value));
        }
        return builder.toString();
    }

    public static byte[] reencode(byte[] image) {
        checkAbi();
        int[] length = {0};
        int probe = Native.reencode(image, null, length);
        if (probe != -2) {
            check(probe);
            return new byte[0];
        }
        byte[] output = new byte[length[0]];
        int[] capacity = {output.length};
        check(Native.reencode(image, output, capacity));
        return Arrays.copyOf(output, capacity[0]);
    }

    public static String redactedJson(byte[] image) {
        checkAbi();
        int[] length = {0};
        int probe = Native.redactedJson(image, null, length);
        if (probe != -2) {
            check(probe);
            return "";
        }
        byte[] output = new byte[length[0]];
        int[] capacity = {output.length};
        check(Native.redactedJson(image, output, capacity));
        return new String(output, 0, capacity[0], java.nio.charset.StandardCharsets.UTF_8);
    }

    // R2-INF-POLY-03: String.getBytes(UTF_8) is lossy -- a lone surrogate
    // is silently replaced ('?' on this JDK), so the FFI would compile
    // text the caller did not write and its UTF-8 validation would never
    // see the input. Encode with a strict encoder that reports malformed
    // input, and map that to the same infinity/utf8 channel the FFI uses.
    private static byte[] strictUtf8(String text) {
        try {
            java.nio.ByteBuffer encoded = java.nio.charset.StandardCharsets.UTF_8
                    .newEncoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .encode(java.nio.CharBuffer.wrap(text));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (java.nio.charset.CharacterCodingException error) {
            throw new Error("infinity/utf8", -1);
        }
    }

    public static byte[] fromActive(String source, String name) {
        checkAbi();
        byte[] payload = strictUtf8(source);
        // JNI's GetStringUTFChars yields modified UTF-8 (CESU-8): a supplementary
        // character or U+0000 is not standard UTF-8. Encode the name here so the
        // native side sees exactly the bytes Java decoded.
        byte[] nameBytes = strictUtf8(name + "\u0000");
        int[] length = {0};
        int probe = Native.fromActive(payload, nameBytes, null, length);
        if (probe != -2) {
            check(probe);
            return new byte[0];
        }
        byte[] output = new byte[length[0]];
        int[] capacity = {output.length};
        check(Native.fromActive(payload, nameBytes, output, capacity));
        return Arrays.copyOf(output, capacity[0]);
    }

    public static byte[] fromActive(String source) {
        return fromActive(source, "module.active");
    }

    public static byte[] readFile(Path path) throws IOException {
        return Files.readAllBytes(path);
    }
}
