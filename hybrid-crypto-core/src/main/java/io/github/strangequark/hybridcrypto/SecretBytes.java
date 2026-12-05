package io.github.strangequark.hybridcrypto;

import java.util.Arrays;
import javax.security.auth.Destroyable;

abstract class SecretBytes implements AutoCloseable, Destroyable {
    private byte[] bytes;

    SecretBytes(byte[] bytes) {
        this.bytes = bytes;
    }

    final synchronized byte[] snapshot() {
        if (bytes == null) {
            throw new IllegalStateException("Secret material has been destroyed");
        }
        return bytes.clone();
    }

    @Override
    public final synchronized void destroy() {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
            bytes = null;
        }
    }

    @Override
    public final synchronized boolean isDestroyed() {
        return bytes == null;
    }

    @Override public final void close() { destroy(); }
}
