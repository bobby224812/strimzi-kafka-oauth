/*
 * Copyright 2017-2026, Strimzi authors.
 * License: Apache License 2.0 (see the file LICENSE or http://apache.org/licenses/LICENSE-2.0.html).
 */
package io.strimzi.kafka.oauth.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLSocketFactory;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.function.Function;

/**
 * An {@link SSLSocketFactory} that picks up changes to a file based truststore at runtime.
 * <p>
 * It wraps a delegate factory created from the truststore file. On every {@code createSocket()} call it checks
 * the file's last modification time, size, and file identity (following symlinks, such as Kubernetes Secret or
 * ConfigMap mounts). If any of those attributes changed, it reads the file once into a byte snapshot,
 * computes the SHA-256 hash of that snapshot, and rebuilds the delegate from the same snapshot only if
 * the content actually changed. Hashing and loading from one snapshot means a rotation during a reload
 * cannot leave a recorded hash that does not match the truststore the delegate was built from. This allows
 * a rotated CA certificate to take effect without restarting the Kafka broker, while avoiding unnecessary
 * reloads when metadata or symlink
 * targets refresh with identical content.
 * <p>
 * While a reload is in progress, concurrent callers wait on the reload lock and receive the updated delegate
 * once the reload finishes. If reloading fails (for example because the file is temporarily missing, empty,
 * or only partially written), the previously created delegate is kept. A snapshot that was read but could not
 * be loaded is not retried until the file content changes again, so a broken truststore does not cause a
 * reload attempt (and a WARN log) on every call. A failure to read the file at all, such as a temporary
 * permission problem, is retried on the next call instead, because fixing the permission does not change the
 * file metadata. The warning for a read failure is logged once per observed file state, not on every call.
 * <p>
 * Gating the hash check on file attributes keeps the steady-state path to a single metadata lookup, but an
 * in-place overwrite with different content of the exact same size within the same file-system timestamp tick
 * (without changing the file identity) may still not be picked up until the next change.
 */
public class ReloadableSSLSocketFactory extends SSLSocketFactory {

    private static final Logger log = LoggerFactory.getLogger(ReloadableSSLSocketFactory.class);

    private final File truststoreFile;
    private final Path truststorePath;
    private final Function<byte[], SSLSocketFactory> factoryFunction;
    private final Object reloadLock = new Object();

    private volatile SSLSocketFactory delegate;
    private volatile FileState lastState;
    // Guarded by reloadLock. The file state for which a read failure warning was already logged,
    // so retrying the read on every call does not warn on every call.
    private FileMetadata warnedReadFailureMetadata;

    /**
     * Create a new instance wrapping a delegate created by the given function.
     * The initial delegate is created eagerly, so an unusable truststore fails fast, the same way it does
     * without reloading.
     *
     * @param truststoreFile The truststore file to watch for changes
     * @param factoryFunction A function that creates a new delegate factory from a snapshot of the
     *                        truststore file content, or from {@code null} when the file cannot be read
     */
    public ReloadableSSLSocketFactory(File truststoreFile, Function<byte[], SSLSocketFactory> factoryFunction) {
        this.truststoreFile = truststoreFile;
        this.truststorePath = truststoreFile.toPath();
        this.factoryFunction = factoryFunction;
        // Read the metadata before the snapshot, so a file replaced in between is detected as changed
        // on the next call. Hash and load from the same snapshot bytes.
        FileMetadata metadata = readMetadata();
        byte[] snapshot = null;
        byte[] contentHash = null;
        if (metadata.exists) {
            try {
                snapshot = Files.readAllBytes(truststorePath);
                contentHash = computeSha256(snapshot);
            } catch (IOException e) {
                metadata = e instanceof NoSuchFileException ? FileMetadata.MISSING : metadata;
                snapshot = null;
            }
        }
        this.lastState = new FileState(metadata, contentHash);
        this.delegate = factoryFunction.apply(snapshot);
    }

    private FileMetadata readMetadata() {
        try {
            // readAttributes follows symlinks by default, so symlink targets such as Kubernetes
            // Secret/ConfigMap mounts (for example file -> ..data/file) are inspected.
            BasicFileAttributes attrs = Files.readAttributes(truststorePath, BasicFileAttributes.class);
            return new FileMetadata(true, attrs.lastModifiedTime(), attrs.size(), attrs.fileKey());
        } catch (IOException e) {
            return FileMetadata.MISSING;
        }
    }

    private static byte[] computeSha256(byte[] snapshot) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(snapshot);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm is not available", e);
        }
    }

    private SSLSocketFactory getDelegate() {
        FileMetadata metadata = readMetadata();
        if (!metadata.equals(lastState.metadata)) {
            synchronized (reloadLock) {
                FileState previous = lastState;
                metadata = readMetadata();
                if (!metadata.equals(previous.metadata)) {
                    reloadIfContentChanged(metadata, previous);
                }
            }
        }
        return delegate;
    }

    private void reloadIfContentChanged(FileMetadata metadata, FileState previous) {
        if (!metadata.exists) {
            // Keep the previous content hash so restoring the same bytes does not rebuild unnecessarily,
            // and record MISSING so a warning is not logged on every call while the file stays absent.
            log.warn("Truststore file is missing or unreadable: {} - keeping the previously loaded truststore", truststoreFile);
            lastState = new FileState(FileMetadata.MISSING, previous.contentHash);
            return;
        }

        byte[] snapshot;
        byte[] contentHash;
        try {
            snapshot = Files.readAllBytes(truststorePath);
            contentHash = computeSha256(snapshot);
        } catch (NoSuchFileException e) {
            // The file vanished between the metadata lookup and the read. Record MISSING as in the
            // missing-file branch above: restoring the file changes the metadata and is detected.
            log.warn("Truststore file is missing or unreadable: {} - keeping the previously loaded truststore", truststoreFile);
            lastState = new FileState(FileMetadata.MISSING, previous.contentHash);
            return;
        } catch (IOException e) {
            // The file could not be read, for example because of a temporary permission problem.
            // Do not record the observed metadata as processed: restoring readability does not change
            // the metadata, so caching it here would prevent the reload from ever being retried and
            // leave the old truststore active. Leaving lastState unchanged makes the next call retry
            // the read. Warn only once per observed file state so the retry does not log on every call.
            if (!metadata.equals(warnedReadFailureMetadata)) {
                log.warn("Failed to read truststore: {} - keeping the previously loaded truststore", truststoreFile, e);
                warnedReadFailureMetadata = metadata;
            }
            return;
        }
        warnedReadFailureMetadata = null;

        if (MessageDigest.isEqual(contentHash, previous.contentHash)) {
            // Content is unchanged (for example after a Kubernetes Secret/ConfigMap symlink refresh or touch).
            // Update the observed metadata so subsequent calls return to the fast path without hashing again.
            lastState = new FileState(metadata, contentHash);
            return;
        }

        try {
            SSLSocketFactory fresh = factoryFunction.apply(snapshot);
            delegate = fresh;
            log.info("Reloaded truststore: {}", truststoreFile);
        } catch (RuntimeException e) {
            log.warn("Failed to reload truststore: {} - keeping the previously loaded truststore", truststoreFile, e);
        } finally {
            // Publish the attempted state only after the reload completes or fails, so concurrent callers
            // wait on reloadLock instead of using the old delegate, and a failed reload is not retried
            // until the file content changes again.
            lastState = new FileState(metadata, contentHash);
        }
    }

    @Override
    public String toString() {
        // Keep logs stable (Object.toString would include an identity hash).
        return "ReloadableSSLSocketFactory";
    }

    /**
     * Get the delegate factory currently in use. Exposed for tests.
     *
     * @return The current delegate factory
     */
    SSLSocketFactory currentDelegate() {
        return delegate;
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return delegate.getDefaultCipherSuites();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return delegate.getSupportedCipherSuites();
    }

    @Override
    public Socket createSocket() throws IOException {
        return getDelegate().createSocket();
    }

    @Override
    public Socket createSocket(Socket socket, String host, int port, boolean autoClose) throws IOException {
        return getDelegate().createSocket(socket, host, port, autoClose);
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return getDelegate().createSocket(host, port);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
        return getDelegate().createSocket(host, port, localHost, localPort);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return getDelegate().createSocket(host, port);
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
        return getDelegate().createSocket(address, port, localAddress, localPort);
    }

    private static final class FileMetadata {
        private static final FileMetadata MISSING = new FileMetadata(false, null, -1L, null);

        private final boolean exists;
        private final FileTime lastModifiedTime;
        private final long size;
        private final Object fileKey;

        FileMetadata(boolean exists, FileTime lastModifiedTime, long size, Object fileKey) {
            this.exists = exists;
            this.lastModifiedTime = lastModifiedTime;
            this.size = size;
            this.fileKey = fileKey;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof FileMetadata)) {
                return false;
            }
            FileMetadata other = (FileMetadata) o;
            return exists == other.exists
                    && size == other.size
                    && Objects.equals(lastModifiedTime, other.lastModifiedTime)
                    && Objects.equals(fileKey, other.fileKey);
        }

        @Override
        public int hashCode() {
            return Objects.hash(exists, lastModifiedTime, size, fileKey);
        }
    }

    private static final class FileState {
        private final FileMetadata metadata;
        private final byte[] contentHash;

        FileState(FileMetadata metadata, byte[] contentHash) {
            this.metadata = metadata;
            this.contentHash = contentHash;
        }
    }
}
