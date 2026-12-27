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
import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * An {@link SSLSocketFactory} that picks up changes to a file based truststore at runtime.
 * <p>
 * It wraps a delegate factory created from the truststore file. On every {@code createSocket()} call it checks
 * the file's last modification time, size, and file identity (following symlinks, such as Kubernetes Secret or
 * ConfigMap mounts). If any of those attributes changed, it computes the SHA-256 hash of the file content and
 * rebuilds the delegate only if the content actually changed. This allows a rotated CA certificate to take
 * effect without restarting the Kafka broker, while avoiding unnecessary reloads when metadata or symlink
 * targets refresh with identical content.
 * <p>
 * While a reload is in progress, concurrent callers wait on the reload lock and receive the updated delegate
 * once the reload finishes. If reloading fails (for example because the file is temporarily missing, empty,
 * or only partially written), the previously created delegate is kept. The failed reload is not retried until
 * the file content changes again, so a broken truststore does not cause a reload attempt (and a WARN log)
 * on every call.
 * <p>
 * Gating the hash check on file attributes keeps the steady-state path to a single metadata lookup, but an
 * in-place overwrite with different content of the exact same size within the same file-system timestamp tick
 * (without changing the file identity) may still not be picked up until the next change.
 */
public class ReloadableSSLSocketFactory extends SSLSocketFactory {

    private static final Logger log = LoggerFactory.getLogger(ReloadableSSLSocketFactory.class);
    private static final int READ_BUFFER_SIZE = 8192;

    private final File truststoreFile;
    private final Path truststorePath;
    private final Supplier<SSLSocketFactory> factorySupplier;
    private final Object reloadLock = new Object();

    private volatile SSLSocketFactory delegate;
    private volatile FileState lastState;

    /**
     * Create a new instance wrapping a delegate created by the given supplier.
     * The initial delegate is created eagerly, so an unusable truststore fails fast, the same way it does
     * without reloading.
     *
     * @param truststoreFile The truststore file to watch for changes
     * @param factorySupplier A supplier that creates a new delegate factory from the current truststore file content
     */
    public ReloadableSSLSocketFactory(File truststoreFile, Supplier<SSLSocketFactory> factorySupplier) {
        this.truststoreFile = truststoreFile;
        this.truststorePath = truststoreFile.toPath();
        this.factorySupplier = factorySupplier;
        // Capture the file state before creating the delegate, so a file replaced in between is detected as changed
        this.lastState = captureInitialState();
        this.delegate = factorySupplier.get();
    }

    private FileState captureInitialState() {
        FileMetadata metadata = readMetadata();
        if (!metadata.exists) {
            return new FileState(metadata, null);
        }
        try {
            return new FileState(metadata, computeSha256(truststorePath));
        } catch (IOException e) {
            return new FileState(e instanceof NoSuchFileException ? FileMetadata.MISSING : metadata, null);
        }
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

    private static byte[] computeSha256(Path path) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm is not available", e);
        }
        try (InputStream is = Files.newInputStream(path)) {
            byte[] buffer = new byte[READ_BUFFER_SIZE];
            int read;
            while ((read = is.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
        return digest.digest();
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

        byte[] contentHash;
        try {
            contentHash = computeSha256(truststorePath);
        } catch (IOException e) {
            log.warn("Failed to read truststore: {} - keeping the previously loaded truststore", truststoreFile, e);
            FileMetadata observed = e instanceof NoSuchFileException ? FileMetadata.MISSING : metadata;
            lastState = new FileState(observed, previous.contentHash);
            return;
        }

        if (Arrays.equals(contentHash, previous.contentHash)) {
            // Content is unchanged (for example after a Kubernetes Secret/ConfigMap symlink refresh or touch).
            // Update the observed metadata so subsequent calls return to the fast path without hashing again.
            lastState = new FileState(metadata, contentHash);
            return;
        }

        try {
            SSLSocketFactory fresh = factorySupplier.get();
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
}
