/*
 * Copyright 2017-2026, Strimzi authors.
 * License: Apache License 2.0 (see the file LICENSE or http://apache.org/licenses/LICENSE-2.0.html).
 */
package io.strimzi.kafka.oauth.common;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.stream.Stream;

public class ReloadableSSLSocketFactoryTest {

    @Test
    public void testDoesNotReloadWhenFileUnchanged() throws Exception {
        File file = createTempTruststoreFile();
        AtomicInteger calls = new AtomicInteger();
        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, countingSupplier(calls));

        SSLSocketFactory delegate = factory.currentDelegate();
        factory.createSocket().close();
        factory.createSocket().close();

        Assert.assertEquals("Delegate should only be created once", 1, calls.get());
        Assert.assertSame(delegate, factory.currentDelegate());
    }

    @Test
    public void testReloadsWhenTruststoreFileChanges() throws Exception {
        File file = createTempTruststoreFile();
        long modified = System.currentTimeMillis();
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, countingSupplier(calls));
        SSLSocketFactory delegate = factory.currentDelegate();

        Files.writeString(file.toPath(), "updated-placeholder");
        Assert.assertTrue(file.setLastModified(modified + 10_000));
        factory.createSocket().close();

        Assert.assertEquals("Delegate should have been recreated", 2, calls.get());
        Assert.assertNotSame(delegate, factory.currentDelegate());

        // no further reload without another change
        factory.createSocket().close();
        Assert.assertEquals(2, calls.get());
    }

    @Test
    public void testDoesNotReloadWhenOnlyLastModifiedChanges() throws Exception {
        File file = createTempTruststoreFile();
        long modified = System.currentTimeMillis();
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, countingSupplier(calls));
        SSLSocketFactory delegate = factory.currentDelegate();

        Assert.assertTrue(file.setLastModified(modified + 10_000));
        factory.createSocket().close();

        Assert.assertEquals("Changing only modification time without changing content should not reload", 1, calls.get());
        Assert.assertSame(delegate, factory.currentDelegate());
    }

    @Test
    public void testReloadsWhenOnlyTruststoreSizeChanges() throws Exception {
        File file = createTempTruststoreFile();
        long modified = System.currentTimeMillis();
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, countingSupplier(calls));
        SSLSocketFactory delegate = factory.currentDelegate();

        // change the content size, but keep the modification time the same
        Files.writeString(file.toPath(), "placeholder with a different size");
        Assert.assertTrue(file.setLastModified(modified));
        factory.createSocket().close();

        Assert.assertEquals("Delegate should have been recreated", 2, calls.get());
        Assert.assertNotSame(delegate, factory.currentDelegate());
    }

    @Test
    public void testFailedReloadKeepsPreviousFactory() throws Exception {
        File file = createTempTruststoreFile();
        long modified = System.currentTimeMillis();
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        Function<byte[], SSLSocketFactory> supplier = snapshot -> {
            if (calls.incrementAndGet() == 2) {
                throw new ConfigException("Simulated reload failure");
            }
            return newDelegateFactory();
        };

        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, supplier);
        SSLSocketFactory delegate = factory.currentDelegate();

        // the reload fails: the previous delegate is kept and createSocket() still works
        Files.writeString(file.toPath(), "broken-content");
        Assert.assertTrue(file.setLastModified(modified + 10_000));
        factory.createSocket().close();
        Assert.assertEquals(2, calls.get());
        Assert.assertSame(delegate, factory.currentDelegate());

        // the next change retries the reload, and this time it succeeds
        Files.writeString(file.toPath(), "recovered-content");
        Assert.assertTrue(file.setLastModified(modified + 20_000));
        factory.createSocket().close();
        Assert.assertEquals(3, calls.get());
        Assert.assertNotSame(delegate, factory.currentDelegate());
    }

    @Test
    public void testFailedReloadDoesNotRetryUntilFileChangesAgain() throws Exception {
        File file = createTempTruststoreFile();
        long modified = System.currentTimeMillis();
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        Function<byte[], SSLSocketFactory> supplier = snapshot -> {
            if (calls.incrementAndGet() == 2) {
                throw new ConfigException("Simulated reload failure");
            }
            return newDelegateFactory();
        };

        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, supplier);
        SSLSocketFactory delegate = factory.currentDelegate();

        // the reload fails: the previous delegate is kept
        Files.writeString(file.toPath(), "broken-content");
        Assert.assertTrue(file.setLastModified(modified + 10_000));
        factory.createSocket().close();
        Assert.assertEquals(2, calls.get());
        Assert.assertSame(delegate, factory.currentDelegate());

        // further calls do not retry the broken truststore while the file is unchanged
        factory.createSocket().close();
        factory.createSocket().close();
        Assert.assertEquals("A failed reload should not be retried until the file changes again", 2, calls.get());
        Assert.assertSame(delegate, factory.currentDelegate());
    }

    @Test
    public void testFileBasedTruststoreIsReloadable() throws Exception {
        File store = File.createTempFile("truststore_", ".p12");
        store.deleteOnExit();
        writeTruststore(store, certificatePath("ca.crt"));

        SSLSocketFactory factory = SSLUtil.createSSLFactory(store.getAbsolutePath(), null, null, null, null);

        Assert.assertTrue("File based truststore should produce a ReloadableSSLSocketFactory",
                factory instanceof ReloadableSSLSocketFactory);
        factory.createSocket().close();
    }

    @Test
    public void testPemFileTruststoreIsReloadable() throws Exception {
        SSLSocketFactory factory = SSLUtil.createSSLFactory(certificatePath("ca.crt").toString(), null, null, "pem", null);

        Assert.assertTrue("File based PEM truststore should produce a ReloadableSSLSocketFactory",
                factory instanceof ReloadableSSLSocketFactory);
        factory.createSocket().close();
    }

    @Test
    public void testPemDataTruststoreIsNotReloadable() throws Exception {
        String pemData = Files.readString(certificatePath("ca.crt"));

        SSLSocketFactory factory = SSLUtil.createSSLFactory(null, pemData, null, "pem", null);

        Assert.assertNotNull(factory);
        Assert.assertFalse("PEM data truststore should keep the one-time behaviour",
                factory instanceof ReloadableSSLSocketFactory);
        factory.createSocket().close();
    }

    @Test
    public void testRotatedTruststoreFileIsPickedUp() throws Exception {
        File store = File.createTempFile("truststore_", ".p12");
        store.deleteOnExit();
        writeTruststore(store, certificatePath("ca.crt"));
        long modified = System.currentTimeMillis();
        Assert.assertTrue(store.setLastModified(modified));

        ReloadableSSLSocketFactory factory = (ReloadableSSLSocketFactory) SSLUtil.createSSLFactory(store.getAbsolutePath(), null, null, null, null);
        SSLSocketFactory delegate = factory.currentDelegate();

        // rotate the CA: replace the truststore content and move the modification time forward
        writeTruststore(store, certificatePath("hydra.crt"));
        Assert.assertTrue(store.setLastModified(modified + 10_000));

        factory.createSocket().close();
        Assert.assertNotSame("A rotated truststore file should result in a new delegate", delegate, factory.currentDelegate());
    }

    @Test
    public void testToStringReturnsSimpleName() {
        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(new File("dummy.p12"), snapshot -> newDelegateFactory());
        Assert.assertEquals("ReloadableSSLSocketFactory", factory.toString());
    }

    @Test
    public void testConcurrentCallerWaitsForInProgressReload() throws Exception {
        File file = createTempTruststoreFile();
        long modified = System.currentTimeMillis();
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        CountDownLatch reloadStarted = new CountDownLatch(1);
        CountDownLatch allowReloadToFinish = new CountDownLatch(1);
        AtomicReference<SSLSocketFactory> newDelegate = new AtomicReference<>();

        Function<byte[], SSLSocketFactory> supplier = snapshot -> {
            int call = calls.incrementAndGet();
            SSLSocketFactory created = newDelegateFactory();
            if (call == 2) {
                newDelegate.set(created);
                reloadStarted.countDown();
                try {
                    Assert.assertTrue("Reload gate was not released in time", allowReloadToFinish.await(10, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException(e);
                }
            }
            return created;
        };

        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, supplier);
        SSLSocketFactory initialDelegate = factory.currentDelegate();

        // Write different content and advance mtime so the reload starts.
        Files.writeString(file.toPath(), "updated-placeholder");
        Assert.assertTrue(file.setLastModified(modified + 10_000));

        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<?> first = executor.submit(() -> {
                try {
                    factory.createSocket().close();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });

            Assert.assertTrue("Reload did not start in time", reloadStarted.await(10, TimeUnit.SECONDS));

            // A second thread calling createSocket() during the reload must block until the reload finishes
            // rather than seeing the newly published state early and using the old delegate.
            CountDownLatch secondStarted = new CountDownLatch(1);
            CountDownLatch secondFinished = new CountDownLatch(1);
            Future<SSLSocketFactory> second = executor.submit(() -> {
                secondStarted.countDown();
                factory.createSocket().close();
                SSLSocketFactory observed = factory.currentDelegate();
                secondFinished.countDown();
                return observed;
            });

            Assert.assertTrue(secondStarted.await(10, TimeUnit.SECONDS));
            Assert.assertFalse("Second caller should wait for the in-progress reload instead of returning early with the old delegate",
                    secondFinished.await(200, TimeUnit.MILLISECONDS));

            allowReloadToFinish.countDown();
            first.get(10, TimeUnit.SECONDS);
            SSLSocketFactory observedBySecond = second.get(10, TimeUnit.SECONDS);

            Assert.assertEquals(2, calls.get());
            Assert.assertNotSame(initialDelegate, observedBySecond);
            Assert.assertSame(newDelegate.get(), observedBySecond);
        } finally {
            allowReloadToFinish.countDown();
            executor.shutdownNow();
            executor.awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    @Test
    public void testEmptyPemFileReloadKeepsPreviousFactory() throws Exception {
        File pemFile = File.createTempFile("truststore_", ".crt");
        pemFile.deleteOnExit();
        Files.copy(certificatePath("ca.crt"), pemFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
        long modified = System.currentTimeMillis();
        Assert.assertTrue(pemFile.setLastModified(modified));

        ReloadableSSLSocketFactory factory = (ReloadableSSLSocketFactory) SSLUtil.createSSLFactory(
                pemFile.getAbsolutePath(), null, null, "pem", null);
        SSLSocketFactory initialDelegate = factory.currentDelegate();

        // Simulate a rotation that temporarily truncates the PEM file to zero bytes.
        Files.write(pemFile.toPath(), new byte[0]);
        Assert.assertTrue(pemFile.setLastModified(modified + 10_000));

        factory.createSocket().close();
        Assert.assertSame("Truncating a PEM file must keep the previous delegate instead of installing an empty truststore",
                initialDelegate, factory.currentDelegate());

        // Replacing the empty file with a valid certificate reloads the delegate.
        Files.copy(certificatePath("hydra.crt"), pemFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
        Assert.assertTrue(pemFile.setLastModified(modified + 20_000));

        factory.createSocket().close();
        Assert.assertNotSame("Restoring valid PEM content should reload the delegate",
                initialDelegate, factory.currentDelegate());
    }

    @Test(expected = ConfigException.class)
    public void testEmptyPemDataIsRejected() {
        SSLUtil.createSSLFactory(null, "", null, "pem", null);
    }

    @Test
    public void testMissingFileKeepsPreviousFactoryAndRecoversWithoutReloadingSameContent() throws Exception {
        Path root = Files.createTempDirectory("missing_truststore_");
        try {
            Path file = root.resolve("ca.crt");
            byte[] original = Files.readAllBytes(certificatePath("ca.crt"));
            byte[] rotated = Files.readAllBytes(certificatePath("hydra.crt"));
            Files.write(file, original);

            AtomicInteger calls = new AtomicInteger();
            ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file.toFile(), countingSupplier(calls));
            SSLSocketFactory initialDelegate = factory.currentDelegate();

            // Delete the file temporarily: previous delegate stays active.
            Files.delete(file);
            factory.createSocket().close();
            factory.createSocket().close();
            Assert.assertEquals(1, calls.get());
            Assert.assertSame(initialDelegate, factory.currentDelegate());

            // Restore identical content: no unnecessary reload.
            Files.write(file, original);
            factory.createSocket().close();
            Assert.assertEquals(1, calls.get());
            Assert.assertSame(initialDelegate, factory.currentDelegate());

            // Replace with new content: reloads.
            Files.write(file, rotated);
            factory.createSocket().close();
            Assert.assertEquals(2, calls.get());
            Assert.assertNotSame(initialDelegate, factory.currentDelegate());
        } finally {
            deleteRecursively(root);
        }
    }

    @Test
    public void testSymlinkSwapFollowsKubernetesStyleRotationAndSkipsIdenticalContent() throws Exception {
        Path root = Files.createTempDirectory("k8s_truststore_");
        Path dir1 = Files.createDirectory(root.resolve("dir1"));
        Path dir2 = Files.createDirectory(root.resolve("dir2"));
        Path dir3 = Files.createDirectory(root.resolve("dir3"));
        try {
            byte[] cert1 = Files.readAllBytes(certificatePath("ca.crt"));
            byte[] cert2 = Files.readAllBytes(certificatePath("hydra.crt"));
            Files.write(dir1.resolve("ca.crt"), cert1);
            // Identical content in a new directory (simulates kubelet refreshing ..data without changing ca.crt).
            Files.write(dir2.resolve("ca.crt"), cert1);
            Files.write(dir3.resolve("ca.crt"), cert2);

            Path dataLink = root.resolve("..data");
            Files.createSymbolicLink(dataLink, dir1);
            Path mountedFile = root.resolve("ca.crt");
            Files.createSymbolicLink(mountedFile, dataLink.resolve("ca.crt"));

            long modified = System.currentTimeMillis();
            Assert.assertTrue(dir1.resolve("ca.crt").toFile().setLastModified(modified));
            Assert.assertTrue(dir2.resolve("ca.crt").toFile().setLastModified(modified + 10_000));
            Assert.assertTrue(dir3.resolve("ca.crt").toFile().setLastModified(modified + 10_000));

            AtomicInteger calls = new AtomicInteger();
            ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(mountedFile.toFile(), countingSupplier(calls));
            SSLSocketFactory initialDelegate = factory.currentDelegate();

            // Atomic ..data swap to a directory holding identical bytes must not rebuild the delegate.
            swapSymlink(root, dataLink, dir2);
            factory.createSocket().close();
            Assert.assertEquals("Symlink swap to identical content should not reload", 1, calls.get());
            Assert.assertSame(initialDelegate, factory.currentDelegate());

            // Atomic ..data swap to a directory holding different bytes with the same timestamp must reload.
            swapSymlink(root, dataLink, dir3);
            factory.createSocket().close();
            Assert.assertEquals("Symlink swap to new content should reload", 2, calls.get());
            Assert.assertNotSame(initialDelegate, factory.currentDelegate());
        } finally {
            deleteRecursively(root);
        }
    }

    @Test
    public void testInitializationUsesSingleSnapshot() throws Exception {
        File file = createTempTruststoreFile();
        byte[] content = Files.readAllBytes(file.toPath());
        List<byte[]> snapshots = new ArrayList<>();

        new ReloadableSSLSocketFactory(file, snapshot -> {
            snapshots.add(snapshot == null ? null : snapshot.clone());
            return newDelegateFactory();
        });

        Assert.assertEquals(1, snapshots.size());
        Assert.assertArrayEquals("Initial delegate should be built from the file content read at construction",
                content, snapshots.get(0));
    }

    @Test
    public void testRotationDuringReloadUsesSnapshotAndNextCallPicksUpNewContent() throws Exception {
        File file = File.createTempFile("truststore_", ".p12");
        file.deleteOnExit();
        long modified = System.currentTimeMillis();
        Files.writeString(file.toPath(), "content-a");
        Assert.assertTrue(file.setLastModified(modified));

        List<byte[]> snapshots = new ArrayList<>();
        AtomicInteger calls = new AtomicInteger();
        Function<byte[], SSLSocketFactory> supplier = snapshot -> {
            snapshots.add(snapshot == null ? null : snapshot.clone());
            if (calls.incrementAndGet() == 2) {
                // Rotate the file again while the reload is in progress.
                try {
                    Files.writeString(file.toPath(), "content-c-longer");
                    Assert.assertTrue(file.setLastModified(modified + 20_000));
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }
            return newDelegateFactory();
        };

        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, supplier);

        Files.writeString(file.toPath(), "content-b");
        Assert.assertTrue(file.setLastModified(modified + 10_000));
        factory.createSocket().close();

        Assert.assertEquals(2, calls.get());
        Assert.assertArrayEquals("Reload should build the delegate from the snapshot it hashed",
                "content-b".getBytes(java.nio.charset.StandardCharsets.UTF_8), snapshots.get(1));

        // The rotation that happened during the reload is picked up on the next call.
        factory.createSocket().close();
        Assert.assertEquals(3, calls.get());
        Assert.assertArrayEquals("content-c-longer".getBytes(java.nio.charset.StandardCharsets.UTF_8), snapshots.get(2));
    }

    @Test
    public void testFailedLoadThenRestorationReloads() throws Exception {
        File file = File.createTempFile("truststore_", ".p12");
        file.deleteOnExit();
        long modified = System.currentTimeMillis();
        Files.writeString(file.toPath(), "content-a");
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        Function<byte[], SSLSocketFactory> supplier = snapshot -> {
            calls.incrementAndGet();
            if (Arrays.equals(snapshot, "broken-b".getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
                throw new ConfigException("Simulated reload failure");
            }
            return newDelegateFactory();
        };

        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, supplier);
        SSLSocketFactory delegate = factory.currentDelegate();

        Files.writeString(file.toPath(), "broken-b");
        Assert.assertTrue(file.setLastModified(modified + 10_000));
        factory.createSocket().close();
        Assert.assertEquals(2, calls.get());
        Assert.assertSame(delegate, factory.currentDelegate());

        // No retry while the broken content is unchanged.
        factory.createSocket().close();
        Assert.assertEquals(2, calls.get());

        // Restoring the previous content reloads instead of being masked by the failed attempt.
        Files.writeString(file.toPath(), "content-a");
        Assert.assertTrue(file.setLastModified(modified + 20_000));
        factory.createSocket().close();
        Assert.assertEquals(3, calls.get());
        Assert.assertNotSame(delegate, factory.currentDelegate());
    }

    @Test
    public void testReadFailureIsRetriedAfterPermissionRestored() throws Exception {
        File file = createTempTruststoreFile();
        long modified = System.currentTimeMillis();
        Assert.assertTrue(file.setLastModified(modified));

        AtomicInteger calls = new AtomicInteger();
        ReloadableSSLSocketFactory factory = new ReloadableSSLSocketFactory(file, countingSupplier(calls));
        SSLSocketFactory delegate = factory.currentDelegate();

        // Rotate the truststore, then make the new file unreadable.
        Files.writeString(file.toPath(), "rotated-content");
        Assert.assertTrue(file.setLastModified(modified + 10_000));
        try {
            Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("---------"));
            // Running as root can still read the file, in which case this scenario cannot be simulated.
            Assume.assumeFalse("File is still readable without permissions, cannot simulate a read failure",
                    Files.isReadable(file.toPath()));

            // The read fails: the previous delegate is kept.
            factory.createSocket().close();
            Assert.assertEquals(1, calls.get());
            Assert.assertSame(delegate, factory.currentDelegate());
        } finally {
            Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"));
        }

        // Restoring readability does not change the content or metadata, but the next call must retry
        // the read and pick up the rotated truststore.
        factory.createSocket().close();
        Assert.assertEquals("A read failure should be retried once the file is readable again", 2, calls.get());
        Assert.assertNotSame(delegate, factory.currentDelegate());
    }

    private static void swapSymlink(Path root, Path link, Path target) throws Exception {
        Path tmp = root.resolve("..data_tmp");
        Files.deleteIfExists(tmp);
        Files.createSymbolicLink(tmp, target);
        Files.move(tmp, link, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    private static void deleteRecursively(Path root) throws Exception {
        try (Stream<Path> stream = Files.walk(root)) {
            stream.sorted((a, b) -> b.compareTo(a)).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (Exception ignored) {
                    // best effort cleanup
                }
            });
        }
    }

    private static Function<byte[], SSLSocketFactory> countingSupplier(AtomicInteger calls) {
        return snapshot -> {
            calls.incrementAndGet();
            return newDelegateFactory();
        };
    }

    private static SSLSocketFactory newDelegateFactory() {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, null, null);
            return ctx.getSocketFactory();
        } catch (Exception e) {
            throw new RuntimeException("Failed to create delegate factory", e);
        }
    }

    private static File createTempTruststoreFile() throws Exception {
        File file = File.createTempFile("truststore_", ".p12");
        file.deleteOnExit();
        Files.writeString(file.toPath(), "placeholder");
        return file;
    }

    private static void writeTruststore(File target, Path certPath) throws Exception {
        KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null, null);

        Certificate cert = CertificateFactory.getInstance("X.509").generateCertificate(Files.newInputStream(certPath));
        store.setCertificateEntry("ca", cert);

        try (FileOutputStream fos = new FileOutputStream(target)) {
            store.store(fos, new char[0]);
        }
    }

    private static Path certificatePath(String name) {
        return Paths.get(getBaseDir() + "/../testsuite/docker/certificates/" + name);
    }

    private static File getBaseDir() {
        File base = new File(System.getProperty("user.dir"));
        if ("oauth-common".equals(base.getName())) {
            return base;
        }
        base = new File(base, "oauth-common");
        if (base.exists()) {
            return base;
        }
        throw new IllegalStateException("Unable to determine the path to 'oauth-common'");
    }
}
