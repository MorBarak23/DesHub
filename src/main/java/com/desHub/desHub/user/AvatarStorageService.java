package com.desHub.desHub.user;

import jakarta.annotation.PostConstruct;

import org.apache.tika.config.TikaConfig;
import org.apache.tika.detect.Detector;
import org.apache.tika.io.TikaInputStream;
import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.springframework.core.io.UrlResource;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/*
 * Filesystem-facing helper that turns a raw MultipartFile into a securely
 * stored avatar image on disk. The design mirrors MediaStorageService (project
 * media) but is intentionally SEPARATE for three reasons:
 *
 *   1. IMAGES ONLY. Avatars are a strict subset of what project media can be —
 *      no videos. Keeping the allowlist here means an accidental widening of
 *      the project media allowlist cannot silently permit a video avatar.
 *   2. INDEPENDENT ROOT. Avatars live under deshub.avatar.storage-path, a
 *      DIFFERENT directory tree from project media, so a bug in either
 *      pipeline cannot leak into the other.
 *   3. FLAT LAYOUT. There is one avatar per user; files sit directly under
 *      the root as {UUID}.{ext}. On re-upload the old file is deleted before
 *      the new filename is persisted so no orphans accumulate.
 *
 * OWASP-aligned controls (identical philosophy to MediaStorageService):
 *   - Content-based MIME detection via Apache Tika using magic bytes only
 *     (never the client Content-Type header or filename).
 *   - Strict server-side allowlist of image MIME types.
 *   - UUID-only on-disk filename with a server-chosen safe extension.
 *   - Path-traversal kill-switch: every resolved path is normalised and
 *     verified to start with the configured base directory.
 *   - Storage root lives OUTSIDE the classpath / static-resources root.
 *   - Temp-file + ATOMIC_MOVE write so partially written files are never
 *     observable to the /avatar/{id} serve endpoint.
 */
@Service
public class AvatarStorageService {

    // Server-side allowlist of accepted avatar MIME types. Deliberately IMAGES ONLY.
    private static final Map<String, String> SAFE_EXTENSION = Map.of(
            "image/jpeg", "jpg",
            "image/png",  "png",
            "image/gif",  "gif",
            "image/webp", "webp"
    );

    private final AvatarStorageProperties properties;
    private final Detector detector;
    private Path baseDirectory;

    // Constructor-injects the typed properties and initialises Tika's default detector (magic-byte content detection).
    public AvatarStorageService(AvatarStorageProperties properties) {
        this.properties = properties;
        this.detector = TikaConfig.getDefaultConfig().getDetector();
    }

    /*
     * Resolves and creates the storage base directory on startup. Running
     * this once at bean-init time means a misconfiguration fails the whole
     * application startup rather than surprising us on the first avatar
     * upload.
     */
    @PostConstruct
    void initStorage() throws IOException {
        if (properties.storagePath() == null || properties.storagePath().isBlank()) {
            throw new IllegalStateException("deshub.avatar.storage-path is not configured");
        }
        this.baseDirectory = Paths.get(properties.storagePath()).toAbsolutePath().normalize();
        Files.createDirectories(this.baseDirectory);
    }

    /*
     * Validates the upload, writes the file under {baseDirectory}/{uuid}.{ext}
     * and returns a StoredAvatar descriptor the caller will persist on the
     * user row. Throws AvatarValidationException on any rejection so the
     * controller can degrade to a clean flashed error message.
     */
    public StoredAvatar store(MultipartFile file) {
        // Step 1: basic envelope checks (size, presence).
        if (file == null || file.isEmpty()) {
            throw new AvatarValidationException("The uploaded avatar is empty.");
        }
        if (file.getSize() <= 0) {
            throw new AvatarValidationException("The uploaded avatar has no content.");
        }
        if (file.getSize() > properties.maxBytes()) {
            throw new AvatarValidationException(
                    "Avatar exceeds the maximum size of " + (properties.maxBytes() / (1024 * 1024)) + " MB.");
        }

        // Step 2: pull the bytes into memory once. The per-request cap above keeps this safe to hold in RAM for the Tika probe.
        byte[] bytes;
        try (InputStream in = file.getInputStream()) {
            bytes = in.readAllBytes();
        } catch (IOException ex) {
            throw new AvatarValidationException("Could not read uploaded avatar: " + ex.getMessage());
        }

        // Step 3: content-based MIME detection (NOT extension, NOT client header).
        String detectedMime = detectMimeType(bytes);
        String safeExtension = SAFE_EXTENSION.get(detectedMime);
        if (safeExtension == null) {
            throw new AvatarValidationException(
                    "Unsupported avatar type '" + detectedMime + "'. Only JPEG, PNG, GIF, and WebP are accepted.");
        }

        // Step 4: build the safe on-disk filename from a fresh UUID + server-chosen extension.
        String storedFilename = UUID.randomUUID() + "." + safeExtension;

        // Step 5: resolve the absolute target path and confirm it stays inside the base directory.
        Path target = resolveSafe(baseDirectory.resolve(storedFilename));

        // Step 6: write the bytes atomically. ATOMIC_MOVE makes sure a partially written file is never observable.
        try {
            Files.createDirectories(baseDirectory);
            Path tempFile = Files.createTempFile(baseDirectory, "avatar-", ".tmp");
            try (InputStream in = new ByteArrayInputStream(bytes)) {
                Files.copy(in, tempFile, StandardCopyOption.REPLACE_EXISTING);
            }
            try {
                Files.move(tempFile, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException atomicFailed) {
                // On filesystems that do not support ATOMIC_MOVE, fall back to a plain move with REPLACE_EXISTING.
                Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException ex) {
            throw new AvatarValidationException("Failed to persist avatar: " + ex.getMessage());
        }

        return new StoredAvatar(storedFilename, detectedMime, bytes.length);
    }

    // Returns a Spring Resource pointing at the on-disk avatar file; used by AvatarController to stream bytes back to the browser.
    public UrlResource loadAsResource(String storedFilename) {
        Path target = resolveSafe(baseDirectory.resolve(storedFilename));
        if (!Files.exists(target) || !Files.isRegularFile(target)) {
            throw new AvatarValidationException("Avatar file not found on disk.");
        }
        try {
            return new UrlResource(target.toUri());
        } catch (IOException ex) {
            throw new AvatarValidationException("Unable to build resource for avatar: " + ex.getMessage());
        }
    }

    // Deletes the on-disk avatar file; silent if the file is already gone (orphan bytes are tolerable, failing is not).
    public void delete(String storedFilename) {
        if (storedFilename == null || storedFilename.isBlank()) {
            return;
        }
        Path target = resolveSafe(baseDirectory.resolve(storedFilename));
        try {
            Files.deleteIfExists(target);
        } catch (IOException ignored) {
            // See MediaStorageService.delete for rationale: orphan bytes tolerable; never block the user action.
        }
    }

    /*
     * Detects the MIME type from the file's CONTENT (magic bytes) using
     * Apache Tika. The Metadata object is intentionally EMPTY so Tika does
     * NOT factor in any client-supplied filename or Content-Type header —
     * the decision relies on the bytes themselves.
     */
    private String detectMimeType(byte[] bytes) {
        Metadata metadata = new Metadata();
        try (TikaInputStream tis = TikaInputStream.get(new ByteArrayInputStream(bytes))) {
            MediaType detected = detector.detect(tis, metadata);
            return detected.toString().toLowerCase(Locale.ROOT);
        } catch (IOException ex) {
            throw new AvatarValidationException("Could not read avatar for MIME detection.");
        }
    }

    /*
     * Resolves the given path, normalises ., .., redundant separators, and
     * verifies the result still starts with the configured base directory.
     * The path-traversal kill-switch; any attempt to escape the sandbox
     * raises a SecurityException before any I/O happens.
     */
    private Path resolveSafe(Path candidate) {
        Path normalised = candidate.toAbsolutePath().normalize();
        if (!normalised.startsWith(baseDirectory)) {
            throw new SecurityException("Path traversal attempt blocked: " + candidate);
        }
        return normalised;
    }

    // Value object returned to AvatarService describing the freshly persisted on-disk avatar.
    public record StoredAvatar(
            String storedFilename,
            String contentType,
            long sizeBytes
    ) {
    }
}
