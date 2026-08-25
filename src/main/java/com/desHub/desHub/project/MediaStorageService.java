package com.desHub.desHub.project;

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
 * stored on-disk artifact. This is the file-upload security choke point;
 * EVERY upload flows through this class and is rejected here if it fails any
 * of the following defences.
 *
 * OWASP-aligned controls implemented in this class:
 *
 *   1. Size enforcement (defence in depth on top of Spring's multipart caps):
 *      empty files are rejected; files larger than the resolver's configured
 *      cap will already have failed at the servlet layer, but we still check
 *      that getSize() is positive here.
 *
 *   2. CONTENT-BASED MIME validation. The Tika Detector reads the file's
 *      magic bytes from a TikaInputStream with an EMPTY Metadata object —
 *      so the decision relies on the file CONTENT, never on the
 *      client-supplied filename or Content-Type header. The detected type
 *      is checked against a strict server-side allowlist of image/* and
 *      video/* MIME values; anything else is rejected.
 *
 *   3. UUID-ONLY FILENAMES. The on-disk filename is built from a freshly
 *      generated UUID plus a server-controlled extension chosen from the
 *      allowlist. The user's original filename is NEVER used to compose the
 *      stored path. This makes Path Traversal (../../etc/passwd) and file
 *      overwrites impossible by construction.
 *
 *   4. PATH CONFINEMENT. Every resolved path is normalised and verified to
 *      start with the configured base directory; any attempt to escape it
 *      raises a SecurityException.
 *
 *   5. STORAGE OUTSIDE WEBROOT. The base directory is configured via
 *      deshub.media.storage-path in application.properties and lives outside
 *      src/main/resources/static, so files are NEVER served as
 *      classpath resources or interpreted as templates.
 */
@Service
public class MediaStorageService {

    /*
     * The strict server-side allowlist of accepted MIME types and their
     * corresponding safe on-disk extensions. The detected MIME (from Tika)
     * is looked up in this table; a miss is an automatic rejection.
     *
     * The extension chosen for the saved file comes from this map, NOT from
     * the user's upload, so "evil.exe" never lands on disk as "evil.exe".
     */
    private static final Map<String, MediaKind> ALLOWED_MIME = Map.of(
            "image/jpeg",       MediaKind.IMAGE,
            "image/png",        MediaKind.IMAGE,
            "image/gif",        MediaKind.IMAGE,
            "image/webp",       MediaKind.IMAGE,
            "video/mp4",        MediaKind.VIDEO,
            "video/webm",       MediaKind.VIDEO,
            "video/quicktime",  MediaKind.VIDEO
    );

    // Server-controlled MIME-to-extension table; the user's original extension is intentionally discarded.
    private static final Map<String, String> SAFE_EXTENSION = Map.of(
            "image/jpeg",      "jpg",
            "image/png",       "png",
            "image/gif",       "gif",
            "image/webp",      "webp",
            "video/mp4",       "mp4",
            "video/webm",      "webm",
            "video/quicktime", "mov"
    );

    private final MediaStorageProperties properties;
    private final Detector detector;
    private Path baseDirectory;

    // Constructor-injects the typed properties and initialises Tika's default detector (magic-byte content detection only).
    public MediaStorageService(MediaStorageProperties properties) {
        this.properties = properties;
        this.detector = TikaConfig.getDefaultConfig().getDetector();
    }

    /*
     * Resolves and creates the storage base directory on startup. Running
     * this once at bean-init time means an obvious misconfiguration (e.g.
     * a typo in storage-path, or a permission problem) fails the whole
     * application startup rather than surprising us on the first upload.
     */
    @PostConstruct
    void initStorage() throws IOException {
        if (properties.storagePath() == null || properties.storagePath().isBlank()) {
            throw new IllegalStateException("deshub.media.storage-path is not configured");
        }
        this.baseDirectory = Paths.get(properties.storagePath()).toAbsolutePath().normalize();
        Files.createDirectories(this.baseDirectory);
    }

    /*
     * Validates the upload, writes the file under
     *   {baseDirectory}/{projectId}/{uuid}.{safeExtension}
     * and returns a StoredFile descriptor that the caller will persist in
     * the database. Throws MediaValidationException on any rejection so
     * the controller can degrade to a clean HTTP 400.
     */
    public StoredFile store(UUID projectId, MultipartFile file) {
        // Step 1: basic envelope checks (size, presence).
        if (file == null || file.isEmpty()) {
            throw new MediaValidationException("The uploaded file is empty.");
        }
        if (file.getSize() <= 0) {
            throw new MediaValidationException("The uploaded file has no content.");
        }

        // Step 2: pull the bytes into memory once. Spring's multipart resolver has already enforced the size cap
        // at the servlet layer; the per-request cap (50 MB) keeps this safe to hold in RAM for the Tika probe.
        byte[] bytes;
        try (InputStream in = file.getInputStream()) {
            bytes = in.readAllBytes();
        } catch (IOException ex) {
            throw new MediaValidationException("Could not read uploaded file: " + ex.getMessage());
        }

        // Step 3: hand off to the shared persistence routine, which runs Tika MIME detection, UUID naming, and
        // path confinement on any byte payload — regardless of whether it came from a multipart upload or a URL fetch.
        return persistBytes(projectId, bytes, file.getOriginalFilename());
    }

    /*
     * Persists raw bytes already held in memory (e.g. fetched from an
     * external URL by TrustedImageFetcher) using the EXACT SAME security
     * controls as the multipart upload path: content-based Tika MIME
     * detection against the strict allowlist, UUID-only on-disk filename,
     * path-traversal kill-switch, temp-file + ATOMIC_MOVE write.
     *
     * Centralising this logic means the URL-import code path inherits every
     * existing defence for free; future defences only need to be added in
     * one place.
     */
    public StoredFile storeFromBytes(UUID projectId, byte[] bytes, String displayName) {
        if (bytes == null || bytes.length == 0) {
            throw new MediaValidationException("The fetched resource is empty.");
        }
        return persistBytes(projectId, bytes, displayName);
    }

    /*
     * Shared persistence routine used by BOTH the multipart upload path and
     * the URL-import path. The detection + write logic is identical because
     * the security model demands it: any byte array on its way to disk
     * MUST go through the same Tika check, the same UUID naming, the same
     * path-traversal kill-switch, and the same temp-file + ATOMIC_MOVE
     * write that protects the rest of the application.
     */
    private StoredFile persistBytes(UUID projectId, byte[] bytes, String displayName) {
        // Step 1: content-based MIME detection (NOT extension, NOT client header).
        String detectedMime = detectMimeType(bytes);
        MediaKind kind = ALLOWED_MIME.get(detectedMime);
        if (kind == null) {
            throw new MediaValidationException(
                    "Unsupported media type '" + detectedMime + "'. Only JPEG, PNG, GIF, WebP, MP4, WebM, and MOV are accepted.");
        }

        // Step 2: build the safe on-disk filename from a fresh UUID + server-chosen extension.
        String safeExtension = SAFE_EXTENSION.get(detectedMime);
        String storedFilename = UUID.randomUUID() + "." + safeExtension;

        // Step 3: resolve the absolute target path and confirm it stays inside the base directory.
        Path projectDir = resolveSafe(baseDirectory.resolve(projectId.toString()));
        Path target = resolveSafe(projectDir.resolve(storedFilename));

        // Step 4: write the bytes atomically. ATOMIC_MOVE makes sure a partially written file is never observable.
        try {
            Files.createDirectories(projectDir);
            Path tempFile = Files.createTempFile(projectDir, "upload-", ".tmp");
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
            throw new MediaValidationException("Failed to persist resource: " + ex.getMessage());
        }

        // Step 5: sanitise the display name (strip path separators, cap length). Used for the originalFilename column only.
        String safeDisplayName = sanitiseDisplayName(displayName);

        return new StoredFile(storedFilename, safeDisplayName, detectedMime, kind, bytes.length);
    }

    // Returns a Spring Resource pointing at the file on disk; used by MediaController to stream the bytes back to the browser.
    public UrlResource loadAsResource(UUID projectId, String storedFilename) {
        Path target = resolveSafe(baseDirectory.resolve(projectId.toString()).resolve(storedFilename));
        if (!Files.exists(target) || !Files.isRegularFile(target)) {
            throw new MediaValidationException("Media file not found on disk.");
        }
        try {
            return new UrlResource(target.toUri());
        } catch (IOException ex) {
            throw new MediaValidationException("Unable to build resource for media: " + ex.getMessage());
        }
    }

    // Deletes the on-disk file for the given project + stored filename; silent if the file is already gone.
    public void delete(UUID projectId, String storedFilename) {
        Path target = resolveSafe(baseDirectory.resolve(projectId.toString()).resolve(storedFilename));
        try {
            Files.deleteIfExists(target);
        } catch (IOException ex) {
            // We never re-throw on disk delete failure: the row will be removed from the DB regardless, so the file
            // becomes an orphan but never a security issue. Logging would happen here in production.
        }
    }

    // Recursively removes the per-project directory; used when a Project entity is being deleted.
    public void deleteProjectDirectory(UUID projectId) {
        Path projectDir = resolveSafe(baseDirectory.resolve(projectId.toString()));
        if (!Files.exists(projectDir)) {
            return;
        }
        try (var stream = Files.walk(projectDir)) {
            stream.sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                            // Same rationale as delete(): orphaned bytes are tolerable; failing the user action is not.
                        }
                    });
        } catch (IOException ignored) {
            // Same rationale: tolerate disk errors, never block the higher-level delete.
        }
    }

    /*
     * Detects the MIME type from the resource's CONTENT (magic bytes) using
     * Apache Tika. The Metadata object is intentionally EMPTY so Tika does
     * NOT factor in any client-supplied filename or Content-Type header —
     * the decision relies on the bytes themselves.
     *
     * Works on a raw byte[] so the same routine serves both the multipart
     * upload path and the URL-import path. Both code paths read the entire
     * payload into memory once before this call; the per-upload size cap
     * (50 MB for multipart, 10 MiB for URL imports) keeps that safe.
     */
    private String detectMimeType(byte[] bytes) {
        Metadata metadata = new Metadata();
        try (TikaInputStream tis = TikaInputStream.get(new ByteArrayInputStream(bytes))) {
            MediaType detected = detector.detect(tis, metadata);
            return detected.toString().toLowerCase(Locale.ROOT);
        } catch (IOException ex) {
            throw new MediaValidationException("Could not read resource for MIME detection.");
        }
    }

    /*
     * Resolves the given path, normalises ., .., redundant separators, and
     * verifies the result still starts with the configured base directory.
     * This is the Path Traversal kill-switch: any attempt to escape the
     * sandbox (e.g. by smuggling .. into the projectId or storedFilename)
     * raises a SecurityException before any I/O happens.
     */
    private Path resolveSafe(Path candidate) {
        Path normalised = candidate.toAbsolutePath().normalize();
        if (!normalised.startsWith(baseDirectory)) {
            throw new SecurityException("Path traversal attempt blocked: " + candidate);
        }
        return normalised;
    }

    // Strips path separators from the user's original filename and caps its length so it is safe to render in the UI.
    private String sanitiseDisplayName(String original) {
        if (original == null || original.isBlank()) {
            return "upload";
        }
        // Remove anything before the last path separator (handles both Windows and POSIX) and disallow null bytes.
        String cleaned = original.replace('\\', '/');
        int lastSlash = cleaned.lastIndexOf('/');
        if (lastSlash >= 0) {
            cleaned = cleaned.substring(lastSlash + 1);
        }
        cleaned = cleaned.replace(" ", "");
        if (cleaned.length() > 120) {
            cleaned = cleaned.substring(0, 120);
        }
        return cleaned;
    }

    // Simple value object returned to MediaService describing the freshly persisted on-disk artifact.
    public record StoredFile(
            String storedFilename,
            String originalFilename,
            String contentType,
            MediaKind mediaKind,
            long sizeBytes
    ) {
    }
}
