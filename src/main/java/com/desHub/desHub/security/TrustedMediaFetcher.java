package com.desHub.desHub.security;

import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/*
 * SSRF defence — Layers D, E, and F of the six-layer model.
 *
 * Despite the name, this fetcher handles both still images and short
 * videos: the trusted-domains allowlist in SsrfProperties covers stock
 * image hosts (Pexels, Unsplash, Wikimedia, Imgur) AND stock video hosts
 * (Pexels videos, Pixabay), and the existing MediaStorageService MIME
 * allowlist accepts image/* AND video/* MIME types. "Media" here means
 * "any byte payload that passes the existing MediaStorageService Tika
 * + allowlist check" — exactly what the file-upload path accepts.
 *
 *   Layer D: DNS-rebinding mitigation (best effort).
 *            The SsrfGuard has already resolved every IP for the host and
 *            confirmed NONE of them is private. The fetcher then performs
 *            the actual HTTPS request. There is still a residual time-of-
 *            check/time-of-use window between the InetAddress.getAllByName
 *            check and the HttpClient's own resolution; full pinning would
 *            require hijacking the JDK HttpClient's DNS resolver, which the
 *            SecureFromScratch task walkthrough explicitly classifies as
 *            "advanced hardening beyond this lab's scope". We accept and
 *            document that limit instead of pretending to fix it.
 *
 *   Layer E: Redirects disabled + timeouts.
 *            HttpClient.followRedirects(NEVER) prevents redirect-based
 *            bypasses where an allowlisted host returns
 *              301 Location: https://169.254.169.254/...
 *            and the fetcher would otherwise dutifully follow it. Connect
 *            and overall-request timeouts cap thread occupancy so a slow
 *            host cannot pin a server thread.
 *
 *   Layer F: Response validation (size cap; type ignored).
 *            Content-Length (if present) is rejected when larger than the
 *            configured cap. The stream is then read in fixed-size chunks
 *            and aborted the moment the byte count exceeds the cap, so a
 *            server lying about Content-Length is still neutralised.
 *            Content-Type is INTENTIONALLY IGNORED here: the bytes returned
 *            by this fetcher are handed to the existing Tika magic-byte
 *            detector + image-and-video MIME allowlist in
 *            MediaStorageService, which is the authoritative validator
 *            for our media pipeline.
 *
 * The class wraps Java 21's built-in java.net.http.HttpClient; no third-
 * party HTTP library is added to the classpath.
 */
@Component
public class TrustedMediaFetcher {

    private final SsrfGuard guard;
    private final SsrfProperties properties;
    private final HttpClient httpClient;

    /*
     * Constructor-injects the guard + properties and builds the singleton
     * HttpClient. The client is reused across calls because HttpClient is
     * thread-safe and creating one per request would burn TLS handshakes.
     */
    public TrustedMediaFetcher(SsrfGuard guard, SsrfProperties properties) {
        this.guard = guard;
        this.properties = properties;
        this.httpClient = HttpClient.newBuilder()
                // Layer E: never follow redirects. A 30x from an allowlisted host MUST surface as an error, not a hop.
                .followRedirects(HttpClient.Redirect.NEVER)
                // Layer E: cap the connect / TLS-handshake phase so a black-hole host cannot park a request thread.
                .connectTimeout(Duration.ofMillis(properties.connectTimeoutMs()))
                .build();
    }

    /*
     * Validates the URL through the guard, opens an HTTPS connection to it,
     * and streams the response body back as a byte array — refusing to read
     * more than the configured cap. Throws BlockedUrlException on any
     * security-related rejection (mapped to HTTP 422 by the controller).
     */
    public FetchedBytes fetch(String rawUrl) {
        // Layers A, B, C run first; this never opens a socket on rejection.
        SsrfGuard.SafeTarget target = guard.validate(rawUrl);

        URI uri = target.uri();
        List<InetAddress> resolvedIps = target.resolvedIps();

        // The HttpRequest is built against the original URI; the host header / SNI come from URI.getHost() automatically.
        HttpRequest request = HttpRequest.newBuilder(uri)
                .GET()
                // Layer E: overall request timeout. Independent of the connect-phase timeout configured on the client.
                .timeout(Duration.ofMillis(properties.readTimeoutMs()))
                // A polite, identifiable User-Agent is harmless and helps remote operators distinguish our fetches from bots.
                .header("User-Agent", "DesHub-MediaFetcher/1.0")
                // We accept image OR video bytes; the server may use this as a hint, but the actual MIME validation is local.
                .header("Accept", "image/*, video/*")
                .build();

        // Layer F: stream the body so we can stop reading the moment we exceed the byte cap.
        HttpResponse<InputStream> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (IOException ex) {
            throw new BlockedUrlException("Failed to fetch URL: " + ex.getMessage());
        } catch (InterruptedException ex) {
            // Preserve interruption so a future caller that respects it (a background job, say) is not surprised.
            Thread.currentThread().interrupt();
            throw new BlockedUrlException("Fetch was interrupted.");
        }

        // The fetcher will never accept a 30x, but disabled redirects mean we explicitly assert 2xx here.
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            // Drain and close so we do not leak the underlying connection.
            try (InputStream body = response.body()) {
                body.readAllBytes();
            } catch (IOException ignored) {
                // The status check is what matters; failure to drain is not a security issue.
            }
            throw new BlockedUrlException("Remote host returned HTTP status " + status + ".");
        }

        // Layer F: pre-check Content-Length when the server actually advertises it. -1 means "unknown".
        Optional<String> declaredLength = response.headers().firstValue("Content-Length");
        if (declaredLength.isPresent()) {
            long length;
            try {
                length = Long.parseLong(declaredLength.get().trim());
            } catch (NumberFormatException ex) {
                throw new BlockedUrlException("Remote host returned an invalid Content-Length.");
            }
            if (length > properties.maxBytes()) {
                throw new BlockedUrlException(
                        "Remote resource is too large (" + length + " bytes; max " + properties.maxBytes() + ").");
            }
        }

        // The original filename used for display only; falls back to the URI path's last segment.
        String suggestedFilename = guessFilename(uri);
        String advertisedContentType = response.headers().firstValue("Content-Type").orElse("").toLowerCase(Locale.ROOT);

        // Layer F: read the body in fixed-size chunks and abort the moment the cap is exceeded.
        byte[] bytes = readBoundedBody(response, properties.maxBytes());

        return new FetchedBytes(bytes, suggestedFilename, advertisedContentType, resolvedIps);
    }

    /*
     * Reads the response body in fixed-size chunks, refusing to allocate
     * more than maxBytes. Returning early on cap-exceed prevents an attacker
     * who lies about Content-Length from exhausting the heap by streaming an
     * unbounded body. The chunk size (16 KiB) is small enough to fail fast.
     */
    private byte[] readBoundedBody(HttpResponse<InputStream> response, long maxBytes) {
        try (InputStream in = response.body();
             java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream()) {
            byte[] chunk = new byte[16 * 1024];
            long total = 0;
            int read;
            while ((read = in.read(chunk)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new BlockedUrlException(
                            "Remote resource exceeded the maximum allowed size of " + maxBytes + " bytes.");
                }
                buffer.write(chunk, 0, read);
            }
            return buffer.toByteArray();
        } catch (IOException ex) {
            throw new BlockedUrlException("Failed to read remote resource: " + ex.getMessage());
        }
    }

    /*
     * Derives a display-friendly filename from the URI path. The actual file
     * extension that lands on disk comes from MediaStorageService's
     * server-controlled MIME-to-extension table — this is purely for the
     * "originalFilename" column shown in the UI.
     */
    private String guessFilename(URI uri) {
        String path = uri.getPath();
        if (path == null || path.isBlank() || path.equals("/")) {
            return "remote-media";
        }
        int lastSlash = path.lastIndexOf('/');
        String last = lastSlash >= 0 ? path.substring(lastSlash + 1) : path;
        if (last.isBlank()) {
            return "remote-media";
        }
        // Defensive cap; storage layer will also enforce a length cap during sanitisation.
        if (last.length() > 120) {
            last = last.substring(0, 120);
        }
        return last;
    }

    /*
     * Value object returned to MediaService. Carries the raw bytes (which
     * are then handed to MediaStorageService for Tika validation + UUID
     * naming + path confinement), a display-only filename, the server-
     * advertised Content-Type (logged / surfaced; NOT trusted as a security
     * input), and the snapshot of IPs the host resolved to at validation.
     */
    public record FetchedBytes(
            byte[] bytes,
            String suggestedFilename,
            String advertisedContentType,
            List<InetAddress> resolvedIps
    ) {
    }
}
