package com.desHub.desHub.security;

import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/*
 * SSRF defence — Layers A, B, and C of the six-layer model used by the
 * SecureFromScratch walkthroughs:
 *
 *   Layer A: Protocol + userinfo + port validation.
 *            HTTPS only; reject "https://user@host"; reject any explicit
 *            non-default port (443 only). The URI must parse cleanly.
 *
 *   Layer B: Domain allowlist (the PRIMARY gate).
 *            Per the walkthroughs: "SSRF defence starts with restricting
 *            destinations, not filtering IPs." Suffix-matching allows
 *            legitimate subdomains (e.g. "images.unsplash.com" matches
 *            the "unsplash.com" entry) while preventing bypass via name
 *            confusion (e.g. "evilunsplash.com" does NOT match).
 *
 *   Layer C: DNS resolution + IP-range block (defence in depth).
 *            EVERY InetAddress returned for the host is checked; if ANY
 *            of them is loopback / site-local / link-local / any-local /
 *            multicast, the request is rejected. This catches obfuscated
 *            hostnames (127.1, hex notation, IPv6 alternatives) that
 *            would slip past a naive string blocklist.
 *
 * The class is a singleton @Component injected wherever an outbound URL
 * must be validated. It is intentionally side-effect-free: validate()
 * never opens a socket and never blocks longer than the OS DNS resolver
 * takes.
 *
 * Layers D, E, and F (DNS pinning, redirect blocking, response caps)
 * live in TrustedMediaFetcher.
 */
@Component
public class SsrfGuard {

    private final SsrfProperties properties;

    // Constructor-injects the typed SSRF settings so the guard has access to the allowlist.
    public SsrfGuard(SsrfProperties properties) {
        this.properties = properties;
    }

    /*
     * Validates the supplied raw URL against layers A, B, and C of the SSRF
     * model. Returns a SafeTarget describing the parsed URI and the IPs the
     * host resolved to at validation time, so the caller can both connect
     * and double-check the IPs were not swapped out mid-request.
     *
     * Throws BlockedUrlException (mapped to HTTP 422) on any rejection.
     */
    public SafeTarget validate(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new BlockedUrlException("A URL must be provided.");
        }

        // Hard cap on URL length: protects the parser and any downstream UI from absurd inputs.
        if (rawUrl.length() > 2048) {
            throw new BlockedUrlException("URL is too long.");
        }

        // ------------------------------------------------------------------
        // Layer A: scheme / userinfo / port validation.
        // ------------------------------------------------------------------
        URI uri;
        try {
            uri = new URI(rawUrl.trim());
        } catch (URISyntaxException ex) {
            throw new BlockedUrlException("Malformed URL.");
        }

        // The scheme must be present and equal to "https" (case-insensitive). HTTP, file://, ftp://, gopher://, ... all fail here.
        String scheme = uri.getScheme();
        if (scheme == null || !"https".equalsIgnoreCase(scheme)) {
            throw new BlockedUrlException("Only https URLs are permitted.");
        }

        // Userinfo (anything before "@" in the authority) is rejected to defeat credential confusion / authority-spoofing payloads.
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isBlank()) {
            throw new BlockedUrlException("URLs with userinfo are not permitted.");
        }

        // The host component must be present and non-blank. URI.getHost() returns null when the authority is unparsable.
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new BlockedUrlException("URL has no host component.");
        }

        // Reject any explicitly specified non-default port. -1 (default) and 443 (canonical HTTPS) are both fine.
        int port = uri.getPort();
        if (port != -1 && port != 443) {
            throw new BlockedUrlException("Only the default HTTPS port (443) is permitted.");
        }

        // ------------------------------------------------------------------
        // Layer B: domain allowlist (primary gate).
        // ------------------------------------------------------------------
        if (!isHostOnAllowlist(host)) {
            throw new BlockedUrlException(
                    "Host '" + host + "' is not on the trusted-domains allowlist.");
        }

        // ------------------------------------------------------------------
        // Layer C: DNS resolution + IP-range block.
        // ------------------------------------------------------------------
        List<InetAddress> resolved = resolveAll(host);
        for (InetAddress address : resolved) {
            if (isDisallowedAddress(address)) {
                throw new BlockedUrlException(
                        "Host '" + host + "' resolves to a blocked address (" + address.getHostAddress() + ").");
            }
        }

        // The caller receives an immutable snapshot to make the validated-IP set explicit and tamper-resistant.
        return new SafeTarget(uri, Collections.unmodifiableList(resolved));
    }

    /*
     * Suffix-match check: a host is on the allowlist if it equals one of the
     * configured entries OR ends with ".<entry>". The dotted-prefix rule is
     * critical: without it "evilpexels.com" would slip past an entry of
     * "pexels.com" by simple endsWith. The leading "." anchors the match to
     * a label boundary.
     *
     * Comparison is case-insensitive; the configured entries are normalised
     * to lower-case to match DNS conventions.
     */
    private boolean isHostOnAllowlist(String host) {
        List<String> allowed = properties.allowedDomains();
        if (allowed == null || allowed.isEmpty()) {
            return false;
        }
        String normalised = host.toLowerCase(Locale.ROOT);
        for (String entry : allowed) {
            if (entry == null || entry.isBlank()) {
                continue;
            }
            String candidate = entry.trim().toLowerCase(Locale.ROOT);
            if (normalised.equals(candidate) || normalised.endsWith("." + candidate)) {
                return true;
            }
        }
        return false;
    }

    /*
     * Resolves the host to EVERY InetAddress the system DNS knows about.
     * Returning a list rather than a single address lets us reject a host
     * whose A-record set mixes a public and a private IP — a known DNS
     * rebinding pattern.
     */
    private List<InetAddress> resolveAll(String host) {
        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            List<InetAddress> list = new ArrayList<>(addresses.length);
            Collections.addAll(list, addresses);
            return list;
        } catch (UnknownHostException ex) {
            throw new BlockedUrlException("Host '" + host + "' could not be resolved.");
        }
    }

    /*
     * Returns true when the supplied address falls into a range that must
     * NOT be reachable from a server-side fetcher. The JDK's own predicates
     * cover every range the walkthrough enumerates:
     *
     *   isLoopbackAddress()   - 127.0.0.0/8, ::1
     *   isSiteLocalAddress()  - 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
     *   isLinkLocalAddress()  - 169.254.0.0/16 (incl. cloud metadata), fe80::/10
     *   isAnyLocalAddress()   - 0.0.0.0, ::
     *   isMulticastAddress()  - 224.0.0.0/4, ff00::/8
     *
     * Wildcard (0.0.0.0) and multicast are not in the walkthrough's table
     * but are equally dangerous as a fetcher target, so we add them here.
     */
    private boolean isDisallowedAddress(InetAddress address) {
        return address.isLoopbackAddress()
                || address.isSiteLocalAddress()
                || address.isLinkLocalAddress()
                || address.isAnyLocalAddress()
                || address.isMulticastAddress();
    }

    /*
     * Value object passed from the guard to the fetcher. Carries the parsed
     * URI and the immutable list of resolved IPs so the fetcher can also
     * verify the connection ended up at one of them (defence-in-depth check
     * against DNS rebinding-at-connect-time, though full pinning would
     * require hijacking the HTTP client's resolver — explicitly noted as
     * "beyond this lab's scope" in the SecureFromScratch task walkthrough).
     */
    public record SafeTarget(URI uri, List<InetAddress> resolvedIps) {
    }
}
