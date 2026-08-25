package com.desHub.desHub.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/*
 * Strongly typed binding for the deshub.ssrf.* keys declared in
 * application.properties. These values govern the SSRF defences that
 * protect the "Import media from URL" feature.
 *
 *   allowedDomains    - Suffix-matched allowlist of trusted external image
 *                       hosts. Layer B (the primary gate) of the SSRF guard
 *                       refuses any host that does not equal, or end with
 *                       ".<entry>", one of these names. Per the walkthrough's
 *                       guidance, the list is intentionally short and only
 *                       contains public image-hosting services.
 *   maxBytes          - Layer F response-size cap. The fetcher refuses any
 *                       Content-Length header above this value AND aborts
 *                       the stream the moment it has read this many bytes.
 *   connectTimeoutMs  - Connect-phase timeout used by the underlying
 *                       java.net.http.HttpClient.
 *   readTimeoutMs     - Whole-request timeout passed on each HttpRequest.
 *
 * Using @ConfigurationProperties (rather than a scatter of @Value lookups)
 * keeps every SSRF-relevant setting in ONE auditable place.
 *
 * The class is auto-discovered by @ConfigurationPropertiesScan declared on
 * DesHubApplication, so no extra @EnableConfigurationProperties is required.
 */
@ConfigurationProperties(prefix = "deshub.ssrf")
public record SsrfProperties(
        List<String> allowedDomains,
        long maxBytes,
        int connectTimeoutMs,
        int readTimeoutMs
) {
}
