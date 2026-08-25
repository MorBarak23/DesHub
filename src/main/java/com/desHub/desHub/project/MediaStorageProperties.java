package com.desHub.desHub.project;

import org.springframework.boot.context.properties.ConfigurationProperties;

/*
 * Strongly typed binding for the deshub.media.* keys declared in
 * application.properties.
 *
 *   storage-path     - Absolute directory on the host filesystem where
 *                      uploaded files are persisted. MUST live OUTSIDE the
 *                      classpath / static-resources root so the files
 *                      cannot be served as executable resources.
 *   max-per-project  - Hard upper bound on the number of media rows any one
 *                      project may hold. Enforced server-side by
 *                      MediaService.upload() before any disk I/O.
 *
 * Using @ConfigurationProperties (rather than a scatter of @Value lookups)
 * keeps the security-relevant configuration in ONE place that is easy for
 * the lecturer to audit.
 */
@ConfigurationProperties(prefix = "deshub.media")
public record MediaStorageProperties(
        String storagePath,
        int maxPerProject
) {
}
