package com.desHub.desHub.user;

import org.springframework.boot.context.properties.ConfigurationProperties;

/*
 * Typed configuration for avatar storage. Bound from deshub.avatar.* keys in
 * application.properties. Deliberately separate from MediaStorageProperties so
 * avatars can evolve their own storage root and size cap without affecting
 * the project-media pipeline.
 */
@ConfigurationProperties(prefix = "deshub.avatar")
public record AvatarStorageProperties(
        String storagePath,
        long maxBytes
) {
}
