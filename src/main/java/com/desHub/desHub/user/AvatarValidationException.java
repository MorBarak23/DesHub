package com.desHub.desHub.user;

/*
 * Thrown by AvatarStorageService when an avatar upload is rejected on any
 * validation grounds (empty file, wrong MIME, oversize, IO failure). The
 * settings controller catches it and surfaces the message via a flash
 * attribute so the settings page can render a clean red banner.
 */
public class AvatarValidationException extends RuntimeException {

    // Wraps a caller-supplied validation reason so the settings page can render it verbatim.
    public AvatarValidationException(String message) {
        super(message);
    }
}
