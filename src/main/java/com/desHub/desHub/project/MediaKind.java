package com.desHub.desHub.project;

/*
 * Coarse classification of an uploaded media file.
 *
 * Stored on ProjectMedia so templates can decide between rendering an <img>
 * tag and a <video> tag without having to re-parse the MIME string. The
 * value is derived server-side from the content-sniffed MIME type, never
 * from the client-supplied filename or Content-Type header — so a hostile
 * upload cannot lie about its category.
 */
public enum MediaKind {
    IMAGE,
    VIDEO
}
