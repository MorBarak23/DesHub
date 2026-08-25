package com.desHub.desHub.project;

import java.util.List;

/*
 * Outcome of a bulk-import-from-CSV call.
 *
 * Three numbers tell the whole story:
 *   successCount  - rows whose URL was fetched, validated, and persisted.
 *   skippedCount  - rows that failed validation (bad URL, SSRF rejection,
 *                   disallowed MIME, per-project cap reached, etc.).
 *   errors        - per-row human-readable messages, one per skipped row,
 *                   plus an optional summary line when the loop
 *                   short-circuits on a cap-reached event. Each message
 *                   is prefixed with the offending CSV line number so the
 *                   user can edit the file and retry.
 *
 * Flashed via RedirectAttributes to the project view, where Thymeleaf
 * renders the trio in a single banner above the gallery.
 */
public record MediaImportResult(
        int successCount,
        int skippedCount,
        List<String> errors
) {
}
