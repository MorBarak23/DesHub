package com.desHub.desHub.project;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/*
 * Thrown by MediaCsvImportService when the WHOLE bulk-import upload must
 * be rejected before any per-row work happens. Examples:
 *
 *   - CSV header is not exactly {url}
 *   - CSV exceeds the hard row cap (MAX_ROWS_PER_IMPORT)
 *   - CSV row count + existing media count would exceed the per-project
 *     cap (the up-front pre-check; defends bandwidth + UX vs the per-row
 *     check that fires only when SsrfGuard would have already fetched
 *     the URL).
 *
 * Per-ROW failures are NOT this exception type: those become entries in
 * MediaImportResult.errors and the import continues.
 *
 * Annotated with @ResponseStatus(UNPROCESSABLE_CONTENT) so that any
 * controller path that does not handle the exception explicitly still
 * degrades into a clean HTTP 422. The controller catches it anyway to
 * surface the message via the existing mediaUploadError flash banner.
 */
@ResponseStatus(HttpStatus.UNPROCESSABLE_CONTENT)
public class MediaImportException extends RuntimeException {

    // Builds a MediaImportException carrying the human-readable rejection reason.
    public MediaImportException(String message) {
        super(message);
    }
}
