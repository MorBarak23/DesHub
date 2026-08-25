package com.desHub.desHub.project;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/*
 * Inbound DTO for a single row of the "Bulk import media via CSV" feature.
 *
 * The DTO is deliberately as narrow as possible: it carries ONLY the URL
 * the caller is allowed to supply. The target projectId is NEVER a CSV
 * column; it is taken from the URL @PathVariable in MediaController so
 * an attacker cannot inject media into another user's project by adding
 * a "project_id" column to the CSV.
 *
 * The constraints here mirror the SsrfGuard's hard limits (length cap)
 * so that Bean Validation catches obvious problems at the boundary and
 * the per-row error message attributes them to the right CSV line.
 * SsrfGuard remains the authoritative validator for URL semantics
 * (scheme, host allowlist, IP-range block); this DTO is purely envelope
 * validation.
 *
 * Kept separate from MediaUrlRequest (the single-URL form DTO) because
 * the two are different binding contexts (form submission vs CSV row).
 * Conflating them would couple the two paths in a way that future
 * additions to either would silently affect the other.
 */
public class MediaCsvRowDto {

    @NotBlank(message = "URL is required")
    @Size(max = 2048, message = "URL is too long")
    private String url;

    // Default constructor used by the CSV import service when constructing the DTO from a parsed CSV row.
    public MediaCsvRowDto() {
    }

    // Returns the URL parsed from the CSV row.
    public String getUrl() {
        return url;
    }

    // Stores the URL parsed from the CSV row.
    public void setUrl(String url) {
        this.url = url;
    }
}
