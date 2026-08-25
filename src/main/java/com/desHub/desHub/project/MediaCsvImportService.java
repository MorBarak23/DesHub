package com.desHub.desHub.project;

import com.desHub.desHub.security.BlockedUrlException;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/*
 * Orchestrator for the "Bulk import media via CSV" feature.
 *
 * Security model — every defence is reused from existing components; this
 * class adds NO new persistence path and NO new SSRF / MIME / quota logic.
 * Each CSV row is funnelled through the SAME MediaService.uploadFromUrl()
 * call that the single-URL form uses, which means every per-row attack
 * surface is already covered:
 *
 *   - @PreAuthorize ownership check by UUID
 *   - Six-layer SsrfGuard + TrustedMediaFetcher
 *   - MediaStorageService Tika MIME validation + UUID-only naming
 *   - 50 MB outbound size cap
 *   - 20-per-project cap (the AUTHORITATIVE per-row check)
 *
 * What this class adds, layer by layer:
 *
 *   L1 — Narrow DTO. MediaCsvRowDto carries only `url`; no project_id,
 *        no media_id, no owner_id. Even reflection-based parsing libraries
 *        cannot find a setter for those fields because the setters do
 *        not exist.
 *
 *   L2 — Strict column allowlist. Apache Commons CSV is configured to read
 *        column-by-name, and we only ever call record.get("url"). Plus a
 *        defence-in-depth header check: if the CSV header is not exactly
 *        {url} (case-insensitive, trimmed) the whole upload is rejected
 *        with HTTP 422. CSV equivalent of fail-on-unknown-properties=true.
 *
 *   L3 — Entity-level lock. Unchanged. ProjectMedia.project is
 *        @JoinColumn(updatable=false) with no setProject(); ProjectMedia.id
 *        is @GeneratedValue with no setId(). JPA refuses to emit those
 *        columns in any UPDATE regardless of what arrives via CSV.
 *
 *   L4 — Authority, not validation. projectId is the URL @PathVariable
 *        passed to uploadFromUrl(); CSV bytes never determine ownership.
 *        The @PreAuthorize on THIS service fails fast for non-owners so
 *        we do not parse the CSV at all when the caller is unauthorised.
 *
 * The 20-per-project cap is enforced at TWO levels:
 *
 *   - Up-front pre-check (this class): rejects the whole upload with HTTP
 *     422 if existingCount + parsedRowCount > cap. Defends bandwidth and
 *     gives the user one clear, actionable error before any URL is fetched.
 *
 *   - Per-row check (MediaService.uploadFromUrl): authoritative defence
 *     inside the same @Transactional as the INSERT. Two concurrent CSV
 *     imports could individually pass the up-front check but together
 *     push us over the cap; the per-row check catches the surplus.
 *
 * On the first per-row cap-rejection, the loop SHORT-CIRCUITS rather than
 * logging N identical errors for the remaining rows.
 */
@Service
public class MediaCsvImportService {

    // Hard upper bound on rows processed per import; defends the parser from arbitrary-size CSV uploads.
    private static final int MAX_ROWS_PER_IMPORT = 200;

    // The ONLY column name the parser is allowed to read from a CSV row. Anything else in the header is rejected.
    private static final String EXPECTED_HEADER = "url";

    // Substring used to recognise the per-row cap-rejection thrown by MediaService.uploadFromUrl(); see catch block below.
    private static final String CAP_REACHED_TOKEN = "already has the maximum of";

    private final MediaService mediaService;
    private final ProjectMediaRepository mediaRepository;
    private final MediaStorageProperties storageProperties;
    private final Validator validator;

    // Constructor-injects every collaborator so the orchestrator can be unit-tested without bean magic.
    public MediaCsvImportService(MediaService mediaService,
                                  ProjectMediaRepository mediaRepository,
                                  MediaStorageProperties storageProperties,
                                  Validator validator) {
        this.mediaService = mediaService;
        this.mediaRepository = mediaRepository;
        this.storageProperties = storageProperties;
        this.validator = validator;
    }

    /*
     * Parses the supplied CSV file and bulk-imports its rows as media
     * attached to the project identified by projectId. Returns a
     * MediaImportResult describing the per-row outcome; throws
     * MediaImportException (HTTP 422) for upload-level rejections.
     *
     * Authorization: the @PreAuthorize on this method requires the caller
     * to own the project BEFORE the CSV is parsed. Each per-row call to
     * MediaService.uploadFromUrl carries the SAME ownership check, so
     * even a hostile bean wiring could not bypass it.
     *
     * The method is intentionally NOT @Transactional: per-row calls to
     * MediaService.uploadFromUrl already open their own transactions, and
     * we want a row failure to commit the previously successful rows
     * rather than roll back the whole import.
     */
    @PreAuthorize("isAuthenticated() and @projectSecurity.isOwner(#projectId, principal.id)")
    public MediaImportResult importFromCsv(UUID projectId, MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new MediaImportException("CSV file is empty.");
        }

        // Step 1: parse the CSV into a flat list of URL strings, enforcing the strict header rule.
        List<String> urls = parseCsv(file);

        // Step 2: hard row cap (DoS defence). A 200-row CSV is generous; anything bigger is rejected outright.
        if (urls.size() > MAX_ROWS_PER_IMPORT) {
            throw new MediaImportException(
                    "CSV exceeds the maximum of " + MAX_ROWS_PER_IMPORT + " rows.");
        }

        // Step 3: up-front per-project cap pre-check. Saves bandwidth + gives the user one clear error before any URL is fetched.
        long existing = mediaRepository.countByProjectId(projectId);
        int cap = storageProperties.maxPerProject();
        if (existing + urls.size() > cap) {
            long remaining = Math.max(0L, (long) cap - existing);
            String rowWord = remaining == 1 ? "row" : "rows";
            throw new MediaImportException(
                    "Importing " + urls.size() + " URL"
                            + (urls.size() == 1 ? "" : "s")
                            + " would exceed the per-project cap of " + cap
                            + " (project already has " + existing + " media). "
                            + "Reduce the CSV to " + remaining + " " + rowWord + " or fewer.");
        }

        // Step 4: process every row, collecting per-row successes and errors.
        return processRows(projectId, urls);
    }

    /*
     * Parses the multipart CSV bytes using Apache Commons CSV with a
     * fixed format (header expected, trim cells, ignore empty lines).
     * Reads ONLY the `url` column from each record; any other column an
     * attacker tacks onto the header is rejected by the strict header
     * check below before any row is read.
     */
    private List<String> parseCsv(MultipartFile file) {
        CSVFormat format = CSVFormat.DEFAULT.builder()
                .setHeader()
                .setSkipHeaderRecord(true)
                .setIgnoreEmptyLines(true)
                .setTrim(true)
                .build();

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(file.getInputStream(), StandardCharsets.UTF_8));
             CSVParser parser = CSVParser.parse(reader, format)) {

            // Strict header allowlist: exactly the single column we trust, case-insensitive and trimmed.
            // This is the CSV equivalent of Jackson's fail-on-unknown-properties=true.
            Set<String> headerNames = new LinkedHashSet<>();
            for (String name : parser.getHeaderNames()) {
                if (name != null) {
                    headerNames.add(name.trim().toLowerCase(Locale.ROOT));
                }
            }
            if (!headerNames.equals(Set.of(EXPECTED_HEADER))) {
                throw new MediaImportException(
                        "CSV header must be exactly '" + EXPECTED_HEADER + "'. Found: " + parser.getHeaderNames());
            }

            // Read each row BY NAME, only the allowed column. We never iterate "all columns" — by construction, an
            // attacker who tacked on an "owner_id" or "project_id" column would already have been rejected above.
            List<String> urls = new ArrayList<>();
            for (CSVRecord record : parser) {
                String url = record.get(EXPECTED_HEADER);
                urls.add(url == null ? "" : url.trim());

                // Defence in depth: short-circuit the parser if the row count blows past the hard cap.
                if (urls.size() > MAX_ROWS_PER_IMPORT) {
                    throw new MediaImportException(
                            "CSV exceeds the maximum of " + MAX_ROWS_PER_IMPORT + " rows.");
                }
            }
            return urls;
        } catch (IOException ex) {
            throw new MediaImportException("Could not read CSV file: " + ex.getMessage());
        }
    }

    /*
     * Loops over the parsed URLs, calling MediaService.uploadFromUrl per
     * row. Bean Validation runs on each row's DTO first so envelope errors
     * (blank, length) are caught before SsrfGuard is consulted. The
     * resulting per-row outcomes are aggregated into a MediaImportResult.
     */
    private MediaImportResult processRows(UUID projectId, List<String> urls) {
        int success = 0;
        int skipped = 0;
        List<String> errors = new ArrayList<>();

        for (int i = 0; i < urls.size(); i++) {
            // Header is conceptually CSV line 1, so the first data row is line 2.
            int lineNumber = i + 2;
            String rawUrl = urls.get(i);

            // L1 / L2: validate the DTO via Bean Validation — narrow surface, clear messages, attached to the right line.
            MediaCsvRowDto row = new MediaCsvRowDto();
            row.setUrl(rawUrl);
            Set<ConstraintViolation<MediaCsvRowDto>> violations = validator.validate(row);
            if (!violations.isEmpty()) {
                String firstMessage = violations.iterator().next().getMessage();
                errors.add("Line " + lineNumber + ": " + firstMessage);
                skipped++;
                continue;
            }

            try {
                mediaService.uploadFromUrl(projectId, row.getUrl());
                success++;
            } catch (MediaValidationException ex) {
                // The per-row cap rejection is recognised by message substring (the only public surface we have today).
                // On cap-hit we SHORT-CIRCUIT the loop: every subsequent row would fail identically; one summary line is
                // cleaner than N copies of the same error for the user.
                if (ex.getMessage() != null && ex.getMessage().contains(CAP_REACHED_TOKEN)) {
                    errors.add("Line " + lineNumber + ": " + ex.getMessage());
                    int remaining = urls.size() - (i + 1);
                    if (remaining > 0) {
                        String rowWord = remaining == 1 ? "row" : "rows";
                        errors.add("Remaining " + remaining + " " + rowWord
                                + " skipped: per-project cap reached.");
                    }
                    skipped += (urls.size() - i);
                    return new MediaImportResult(success, skipped, errors);
                }
                errors.add("Line " + lineNumber + ": " + ex.getMessage());
                skipped++;
            } catch (BlockedUrlException ex) {
                // SSRF rejection (bad scheme, non-allowlisted host, resolved to private IP, oversized response, ...).
                errors.add("Line " + lineNumber + ": " + ex.getMessage());
                skipped++;
            }
        }

        return new MediaImportResult(success, skipped, errors);
    }
}
