package com.desHub.desHub.project;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.security.BlockedUrlException;

import jakarta.validation.Valid;

import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.InitBinder;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/*
 * HTTP-layer controller for project media uploads, deletion, and serving.
 *
 * Endpoint summary:
 *
 *   POST /project/{projectId}/media
 *       Multipart upload form. Authenticated, and the service layer
 *       additionally verifies the caller owns the project via
 *       @PreAuthorize on MediaService.upload.
 *
 *   POST /project/{projectId}/media/{mediaId}/delete
 *       Removes a single media file. Same ownership rule.
 *
 *   GET  /media/{mediaId}
 *       Streams the file bytes back to the browser. Public, like the
 *       rest of the project view. Hardened with X-Content-Type-Options
 *       and an explicit Content-Disposition header so the original
 *       filename can never be interpreted as part of the URL or HTML.
 *
 * CSRF: The upload form is multipart/form-data and lives inside a
 * <form th:action="..." method="post"> block, so Thymeleaf-extras-
 * springsecurity6 automatically injects the hidden _csrf input. The
 * cookie-based CSRF repository configured in SecurityConfig accepts
 * tokens from form bodies on multipart requests just like on any other
 * POST — no special handling is required here.
 */
@Controller
public class MediaController {

    private final MediaService mediaService;
    private final MediaCsvImportService mediaCsvImportService;

    // Constructor-injects the media orchestration service and the bulk-import service used by the CSV endpoint.
    public MediaController(MediaService mediaService,
                           MediaCsvImportService mediaCsvImportService) {
        this.mediaService = mediaService;
        this.mediaCsvImportService = mediaCsvImportService;
    }

    /*
     * Mass-assignment defence (URL-import path).
     *
     * The "mediaUrlRequest" model attribute is bound by POST
     * /project/{projectId}/media/url; this @InitBinder pins the allowed
     * fields to a single entry: "url". The DTO already has only that one
     * field, but the binder allowlist makes the contract explicit and
     * survives any future addition (e.g. a "projectId" or "ownerId"
     * setter accidentally introduced on MediaUrlRequest). projectId itself
     * arrives as @PathVariable and cannot be overridden by a body field.
     *
     * The multipart upload endpoint (POST /project/{projectId}/media) does
     * NOT bind a DTO at all — it uses @RequestParam("file") MultipartFile
     * directly — so no @InitBinder is needed there.
     */
    @InitBinder("mediaUrlRequest")
    void initMediaUrlBinder(WebDataBinder binder) {
        binder.setAllowedFields("url");
    }

    /*
     * Handles the "Upload media" multipart form submission. Authorization
     * (ownership) lives on MediaService.upload; this method only deals with
     * HTTP plumbing and the PRG redirect-on-error pattern.
     */
    @PostMapping("/project/{projectId}/media")
    public String upload(@PathVariable("projectId") UUID projectId,
                         @RequestParam("file") MultipartFile file,
                         @AuthenticationPrincipal AppUserPrincipal currentUser,
                         RedirectAttributes redirectAttributes) {
        try {
            mediaService.upload(projectId, file);
        } catch (MediaValidationException ex) {
            // Surface the validation message to the user via a flash attribute so the project view can render it.
            redirectAttributes.addFlashAttribute("mediaUploadError", ex.getMessage());
        }
        return "redirect:/project/" + projectId;
    }

    /*
     * Handles the "Import media from URL" form submission. The actual SSRF
     * defence lives in SsrfGuard + TrustedMediaFetcher (six-layer model);
     * this controller only:
     *
     *   - validates the DTO envelope (@NotBlank, @Size),
     *   - dispatches to MediaService.uploadFromUrl, which is itself gated by
     *     the SAME @PreAuthorize ownership check as the multipart upload,
     *   - catches BlockedUrlException (HTTP 422-class — SSRF rejection) and
     *     MediaValidationException (HTTP 400-class — content rejection), and
     *     surfaces both via the existing mediaUploadError flash attribute so
     *     the project view renders them in the same red banner the multipart
     *     path already uses.
     *
     * PRG redirect on every outcome so the browser never replays the POST.
     */
    @PostMapping("/project/{projectId}/media/url")
    public String uploadFromUrl(@PathVariable("projectId") UUID projectId,
                                @Valid @ModelAttribute("mediaUrlRequest") MediaUrlRequest request,
                                BindingResult bindingResult,
                                @AuthenticationPrincipal AppUserPrincipal currentUser,
                                RedirectAttributes redirectAttributes) {
        // Step 1: surface basic envelope errors (@NotBlank / @Size) via the same flash banner the other failures use.
        if (bindingResult.hasErrors()) {
            String firstMessage = bindingResult.getAllErrors().getFirst().getDefaultMessage();
            redirectAttributes.addFlashAttribute("mediaUploadError",
                    firstMessage != null ? firstMessage : "Invalid URL.");
            return "redirect:/project/" + projectId;
        }

        // Step 2: dispatch to the service. BlockedUrlException covers every SSRF-layer rejection; MediaValidationException
        // covers content / quota rejection from the storage pipeline. Both are caught here so the user sees a clean banner.
        try {
            mediaService.uploadFromUrl(projectId, request.getUrl());
        } catch (BlockedUrlException ex) {
            redirectAttributes.addFlashAttribute("mediaUploadError", ex.getMessage());
        } catch (MediaValidationException ex) {
            redirectAttributes.addFlashAttribute("mediaUploadError", ex.getMessage());
        }
        return "redirect:/project/" + projectId;
    }

    /*
     * Handles the "Bulk import media via CSV" multipart form submission.
     *
     * Security model: all four mass-assignment layers + the per-row SSRF /
     * MIME / cap defences live INSIDE MediaCsvImportService. This method
     * only:
     *   - delegates to the orchestrator,
     *   - catches MediaImportException (upload-level rejection — bad
     *     header, oversized CSV, cap-would-be-exceeded) and surfaces it
     *     via the existing mediaUploadError flash banner,
     *   - flashes a MediaImportResult on every successful parse so the
     *     project view can render the per-row outcome summary.
     *
     * @PreAuthorize on the orchestrator already enforces ownership; the
     * URL also falls under anyRequest().authenticated() at the SecurityConfig
     * layer. PRG redirect on every outcome.
     */
    @PostMapping("/project/{projectId}/media/import-csv")
    public String importCsv(@PathVariable("projectId") UUID projectId,
                            @RequestParam("file") MultipartFile file,
                            @AuthenticationPrincipal AppUserPrincipal currentUser,
                            RedirectAttributes redirectAttributes) {
        try {
            MediaImportResult result = mediaCsvImportService.importFromCsv(projectId, file);
            redirectAttributes.addFlashAttribute("mediaImportResult", result);
        } catch (MediaImportException ex) {
            // Upload-level rejection (bad header, cap pre-check, hard row cap): surface in the existing banner.
            redirectAttributes.addFlashAttribute("mediaUploadError", ex.getMessage());
        }
        return "redirect:/project/" + projectId;
    }

    /*
     * Serves a tiny hard-coded sample CSV so the user can download a
     * known-good template before crafting their own import. Public-read
     * like the rest of the project view; carries no sensitive data and
     * exposes no business endpoint.
     *
     * Content-Disposition: attachment forces a download dialog rather
     * than inline rendering, and the filename is server-controlled
     * (never reflected from a request parameter).
     */
    @GetMapping("/project/{projectId}/media/import-csv/sample")
    public ResponseEntity<String> importCsvSample(@PathVariable("projectId") UUID projectId) {
        String csv = """
                url
                https://images.unsplash.com/photo-1503023345310-bd7c1de61c7d
                https://images.pexels.com/photos/1108099/pexels-photo-1108099.jpeg
                """;
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.parseMediaType("text/csv; charset=UTF-8"));
        headers.add(HttpHeaders.CONTENT_DISPOSITION,
                "attachment; filename=\"media-import-sample.csv\"");
        headers.add("X-Content-Type-Options", "nosniff");
        return ResponseEntity.ok().headers(headers).body(csv);
    }

    /*
     * Handles the per-media delete form submission. Ownership is enforced
     * service-side; this method only does HTTP plumbing.
     */
    @PostMapping("/project/{projectId}/media/{mediaId}/delete")
    public String delete(@PathVariable("projectId") UUID projectId,
                         @PathVariable("mediaId") UUID mediaId,
                         @AuthenticationPrincipal AppUserPrincipal currentUser) {
        mediaService.delete(projectId, mediaId);
        return "redirect:/project/" + projectId;
    }

    /*
     * Handles the "Set as thumbnail" button on an image tile. Ownership and the
     * kind-must-be-IMAGE rule are enforced service-side; this method only does
     * HTTP plumbing and surfaces validation failures through the existing
     * mediaUploadError flash banner so the project view can render them.
     */
    @PostMapping("/project/{projectId}/media/{mediaId}/set-thumbnail")
    public String setAsThumbnail(@PathVariable("projectId") UUID projectId,
                                 @PathVariable("mediaId") UUID mediaId,
                                 @AuthenticationPrincipal AppUserPrincipal currentUser,
                                 RedirectAttributes redirectAttributes) {
        try {
            mediaService.setAsThumbnail(projectId, mediaId);
        } catch (MediaValidationException ex) {
            redirectAttributes.addFlashAttribute("mediaUploadError", ex.getMessage());
        }
        return "redirect:/project/" + projectId;
    }

    /*
     * Streams a single media file back to the browser. The endpoint is
     * deliberately public (like the rest of the project view), but it is
     * hardened against MIME-sniffing attacks:
     *   - X-Content-Type-Options: nosniff prevents the browser from
     *     overriding the server-declared Content-Type.
     *   - Content-Disposition: inline; filename*= uses the RFC 5987
     *     encoded form so the user's original filename is safely
     *     transmitted without injecting CR/LF or quote characters.
     */
    @GetMapping("/media/{mediaId}")
    public ResponseEntity<Resource> serve(@PathVariable("mediaId") UUID mediaId) {
        MediaService.ServedMedia served = mediaService.loadForServe(mediaId);

        // RFC 5987 encoding for the filename; URLEncoder uses + for spaces, so we swap that back to %20.
        String encodedName = URLEncoder.encode(served.originalFilename(), StandardCharsets.UTF_8).replace("+", "%20");

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.parseMediaType(served.contentType()));
        headers.setContentLength(served.sizeBytes());
        // inline: render in the page; filename* parameter is the safe RFC 5987 encoded form.
        headers.add(HttpHeaders.CONTENT_DISPOSITION, "inline; filename*=UTF-8''" + encodedName);
        // Prevent browsers from MIME-sniffing the response as something other than what we declared.
        headers.add("X-Content-Type-Options", "nosniff");

        return ResponseEntity.ok().headers(headers).body(served.resource());
    }
}
