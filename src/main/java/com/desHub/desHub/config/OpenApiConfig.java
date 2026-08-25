package com.desHub.desHub.config;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeIn;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import org.springframework.context.annotation.Configuration;

/*
 * OpenAPI / Swagger configuration for DesHub.
 *
 * The springdoc-openapi-starter-webmvc-ui dependency scans every
 * @Controller in the application and produces an OpenAPI 3 spec at
 * /v3/api-docs, plus a Swagger UI at /swagger-ui.html. This @Configuration
 * class supplies the metadata (title, version) and declares the security
 * scheme that documents how the API expects callers to authenticate.
 *
 * IMPORTANT — auth model in DesHub is session-cookie, NOT JWT:
 *   The SecureFromScratch walkthrough uses an @SecurityScheme with
 *   type=HTTP / scheme=bearer / bearerFormat=JWT because their example
 *   issues JWTs from a /login endpoint. DesHub instead issues an
 *   HttpOnly JSESSIONID cookie via Spring Security's form-login filter
 *   (see SecurityConfig.formLogin). To document our REAL auth surface
 *   we therefore declare a cookieAuth scheme — APIKEY in COOKIE,
 *   paramName=JSESSIONID — so the Swagger UI "Authorize" button
 *   reflects how a caller would actually present credentials.
 *
 * What this DOES NOT do:
 *   - It does not turn off CSRF for Swagger paths. Swagger UI itself
 *     loads via GET (no CSRF needed); "Try it out" POSTs from the UI
 *     will hit CsrfFilter as they should, and the user has to send a
 *     valid token to succeed. That is the correct behaviour.
 *   - It does not change any URL authorization rule. SecurityConfig
 *     adds four permit-all matchers for the Swagger paths; everything
 *     else continues to require authentication.
 */
@Configuration
@OpenAPIDefinition(
        info = @Info(
                title = "DesHub API",
                version = "v1",
                description = "Auto-generated OpenAPI 3 documentation for DesHub. "
                        + "Authentication is session-cookie based; see the cookieAuth "
                        + "scheme. Mutation endpoints additionally require the CSRF "
                        + "token (X-XSRF-TOKEN header or _csrf form field)."
        ),
        security = { @SecurityRequirement(name = "cookieAuth") }
)
@SecurityScheme(
        name = "cookieAuth",
        type = SecuritySchemeType.APIKEY,
        in = SecuritySchemeIn.COOKIE,
        paramName = "JSESSIONID",
        description = "Session cookie issued by POST /login (Spring Security form-login filter). "
                + "Stateful HttpOnly cookie; not readable from JavaScript."
)
public class OpenApiConfig {
}
