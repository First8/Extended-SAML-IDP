package nl.first8.keycloak.samlendpoint;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Security regression tests for the unauthenticated {@code samlconfig} content endpoints.
 *
 * <p>Both {@code getPageContent} and {@code getJSContent} used to reflect the requested
 * resource name verbatim into a {@code text/html} body ("File not found: " + name) when the
 * resource did not exist. Because Keycloak sends no {@code script-src} CSP, that reflection is a
 * classic reflected XSS on the Keycloak origin, reachable unauthenticated on every realm.
 *
 * <p>These tests pin the secure contract: an unknown or syntactically invalid resource name must be
 * rejected (a 404 in the real container) and must never return a body that echoes the input. A
 * JAX-RS {@code Response}/{@code NotFoundException} cannot be constructed in this unit harness (no
 * server components), so the fixed code throws when rejecting rather than returning the reflected
 * string. That is exactly the observable difference from the vulnerable code, which returns normally.
 */
class SamlEndpointProviderTest {

    private final SamlEndpointProvider provider = new SamlEndpointProvider(null);

    // A payload that, if reflected into a text/html body, executes on the Keycloak origin.
    private static final String XSS = "<img src=x onerror=alert(document.domain)>";

    @Test
    void getPageContent_doesNotReflectUnknownPageNameAsHtml() {
        // Vulnerable code returns "File not found: <img ...>"; fixed code rejects (no reflecting body).
        RuntimeException rejected = assertThrows(RuntimeException.class, () -> provider.getPageContent(XSS),
                "Unknown page name must be rejected, not reflected back as HTML");
        assertFalse(String.valueOf(rejected.getMessage()).contains("<img"),
                "Rejection must not carry the reflected payload");
    }

    @Test
    void getJSContent_doesNotReflectUnknownFileNameAsHtml() {
        RuntimeException rejected = assertThrows(RuntimeException.class, () -> provider.getJSContent(XSS),
                "Unknown JS file name must be rejected, not reflected back");
        assertFalse(String.valueOf(rejected.getMessage()).contains("<img"),
                "Rejection must not carry the reflected payload");
    }

    @Test
    void getPageContent_missingButWellFormedNameIsRejected() {
        // Even a syntactically valid but non-existent page must be rejected, not echoed.
        assertThrows(RuntimeException.class, () -> provider.getPageContent("thisPageDoesNotExist"));
    }

    @Test
    void getPageContent_stillServesAKnownPage() throws Exception {
        // The fix must not break serving the real bundled pages.
        String html = provider.getPageContent("realm");
        assertNotNull(html);
        assertTrue(html.contains("<!DOCTYPE html>"), "Known page must still be served");
        assertFalse(html.contains("File not found"), "Known page must be the real content");
    }
}
