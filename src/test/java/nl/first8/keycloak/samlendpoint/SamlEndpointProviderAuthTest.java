package nl.first8.keycloak.samlendpoint;

import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.RuntimeDelegate;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingService;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingServiceType;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.common.ClientConnection;
import org.keycloak.models.AdminRoles;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;
import org.mockito.MockedConstruction;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEFAULTS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.when;

/**
 * Authentication/authorization tests for the mutating samlconfig endpoint.
 *
 * <p>{@code POST /realms/{realm}/samlconfig/pages/data} (setAttributes) writes the attribute
 * metadata that ends up in the signed SP metadata of every realm, so only realm administrators
 * may call it. These tests pin that contract:
 * <ul>
 *   <li>no bearer token -&gt; 401 ({@link NotAuthorizedException});</li>
 *   <li>a valid token of an ordinary user (no or insufficient realm-management roles)
 *       -&gt; 403 ({@link ForbiddenException});</li>
 *   <li>a token with {@code manage-identity-providers} or {@code realm-admin} -&gt; allowed.</li>
 * </ul>
 * Every rejected call must leave the shared attribute metadata untouched.
 */
class SamlEndpointProviderAuthTest {

    private static RuntimeDelegate originalDelegate;

    /**
     * Outside a running Quarkus server, constructing any JAX-RS {@code WebApplicationException}
     * fails with "Quarkus REST server side components are not installed", so a plain
     * {@code assertThrows(RuntimeException.class, ...)} cannot tell 401 from 403 from a bootstrap
     * error. Install a minimal delegate that can build status-only {@link Response}s, so the tests
     * can assert the real exception types.
     */
    @BeforeAll
    static void installMinimalJaxRsRuntime() {
        originalDelegate = RuntimeDelegate.getInstance();
        RuntimeDelegate delegate = mock(RuntimeDelegate.class);
        when(delegate.createResponseBuilder()).thenAnswer(inv -> statusOnlyResponseBuilder());
        RuntimeDelegate.setInstance(delegate);
    }

    /**
     * {@link RuntimeDelegate} is a JVM-wide singleton; put the original back so the stub does not
     * leak into other test classes running in the same fork.
     */
    @AfterAll
    static void restoreJaxRsRuntime() {
        RuntimeDelegate.setInstance(originalDelegate);
    }

    /**
     * A {@link Response.ResponseBuilder} that only tracks the status code. Every fluent method
     * (header, entity, ...) returns the builder itself; {@code status(...)} records the code, from
     * either an {@code int} or a {@link Response.StatusType}; {@code build()} returns a
     * {@link Response} reporting that code. That is all the JAX-RS exception constructors need to
     * validate their status family (e.g. 4xx for {@link ForbiddenException}).
     */
    private static Response.ResponseBuilder statusOnlyResponseBuilder() {
        AtomicInteger status = new AtomicInteger();
        return mock(Response.ResponseBuilder.class, inv -> {
            String name = inv.getMethod().getName();
            if (name.equals("status")) {
                Object arg = inv.getArgument(0);
                status.set(arg instanceof Response.StatusType st ? st.getStatusCode() : (Integer) arg);
            }
            if (name.equals("build")) {
                Response response = mock(Response.class);
                when(response.getStatus()).thenReturn(status.get());
                when(response.getStatusInfo()).thenReturn(Response.Status.fromStatusCode(status.get()));
                return response;
            }
            return Response.ResponseBuilder.class.isAssignableFrom(inv.getMethod().getReturnType())
                    ? inv.getMock() : RETURNS_DEFAULTS.answer(inv);
        });
    }

    /**
     * The attribute metadata lives in a static field shared by all realms (and all tests), so
     * clear it before each test, so a rejection can be checked as "nothing written", and after
     * each test, so an admin call does not leak state into other test classes.
     */
    @BeforeEach
    @AfterEach
    void resetSharedState() {
        AttributeConsumingServiceType.setAttributeConsumingServices(null);
    }

    /**
     * A session whose context supplies the realm, connection and request headers that
     * {@code requireRealmManagementAdmin()} passes to the bearer-token authenticator. The values
     * are bare mocks: the authenticator itself is replaced by {@link #bearerReturning}.
     */
    private static KeycloakSession sessionWithContext() {
        RealmModel realm = mock(RealmModel.class);
        ClientConnection connection = mock(ClientConnection.class);
        HttpHeaders headers = mock(HttpHeaders.class);
        KeycloakContext context = mock(KeycloakContext.class);
        when(context.getRealm()).thenReturn(realm);
        when(context.getConnection()).thenReturn(connection);
        when(context.getRequestHeaders()).thenReturn(headers);
        KeycloakSession session = mock(KeycloakSession.class);
        when(session.getContext()).thenReturn(context);
        return session;
    }

    /**
     * Intercepts the {@code new BearerTokenAuthenticator(session)} inside the provider for as long
     * as the returned scope is open. The fluent setters return the mock itself, and
     * {@code authenticate()} returns {@code result}: {@code null} simulates a missing or invalid
     * token. Must be closed (try-with-resources) to stop intercepting constructions.
     */
    private static MockedConstruction<AppAuthManager.BearerTokenAuthenticator> bearerReturning(
            AuthenticationManager.AuthResult result) {
        return mockConstruction(AppAuthManager.BearerTokenAuthenticator.class, (authn, ctx) -> {
            when(authn.setRealm(any())).thenReturn(authn);
            when(authn.setConnection(any())).thenReturn(authn);
            when(authn.setHeaders(any())).thenReturn(authn);
            when(authn.authenticate()).thenReturn(result);
        });
    }

    /** An authenticated token whose realm-management client access is {@code realmManagement}. */
    private static AuthenticationManager.AuthResult authWith(AccessToken.Access realmManagement) {
        AccessToken token = mock(AccessToken.class);
        when(token.getResourceAccess("realm-management")).thenReturn(realmManagement);
        AuthenticationManager.AuthResult auth = mock(AuthenticationManager.AuthResult.class);
        when(auth.getToken()).thenReturn(token);
        return auth;
    }

    /** An authenticated token holding exactly the given realm-management client roles. */
    private static AuthenticationManager.AuthResult authWithRealmManagementRoles(String... roles) {
        AccessToken.Access realmManagement = mock(AccessToken.Access.class);
        for (String role : roles) {
            when(realmManagement.isUserInRole(role)).thenReturn(true);
        }
        return authWith(realmManagement);
    }

    private static List<AttributeConsumingService> payload() {
        return List.of(new AttributeConsumingService(1, "Injected", "fn", "attr", "val"));
    }

    /**
     * Calls {@code setAttributes} as the caller described by {@code auth} and asserts that it
     * throws exactly {@code expected} (not just any {@link RuntimeException}) and that the shared
     * attribute metadata was not written.
     */
    private static void assertRejected(AuthenticationManager.AuthResult auth,
                                       Class<? extends RuntimeException> expected, String message) {
        KeycloakSession session = sessionWithContext();
        try (MockedConstruction<AppAuthManager.BearerTokenAuthenticator> ignored = bearerReturning(auth)) {
            SamlEndpointProvider provider = new SamlEndpointProvider(session);
            assertThrows(expected, () -> provider.setAttributes(payload()), message);
        }
        assertNull(AttributeConsumingServiceType.getAttributeConsumingServices(),
                "A rejected request must not mutate the shared attribute metadata");
    }

    @Test
    void setAttributes_rejectsUnauthenticatedRequest() {
        // No (valid) bearer token -> authenticate() yields null.
        assertRejected(null, NotAuthorizedException.class,
                "Unauthenticated POST /pages/data must be rejected with 401");
    }

    @Test
    void setAttributes_rejectsUserWithoutRealmManagementAccess() {
        // A regular end user of the realm: valid token, but no realm-management client roles at all.
        assertRejected(authWith(null), ForbiddenException.class,
                "A logged-in user without realm-management access must be rejected with 403");
    }

    @Test
    void setAttributes_rejectsUserWithInsufficientRealmManagementRole() {
        // Has some realm-management access, but not one that permits changing IdP config.
        assertRejected(authWithRealmManagementRoles(AdminRoles.VIEW_IDENTITY_PROVIDERS, AdminRoles.VIEW_USERS),
                ForbiddenException.class,
                "A read-only realm-management role must not be able to set attribute metadata");
    }

    /**
     * Both roles accepted by {@code requireRealmManagementAdmin()} must still be able to set the
     * metadata, so the fix does not lock out legitimate admins. Each run grants only the one role,
     * so each branch of the role check is exercised on its own.
     */
    @ParameterizedTest
    @ValueSource(strings = {AdminRoles.MANAGE_IDENTITY_PROVIDERS, AdminRoles.REALM_ADMIN})
    void setAttributes_allowsRealmAdmin(String role) {
        KeycloakSession session = sessionWithContext();
        List<AttributeConsumingService> payload = payload();
        List<AttributeConsumingService> returned;
        try (MockedConstruction<AppAuthManager.BearerTokenAuthenticator> ignored =
                     bearerReturning(authWithRealmManagementRoles(role))) {
            returned = new SamlEndpointProvider(session).setAttributes(payload);
        }

        assertSame(payload, returned, "An authorized admin call must still set the attribute metadata");
        assertSame(payload, AttributeConsumingServiceType.getAttributeConsumingServices());
    }
}
