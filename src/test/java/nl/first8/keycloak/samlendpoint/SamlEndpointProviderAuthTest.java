package nl.first8.keycloak.samlendpoint;

import jakarta.ws.rs.core.HttpHeaders;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingService;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingServiceType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.common.ClientConnection;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;
import org.mockito.MockedConstruction;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.when;

/**
 * Authentication regression tests for the mutating samlconfig endpoint.
 *
 * <p>{@code POST /realms/{realm}/samlconfig/pages/data} (setAttributes) writes the attribute
 * metadata that ends up in the signed SP metadata of every realm, yet it required no
 * authentication at all - an anonymous caller could set it. These tests pin the secure contract:
 * an unauthenticated call must be rejected and must not mutate the shared state; an admin call
 * still succeeds.
 */
class SamlEndpointProviderAuthTest {

    @BeforeEach
    @AfterEach
    void resetSharedState() {
        AttributeConsumingServiceType.setAttributeConsumingServices(null);
    }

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

    private static MockedConstruction<AppAuthManager.BearerTokenAuthenticator> bearerReturning(
            AuthenticationManager.AuthResult result) {
        return mockConstruction(AppAuthManager.BearerTokenAuthenticator.class, (authn, ctx) -> {
            when(authn.setRealm(any())).thenReturn(authn);
            when(authn.setConnection(any())).thenReturn(authn);
            when(authn.setHeaders(any())).thenReturn(authn);
            when(authn.authenticate()).thenReturn(result);
        });
    }

    private static List<AttributeConsumingService> payload() {
        return List.of(new AttributeConsumingService(1, "Injected", "fn", "attr", "val"));
    }

    @Test
    void setAttributes_rejectsUnauthenticatedRequest() {
        KeycloakSession session = sessionWithContext();
        // No bearer token -> authenticate() yields null.
        try (MockedConstruction<AppAuthManager.BearerTokenAuthenticator> ignored = bearerReturning(null)) {
            SamlEndpointProvider provider = new SamlEndpointProvider(session);
            assertThrows(RuntimeException.class, () -> provider.setAttributes(payload()),
                    "Unauthenticated POST /pages/data must be rejected");
        }
        assertNull(AttributeConsumingServiceType.getAttributeConsumingServices(),
                "A rejected request must not mutate the shared attribute metadata");
    }

    @Test
    void setAttributes_allowsRealmAdmin() {
        KeycloakSession session = sessionWithContext();

        AccessToken.Access realmManagement = mock(AccessToken.Access.class);
        when(realmManagement.isUserInRole("manage-identity-providers")).thenReturn(true);
        AccessToken token = mock(AccessToken.class);
        when(token.getResourceAccess("realm-management")).thenReturn(realmManagement);
        AuthenticationManager.AuthResult auth = mock(AuthenticationManager.AuthResult.class);
        when(auth.getToken()).thenReturn(token);

        List<AttributeConsumingService> payload = payload();
        List<AttributeConsumingService> returned;
        try (MockedConstruction<AppAuthManager.BearerTokenAuthenticator> ignored = bearerReturning(auth)) {
            returned = new SamlEndpointProvider(session).setAttributes(payload);
        }

        assertSame(payload, returned, "An authorized admin call must still set the attribute metadata");
        assertSame(payload, AttributeConsumingServiceType.getAttributeConsumingServices());
    }
}
