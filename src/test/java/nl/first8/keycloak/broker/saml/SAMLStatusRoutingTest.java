package nl.first8.keycloak.broker.saml;

import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider;
import org.keycloak.dom.saml.v2.protocol.StatusCodeType;
import org.keycloak.dom.saml.v2.protocol.StatusType;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

class SAMLStatusRoutingTest {
    private static final String PREFIX = "urn:oasis:names:tc:SAML:2.0:status:";

    static Stream<Arguments> statuses() {
        return Stream.of(
                Arguments.of("Responder", "AuthnFailed", true),
                Arguments.of("Requester", "AuthnFailed", true),
                Arguments.of("Requester", "RequestDenied", false),
                Arguments.of("Responder", "NoAuthnContext", false),
                Arguments.of("Responder", null, false),
                Arguments.of("Unknown", "AuthnFailed", false),
                Arguments.of(null, "AuthnFailed", false));
    }

    @ParameterizedTest
    @MethodSource("statuses")
    void routesBasedOnCodesRatherThanMessage(String top, String sub, boolean cancelled) {
        var callback = mock(UserAuthenticationIdentityProvider.AuthenticationCallback.class);
        var model = mock(IdentityProviderModel.class);
        var expected = mock(Response.class);
        if (cancelled) {
            when(callback.cancelled(model)).thenReturn(expected);
        } else {
            when(callback.error(model, "AuthnFailed denied")).thenReturn(expected);
        }
        StatusType status = new StatusType();
        StatusCodeType code = new StatusCodeType();
        if (top != null) code.setValue(URI.create(PREFIX + top));
        if (sub != null) {
            StatusCodeType subcode = new StatusCodeType();
            subcode.setValue(URI.create(PREFIX + sub));
            code.setStatusCode(subcode);
        }
        status.setStatusCode(code);

        assertSame(expected, SAMLEndpoint.handleUnsuccessfulResponse(callback, model, status, "AuthnFailed denied"));
        if (cancelled) verify(callback).cancelled(model);
        else verify(callback).error(model, "AuthnFailed denied");
    }

    @Test
    void missingStatusIsAnError() {
        var callback = mock(UserAuthenticationIdentityProvider.AuthenticationCallback.class);
        var model = mock(IdentityProviderModel.class);
        SAMLEndpoint.handleUnsuccessfulResponse(callback, model, null, null);
        verify(callback).error(model, null);
        verify(callback, never()).cancelled(model);
    }

    @Test
    void errorCallbackDoesNotInterpretTheMessageAsCancellation() {
        var config = mock(SAMLIdentityProviderConfig.class);
        when(config.getErrorCallback()).thenReturn("https://example.test/signin-callback/error");
        var wrapper = new ErrorRedirectCallbackWrapper(mock(KeycloakSession.class), config,
                mock(UserAuthenticationIdentityProvider.AuthenticationCallback.class));
        Response response = wrapper.error(mock(IdentityProviderModel.class), "AuthnFailed");
        assertEquals(URI.create("https://example.test/signin-callback/error"), response.getLocation());
    }
}
