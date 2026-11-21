package nl.first8.keycloak.samlendpoint;

import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.NotFoundException;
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
import org.keycloak.common.ClientConnection;
import org.keycloak.models.AdminRoles;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.AdminPermissions;
import org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.RETURNS_DEFAULTS;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

/**
 * Authentication/authorization tests for the mutating samlconfig endpoint.
 *
 * <p>{@code POST /realms/{realm}/samlconfig/pages/data} (setAttributes) writes the attribute
 * metadata, which is shared by every realm on the server. Only a master admin who may manage
 * identity providers may change it. These tests pin that contract:
 * <ul>
 *   <li>called on a tenant realm -&gt; 404 ({@link NotFoundException}), before any token is looked at;</li>
 *   <li>no valid bearer token -&gt; 401 ({@link NotAuthorizedException});</li>
 *   <li>Keycloak's admin permission evaluator denies {@code manage-identity-providers} on the master
 *       realm -&gt; 403 ({@link ForbiddenException});</li>
 *   <li>the evaluator allows it -&gt; the attribute metadata is written.</li>
 * </ul>
 * Every rejected call must leave the shared attribute metadata untouched.
 *
 * <p>The role decision itself (including role resolution for lightweight access tokens) is made
 * by Keycloak's {@link AdminPermissions} evaluator, which is mocked here. These tests pin our
 * wiring to it, not Keycloak's evaluation.
 */
class SamlEndpointProviderAuthTest {

    private static final String MASTER = "master";
    private static final String TENANT = "pre-pro-connected-realm";

    private static RuntimeDelegate originalDelegate;

    /**
     * Outside a running Quarkus server, constructing any JAX-RS {@code WebApplicationException}
     * fails with "Quarkus REST server side components are not installed", so a plain
     * {@code assertThrows(RuntimeException.class, ...)} cannot tell 401 from 403 from 404 from a
     * bootstrap error. Install a minimal delegate that can build status-only {@link Response}s, so
     * the tests can assert the real exception types.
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
     * A session whose context supplies a realm with the given name, plus the connection and
     * request headers passed to the bearer-token authenticator. The authenticator itself is
     * replaced by {@link #bearerReturning}.
     */
    private static KeycloakSession sessionOnRealm(String realmName) {
        RealmModel realm = mock(RealmModel.class);
        when(realm.getName()).thenReturn(realmName);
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

    /**
     * Replaces {@code AdminPermissions.evaluator(session, realm, adminAuth)} for as long as the
     * returned scope is open. When {@code allow} is false, {@code requireManageIdentityProviders()}
     * throws {@link ForbiddenException}, as Keycloak's evaluator does when the role is missing.
     */
    private static MockedStatic<AdminPermissions> evaluatorThat(boolean allow) {
        RealmPermissionEvaluator realmPermissions = mock(RealmPermissionEvaluator.class);
        if (!allow) {
            doThrow(new ForbiddenException()).when(realmPermissions).requireManageIdentityProviders();
        }
        AdminPermissionEvaluator evaluator = mock(AdminPermissionEvaluator.class);
        when(evaluator.realm()).thenReturn(realmPermissions);
        MockedStatic<AdminPermissions> permissions = mockStatic(AdminPermissions.class);
        permissions.when(() -> AdminPermissions.evaluator(any(KeycloakSession.class), any(RealmModel.class), any(AdminAuth.class)))
                .thenReturn(evaluator);
        return permissions;
    }

    /**
     * An authenticated master admin with the shape of a real master-realm admin token: the admin
     * roles sit on the {@code master-realm} client in master, and there is no
     * {@code realm-management} entry at all (that client only exists in tenant realms).
     */
    private static AuthenticationManager.AuthResult masterAdmin() {
        AccessToken.Access masterRealmClient = mock(AccessToken.Access.class);
        when(masterRealmClient.isUserInRole(AdminRoles.MANAGE_IDENTITY_PROVIDERS)).thenReturn(true);
        AccessToken token = mock(AccessToken.class);
        when(token.getResourceAccess("master-realm")).thenReturn(masterRealmClient);
        when(token.getResourceAccess("realm-management")).thenReturn(null);
        AuthenticationManager.AuthResult auth = mock(AuthenticationManager.AuthResult.class);
        when(auth.getToken()).thenReturn(token);
        when(auth.getUser()).thenReturn(mock(UserModel.class));
        when(auth.getClient()).thenReturn(mock(ClientModel.class));
        return auth;
    }

    private static List<AttributeConsumingService> payload() {
        return List.of(new AttributeConsumingService(1, "Injected", "fn", "attr", "val"));
    }

    /**
     * Calls {@code setAttributes} on {@code realmName} as the caller described by {@code auth},
     * with an evaluator that allows or denies, and asserts that it throws exactly {@code expected}
     * and that the shared attribute metadata was not written.
     */
    private static void assertRejected(String realmName, AuthenticationManager.AuthResult auth, boolean evaluatorAllows,
                                       Class<? extends RuntimeException> expected, String message) {
        KeycloakSession session = sessionOnRealm(realmName);
        try (MockedConstruction<AppAuthManager.BearerTokenAuthenticator> ignored = bearerReturning(auth);
             MockedStatic<AdminPermissions> ignored2 = evaluatorThat(evaluatorAllows)) {
            SamlEndpointProvider provider = new SamlEndpointProvider(session);
            assertThrows(expected, () -> provider.setAttributes(payload()), message);
        }
        assertNull(AttributeConsumingServiceType.getAttributeConsumingServices(),
                "A rejected request must not mutate the shared attribute metadata");
    }

    @Test
    void setAttributes_isNotFoundOnTenantRealm() {
        // The attribute metadata is server-wide, so the endpoint only exists on the master realm,
        // whoever the caller is.
        assertRejected(TENANT, masterAdmin(), true, NotFoundException.class,
                "POST /pages/data on a tenant realm must be a 404");
    }

    @Test
    void setAttributes_rejectsUnauthenticatedRequest() {
        // No (valid) bearer token -> authenticate() yields null.
        assertRejected(MASTER, null, true, NotAuthorizedException.class,
                "Unauthenticated POST /pages/data must be rejected with 401");
    }

    @Test
    void setAttributes_rejectsCallerTheEvaluatorDenies() {
        // Authenticated, but Keycloak's evaluator says the caller may not manage identity providers
        // on the master realm.
        assertRejected(MASTER, masterAdmin(), false, ForbiddenException.class,
                "A caller without manage-identity-providers on master must be rejected with 403");
    }

    /**
     * A master admin (token without any {@code realm-management} entry) must be able to set the
     * metadata, and the decision must be Keycloak's evaluator for the master realm, fed with the
     * authenticated token, user and client.
     */
    @Test
    void setAttributes_allowsMasterAdmin() {
        KeycloakSession session = sessionOnRealm(MASTER);
        RealmModel master = session.getContext().getRealm();
        AuthenticationManager.AuthResult auth = masterAdmin();
        List<AttributeConsumingService> payload = payload();
        List<AttributeConsumingService> returned;
        ArgumentCaptor<AdminAuth> adminAuth = ArgumentCaptor.forClass(AdminAuth.class);
        try (MockedConstruction<AppAuthManager.BearerTokenAuthenticator> ignored = bearerReturning(auth);
             MockedStatic<AdminPermissions> permissions = evaluatorThat(true)) {
            returned = new SamlEndpointProvider(session).setAttributes(payload);
            permissions.verify(() -> AdminPermissions.evaluator(same(session), same(master), adminAuth.capture()));
        }

        assertSame(payload, returned, "A master admin must be able to set the attribute metadata");
        assertSame(payload, AttributeConsumingServiceType.getAttributeConsumingServices());
        assertSame(master, adminAuth.getValue().getRealm());
        assertSame(auth.getToken(), adminAuth.getValue().getToken());
        assertSame(auth.getUser(), adminAuth.getValue().getUser());
        assertSame(auth.getClient(), adminAuth.getValue().getClient());
    }
}
