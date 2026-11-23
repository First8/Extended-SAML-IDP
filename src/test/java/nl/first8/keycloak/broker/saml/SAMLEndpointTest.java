package nl.first8.keycloak.broker.saml;

import io.opentelemetry.api.trace.Span;
import jakarta.ws.rs.core.Response;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.util.Base64;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;
import javax.xml.datatype.DatatypeFactory;
import javax.xml.datatype.XMLGregorianCalendar;
import nl.first8.keycloak.dom.saml.v2.protocol.ResponseType;
import nl.first8.keycloak.saml.SAMLRequestParser;
import nl.first8.saml.util.SAMLUtil;
import org.bouncycastle.operator.OperatorCreationException;
import org.keycloak.dom.saml.v2.assertion.SubjectConfirmationDataType;
import org.keycloak.dom.saml.v2.assertion.SubjectConfirmationType;
import org.keycloak.dom.saml.v2.assertion.SubjectType;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider;
import org.keycloak.common.ClientConnection;
import org.keycloak.common.Profile;
import org.keycloak.common.enums.SslRequired;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeyManager;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.protocol.saml.SAMLDecryptionKeysLocator;
import org.keycloak.saml.common.constants.JBossSAMLURIConstants;
import org.keycloak.saml.processing.core.saml.v2.common.SAMLDocumentHolder;
import org.keycloak.saml.validators.ConditionsValidator;
import org.keycloak.saml.validators.DestinationValidator;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.tracing.TracingProvider;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atMost;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.opensaml.core.xml.io.MarshallingException;
import org.opensaml.xmlsec.encryption.support.EncryptionException;
import org.opensaml.xmlsec.signature.support.SignatureException;

class SAMLEndpointTest {

    // SAMLEndpoint reads Profile.isFeatureEnabled(IDENTITY_BROKERING_API_V2). Profile.getInstance()
    // is only populated by Keycloak's server bootstrap, which these unit tests don't run, so it
    // must be initialized manually - otherwise Profile.getInstance() is null and NPEs.
    @BeforeEach
    public void initProfile() {
        Profile.defaults();
    }

    @AfterEach
    public void resetProfile() {
        Profile.reset();
    }

    @Test
    public void testHandleSamlResponse() throws URISyntaxException, IllegalAccessException, MarshallingException, SignatureException, EncryptionException {
        KeycloakSession session = getMockKeycloakSession();
        SAMLIdentityProvider provider = getMockSamlIdentityProvider();
        SAMLIdentityProviderConfig config = getMockConfig();
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        DestinationValidator validator = getMockDestinationValidator();

        SAMLEndpoint endpoint = new SAMLEndpoint(session, provider, config, callback, validator);

        // clientConnection and session are @Context-injected in a real container; only the
        // success path reaches code that reads them, so only this test needs to inject them.
        boolean clientConnectionInjected = false;
        boolean sessionInjected = false;
        for (Field field : endpoint.getClass().getDeclaredFields()) {
            if (field.getName().equals("clientConnection")) {
                field.setAccessible(true);
                field.set(endpoint, getMockClientConnection());
                clientConnectionInjected = true;
            } else if (field.getName().equals("session")) {
                field.setAccessible(true);
                field.set(endpoint, session);
                sessionInjected = true;
            }
        }
        // These assertions are here in case the implementation ever changes
        assertTrue(clientConnectionInjected, "SAMLEndpoint no longer has a 'clientConnection' field - update this injection");
        assertTrue(sessionInjected, "SAMLEndpoint no longer has a 'session' field - update this injection");

        ArgumentCaptor<BrokeredIdentityContext> captor = ArgumentCaptor.forClass(BrokeredIdentityContext.class);

        Response response = endpoint.postBinding("", "", "samlArtifact", "relayState");
        assertEquals(Response.Status.Family.REDIRECTION, response.getStatusInfo().getFamily());

        verify(callback).authenticated(captor.capture());

        BrokeredIdentityContext identity = captor.getValue();
        assertEquals("9170bd139d9b5e364290187482329e89bcb431ea", identity.getId());
        assertEquals("test-alias.9170bd139d9b5e364290187482329e89bcb431ea", identity.getBrokerUserId());
        assertNotNull(identity.getContextData().get(SAMLEndpoint.SAML_ASSERTION));
        assertNotNull(identity.getContextData().get(SAMLEndpoint.SAML_LOGIN_RESPONSE));
    }

    @Test
    public void testHandleSamlResponse_expiredAssertion() throws URISyntaxException, MarshallingException, SignatureException, EncryptionException {
        KeycloakSession session = getMockKeycloakSession();
        LoginFormsProvider loginFormsProvider = session.getProvider(LoginFormsProvider.class);
        SAMLIdentityProvider provider = mock(SAMLIdentityProvider.class);
        String expiredArtifactResponse = SAMLUtil.createArtifactResponseWithExpiredAssertionAsString();
        when(provider.resolveArtifact(anyString(), anyString(), any(RealmModel.class))).thenReturn(expiredArtifactResponse);

        SAMLIdentityProviderConfig config = getMockConfig();
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        DestinationValidator validator = getMockDestinationValidator();

        SAMLEndpoint endpoint = new SAMLEndpoint(session, provider, config, callback, validator);

        Response response = endpoint.postBinding("", "", "samlArtifact", "relayState");
        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());

        verify(callback, never()).authenticated(any(BrokeredIdentityContext.class));
        verify(loginFormsProvider).setError(eq(Messages.EXPIRED_CODE), any(Object[].class));
    }

    @Test
    public void testHandleSamlResponse_wrongSignature() throws URISyntaxException, MarshallingException, SignatureException, EncryptionException, OperatorCreationException, CertificateException {
        KeycloakSession session = getMockKeycloakSession();
        LoginFormsProvider loginFormsProvider = session.getProvider(LoginFormsProvider.class);
        SAMLIdentityProvider provider = mock(SAMLIdentityProvider.class);
        String wrongSigArtResponse = SAMLUtil.createArtifactResponseSignedWithWrongKeyAsString();
        when(provider.resolveArtifact(anyString(), anyString(), any(RealmModel.class))).thenReturn(wrongSigArtResponse);

        SAMLIdentityProviderConfig config = getMockConfigWithSignatureValidation();
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        DestinationValidator validator = getMockDestinationValidator();

        SAMLEndpoint endpoint = new SAMLEndpoint(session, provider, config, callback, validator);

        // The response is signed with a key that does not match the trusted cert in the config.
        // SAMLEndpoint.verifySignature() throws VerificationException, which is caught and
        // turned into a BAD_REQUEST error page with IDENTITY_PROVIDER_INVALID_SIGNATURE.
        Response response = endpoint.postBinding("", "", "samlArtifact", "relayState");
        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());

        verify(callback, never()).authenticated(any(BrokeredIdentityContext.class));
        verify(loginFormsProvider).setError(eq(Messages.IDENTITY_PROVIDER_INVALID_SIGNATURE), any(Object[].class));
    }

    @Test
    public void testHandleLoginResponse_validAssertionSignature() throws Exception {
        KeycloakSession session = getMockKeycloakSession();
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        EventBuilder event = mock(EventBuilder.class);

        Response response = handleLoginResponse("saml/login-response-valid.xml", session, callback, event);
        assertEquals(Response.Status.Family.REDIRECTION, response.getStatusInfo().getFamily());

        ArgumentCaptor<BrokeredIdentityContext> captor = ArgumentCaptor.forClass(BrokeredIdentityContext.class);
        verify(callback).authenticated(captor.capture());
        BrokeredIdentityContext identity = captor.getValue();
        assertEquals("9170bd139d9b5e364290187482329e89bcb431ea", identity.getId());
        assertEquals("test-alias.9170bd139d9b5e364290187482329e89bcb431ea", identity.getBrokerUserId());
        verify(event, never()).error(anyString());
    }

    @Test
    public void testHandleLoginResponse_invalidAssertionSignature() throws Exception {
        KeycloakSession session = getMockKeycloakSession();
        LoginFormsProvider loginFormsProvider = session.getProvider(LoginFormsProvider.class);
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        EventBuilder event = mock(EventBuilder.class);

        // The NameID was changed after signing, so the assertion's digest no longer matches.
        Response response = handleLoginResponse("saml/login-response-invalid-signature.xml", session, callback, event);
        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());

        verify(callback, never()).authenticated(any(BrokeredIdentityContext.class));
        verify(event).error(Errors.INVALID_SIGNATURE);
        verify(loginFormsProvider).setError(eq(Messages.INVALID_REQUESTER), any(Object[].class));
    }

    @Test
    public void testHandleLoginResponse_consumedAssertionUnsignedWhileSignedAssertionInExtensions() throws Exception {
        KeycloakSession session = getMockKeycloakSession();
        LoginFormsProvider loginFormsProvider = session.getProvider(LoginFormsProvider.class);
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        EventBuilder event = mock(EventBuilder.class);

        // The validly signed assertion (legit-user) sits in samlp:Extensions; the Response's actual
        // assertion, which carries the NameID that would be consumed (evil-user), has no signature.
        Response response = handleLoginResponse("saml/login-response-unsigned-nameid-assertion-signed-in-extensions.xml", session, callback, event);

        ArgumentCaptor<BrokeredIdentityContext> captor = ArgumentCaptor.forClass(BrokeredIdentityContext.class);
        verify(callback, atMost(1)).authenticated(captor.capture());
        assertTrue(captor.getAllValues().isEmpty(),
                () -> "Endpoint was fooled: authenticated '" + captor.getValue().getId() + "' from an unsigned assertion");
        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());
        verify(event).error(Errors.INVALID_SIGNATURE);
        verify(loginFormsProvider).setError(eq(Messages.INVALID_REQUESTER), any(Object[].class));
    }

    /**
     * EncryptedAssertion wrapping (CVE-2026-2092-class) driven through the FULL postBinding entry
     * point: postBinding -> execute -> basicChecks -> handleSamlResponse (message signature check)
     * -> handleLoginResponse. This answers the vendor's challenge directly - it does not skip
     * handleSamlResponse the way the plaintext-XSW test above does.
     *
     * The forged Response is UNSIGNED at the root and contains:
     *   - an EncryptedAssertion (first) carrying an attacker-chosen NameID, and
     *   - a validly-signed plaintext decoy assertion (second, NameID = LEGIT_NAMEID).
     *
     * The fork's PostBinding.verifySignature does not short-circuit (a ds:Signature is present on
     * the decoy), so it runs full document-signature validation; XMLSignatureUtil.validate's anti-XSW
     * guard only counts "Assertion" elements and never sees the EncryptedAssertion, so validation
     * passes. handleLoginResponse then decrypts the attacker assertion (whose decrypted form is
     * unsigned) and, because the fork uses containsUnencryptedSignature() instead of upstream's
     * isMessageFullySigned(), accepts it. Result: authentication as the attacker-chosen identity.
     *
     * Only the realm decryption key lookup is stubbed (to the fixture key that the EncryptedAssertion
     * was encrypted to) and ConditionsValidator is mocked to pass, exactly as in the happy-path tests.
     * The signature cryptography itself is real - see the untrusted-key negative control below.
     *
     * Secure contract: the forged, root-unsigned Response must be REJECTED and no identity must be
     * authenticated. This FAILS on the vulnerable code (the attacker identity is authenticated) and
     * PASSES once the message is required to be fully signed.
     */
    @Test
    public void testHandleSamlResponse_encryptedAssertionWrappingIsRejected() throws Exception {
        String attackerNameId = "ATTACKER-CONTROLLED-99999999";
        String forgedXml = SAMLUtil.createForgedResponseWithEncryptedAssertion(attackerNameId);

        KeycloakSession session = getMockKeycloakSession();
        SAMLIdentityProviderConfig config = getMockConfigForEncryptedWrapping(false, true);
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        DestinationValidator validator = getMockDestinationValidator();

        SAMLEndpoint endpoint = new SAMLEndpoint(session, mock(SAMLIdentityProvider.class), config, callback, validator);
        injectContextFields(endpoint, session);

        Response response;
        try (MockedConstruction<SAMLDecryptionKeysLocator> keys = mockConstruction(SAMLDecryptionKeysLocator.class,
                        (loc, ctx) -> when(loc.getKeys(any())).thenReturn(List.of(SAMLUtil.TEST_KEY_PAIR.getPrivate())));
             MockedConstruction<ConditionsValidator> conditions = mockConstruction(ConditionsValidator.class,
                        (validatorMock, ctx) -> when(validatorMock.isValid()).thenReturn(true))) {
            response = endpoint.postBinding(null, base64(forgedXml), null, "relayState");
        }

        // A root-unsigned Response whose only signature is on a decoy assertion must never log anyone in.
        verify(callback, never()).authenticated(any(BrokeredIdentityContext.class));
        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());
    }

    /**
     * Negative control (mitigating config): the identical forged Response is rejected when
     * wantAssertionsSigned=true, because the assertion-level gate then requires the consumed
     * assertion itself to be signed. Shows the bypass depends on the (default) wantAssertionsSigned=false.
     */
    @Test
    public void testHandleSamlResponse_encryptedAssertionWrappingRejectedWhenWantAssertionsSigned() throws Exception {
        String forgedXml = SAMLUtil.createForgedResponseWithEncryptedAssertion("ATTACKER-CONTROLLED-99999999");

        KeycloakSession session = getMockKeycloakSession();
        SAMLIdentityProviderConfig config = getMockConfigForEncryptedWrapping(true, true);
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        DestinationValidator validator = getMockDestinationValidator();

        SAMLEndpoint endpoint = new SAMLEndpoint(session, mock(SAMLIdentityProvider.class), config, callback, validator);
        injectContextFields(endpoint, session);

        Response response;
        try (MockedConstruction<SAMLDecryptionKeysLocator> keys = mockConstruction(SAMLDecryptionKeysLocator.class,
                        (loc, ctx) -> when(loc.getKeys(any())).thenReturn(List.of(SAMLUtil.TEST_KEY_PAIR.getPrivate())));
             MockedConstruction<ConditionsValidator> conditions = mockConstruction(ConditionsValidator.class,
                        (validatorMock, ctx) -> when(validatorMock.isValid()).thenReturn(true))) {
            response = endpoint.postBinding(null, base64(forgedXml), null, "relayState");
        }

        verify(callback, never()).authenticated(any(BrokeredIdentityContext.class));
        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());
    }

    /**
     * Negative control (real crypto): the identical forged Response is rejected when the decoy's
     * signature is checked against a signing cert for a DIFFERENT key. This proves the message-level
     * signature validation genuinely runs in the positive test (it is not stubbed away) and that the
     * attack still needs one assertion that validates under a trusted IdP key.
     */
    @Test
    public void testHandleSamlResponse_encryptedAssertionWrappingRejectedWhenDecoySignatureUntrusted() throws Exception {
        String forgedXml = SAMLUtil.createForgedResponseWithEncryptedAssertion("ATTACKER-CONTROLLED-99999999");

        KeycloakSession session = getMockKeycloakSession();
        SAMLIdentityProviderConfig config = getMockConfigForEncryptedWrapping(false, false);
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        DestinationValidator validator = getMockDestinationValidator();

        SAMLEndpoint endpoint = new SAMLEndpoint(session, mock(SAMLIdentityProvider.class), config, callback, validator);
        injectContextFields(endpoint, session);

        Response response;
        try (MockedConstruction<SAMLDecryptionKeysLocator> keys = mockConstruction(SAMLDecryptionKeysLocator.class,
                        (loc, ctx) -> when(loc.getKeys(any())).thenReturn(List.of(SAMLUtil.TEST_KEY_PAIR.getPrivate())));
             MockedConstruction<ConditionsValidator> conditions = mockConstruction(ConditionsValidator.class,
                        (validatorMock, ctx) -> when(validatorMock.isValid()).thenReturn(true))) {
            response = endpoint.postBinding(null, base64(forgedXml), null, "relayState");
        }

        verify(callback, never()).authenticated(any(BrokeredIdentityContext.class));
        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());
    }

    /*
     * CVE-2026-1190: the bearer SubjectConfirmationData (NotBefore, NotOnOrAfter, Recipient) must be
     * validated, as Keycloak 26.6's SAMLEndpoint.validateSubjectConfirmationData does. Each test adds a
     * SubjectConfirmation to the parsed object model of the signed login-response-valid.xml fixture (the
     * signed DOM is untouched, so every other check still passes) and expects the response to be rejected.
     * The mocked auth session carries no SAML_REQUEST_ID_BROKER note, i.e. these are IdP-initiated logins.
     */

    /**
     * Without an expected request ID (IdP-initiated SSO), the expiry of the bearer confirmation must still be
     * enforced - otherwise a captured assertion stays replayable indefinitely.
     */
    @Test
    public void testHandleLoginResponse_idpInitiated_rejectsExpiredBearerSubjectConfirmationData() throws Exception {
        SubjectConfirmationDataType data = new SubjectConfirmationDataType();
        data.setNotOnOrAfter(minutesFromNow(-60));

        assertRejectedBySubjectConfirmation(getMockDestinationValidator(), bearerConfirmation(data));
    }

    @Test
    public void testHandleLoginResponse_rejectsNotYetValidBearerSubjectConfirmationData() throws Exception {
        SubjectConfirmationDataType data = new SubjectConfirmationDataType();
        data.setNotBefore(minutesFromNow(60));
        data.setNotOnOrAfter(minutesFromNow(65));

        assertRejectedBySubjectConfirmation(getMockDestinationValidator(), bearerConfirmation(data));
    }

    /**
     * An assertion confirmed for another SP's ACS URL must not be accepted here. The shared mock accepts
     * every String pair, so String comparisons (the Recipient check) go to a real DestinationValidator.
     */
    @Test
    public void testHandleLoginResponse_rejectsBearerSubjectConfirmationDataForOtherRecipient() throws Exception {
        SubjectConfirmationDataType data = new SubjectConfirmationDataType();
        data.setNotOnOrAfter(minutesFromNow(5));
        data.setRecipient("https://other-sp.example/acs");

        DestinationValidator realValidator = DestinationValidator.forProtocolMap(null);
        DestinationValidator destinationValidator = getMockDestinationValidator();
        when(destinationValidator.validate(anyString(), anyString())).thenAnswer(invocation ->
                realValidator.validate(invocation.<String>getArgument(0), invocation.<String>getArgument(1)));

        assertRejectedBySubjectConfirmation(destinationValidator, bearerConfirmation(data));
    }

    /**
     * The bearer confirmation is the one that must be validated, not simply the first one listed.
     */
    @Test
    public void testHandleLoginResponse_rejectsExpiredBearerSubjectConfirmationListedAfterAnotherMethod() throws Exception {
        SubjectConfirmationType holderOfKey = new SubjectConfirmationType();
        holderOfKey.setMethod("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key");
        holderOfKey.setSubjectConfirmationData(new SubjectConfirmationDataType());

        SubjectConfirmationDataType expired = new SubjectConfirmationDataType();
        expired.setNotOnOrAfter(minutesFromNow(-60));

        assertRejectedBySubjectConfirmation(getMockDestinationValidator(), holderOfKey, bearerConfirmation(expired));
    }

    private void assertRejectedBySubjectConfirmation(DestinationValidator destinationValidator,
                                                     SubjectConfirmationType... confirmations) throws Exception {
        KeycloakSession session = getMockKeycloakSession();
        UserAuthenticationIdentityProvider.AuthenticationCallback callback = getMockAuthenticationCallback();
        EventBuilder event = mock(EventBuilder.class);

        Response response = handleLoginResponse("saml/login-response-valid.xml", session, callback, event, destinationValidator,
                responseType -> {
                    SubjectType subject = responseType.getAssertions().get(0).getAssertion().getSubject();
                    assertNotNull(subject, "Fixture assertion has no Subject");
                    for (SubjectConfirmationType confirmation : confirmations) {
                        subject.addConfirmation(confirmation);
                    }
                });

        assertEquals(Response.Status.Family.CLIENT_ERROR, response.getStatusInfo().getFamily());
        verify(callback, never()).authenticated(any(BrokeredIdentityContext.class));
        verify(event).error(Errors.INVALID_SAML_RESPONSE);
    }

    private static SubjectConfirmationType bearerConfirmation(SubjectConfirmationDataType data) {
        SubjectConfirmationType confirmation = new SubjectConfirmationType();
        confirmation.setMethod(JBossSAMLURIConstants.SUBJECT_CONFIRMATION_BEARER.get());
        confirmation.setSubjectConfirmationData(data);
        return confirmation;
    }

    private static XMLGregorianCalendar minutesFromNow(int minutes) throws Exception {
        GregorianCalendar calendar = new GregorianCalendar();
        calendar.add(Calendar.MINUTE, minutes);
        return DatatypeFactory.newInstance().newXMLGregorianCalendar(calendar);
    }

    private static String base64(String xml) {
        return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Injects the @Context-injected clientConnection and session fields that a real container would
     * populate; the postBinding entry path reads them (EventBuilder, SSL check, logging).
     */
    private void injectContextFields(SAMLEndpoint endpoint, KeycloakSession session) throws IllegalAccessException {
        for (Field field : endpoint.getClass().getDeclaredFields()) {
            if (field.getName().equals("clientConnection")) {
                field.setAccessible(true);
                field.set(endpoint, getMockClientConnection());
            } else if (field.getName().equals("session")) {
                field.setAccessible(true);
                field.set(endpoint, session);
            }
        }
    }

    /**
     * Config for the EncryptedAssertion wrapping tests. validateSignature is always on (the realistic
     * DigiD/eHerkenning setting). wantAssertionsSigned toggles the mitigating assertion-level gate.
     * trustCorrectKey chooses whether the trusted signing cert matches the key that signed the decoy.
     */
    private SAMLIdentityProviderConfig getMockConfigForEncryptedWrapping(boolean wantAssertionsSigned, boolean trustCorrectKey)
            throws OperatorCreationException, CertificateException {
        SAMLIdentityProviderConfig config = mock(SAMLIdentityProviderConfig.class);
        when(config.getAlias()).thenReturn("saml-extended");
        when(config.isValidateSignature()).thenReturn(true);
        when(config.isWantAssertionsSigned()).thenReturn(wantAssertionsSigned);
        when(config.getAllowedClockSkew()).thenReturn(15);
        when(config.isEnabled()).thenReturn(true);
        String signingCert = trustCorrectKey
                ? SAMLUtil.getCorrectPublicKeyCertificateAsBase64()
                : SAMLUtil.createSelfSignedCertificateAsBase64(freshUnrelatedKeyPair());
        when(config.getSigningCertificates()).thenReturn(new String[]{signingCert});
        return config;
    }

    private static KeyPair freshUnrelatedKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            return kpg.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e); // RSA is always available
        }
    }

    /**
     * Feeds a static SAML Response fixture straight into Binding.handleLoginResponse, skipping the
     * message-level signature check in handleSamlResponse so the assertion-level checks are what's tested.
     * The fixtures carry fixed (expired) timestamps, so ConditionsValidator is mocked to always pass.
     */
    private Response handleLoginResponse(String fixture, KeycloakSession session,
                                         UserAuthenticationIdentityProvider.AuthenticationCallback callback,
                                         EventBuilder event) throws Exception {
        return handleLoginResponse(fixture, session, callback, event, getMockDestinationValidator(), responseType -> { });
    }

    /**
     * As above, with a custom DestinationValidator and a hook to adjust the parsed ResponseType before it is
     * handled. Changing the object model leaves the signed DOM (and thus the signature checks) untouched.
     */
    private Response handleLoginResponse(String fixture, KeycloakSession session,
                                         UserAuthenticationIdentityProvider.AuthenticationCallback callback,
                                         EventBuilder event, DestinationValidator destinationValidator,
                                         Consumer<ResponseType> adjustResponse) throws Exception {
        byte[] xml;
        try (InputStream in = getClass().getClassLoader().getResourceAsStream(fixture)) {
            assertNotNull(in, "Missing fixture " + fixture);
            xml = in.readAllBytes();
        }
        SAMLDocumentHolder holder = SAMLRequestParser.parseResponseDocument(xml);
        assertNotNull(holder, "Could not parse fixture " + fixture);
        ResponseType responseType = (ResponseType) holder.getSamlObject();
        adjustResponse.accept(responseType);

        SAMLEndpoint endpoint = new SAMLEndpoint(session, mock(SAMLIdentityProvider.class),
                getMockConfigForLoginResponseFixtures(), callback, destinationValidator);
        // Normally set by Binding.execute(), which this direct call bypasses
        endpoint.event = event;

        try (MockedConstruction<ConditionsValidator> ignored = mockConstruction(ConditionsValidator.class,
                (validator, context) -> when(validator.isValid()).thenReturn(true))) {
            return endpoint.new PostBinding().handleLoginResponse(new String(xml, StandardCharsets.UTF_8), holder, responseType, "relayState", null);
        }
    }

    /**
     * Strictest assertion-signature setup, trusting the fixed key in src/test/resources/keys that signed the
     * static fixtures (see LoginResponseFixtureGenerator).
     */
    private SAMLIdentityProviderConfig getMockConfigForLoginResponseFixtures() throws OperatorCreationException, CertificateException {
        SAMLIdentityProviderConfig config = mock(SAMLIdentityProviderConfig.class);
        when(config.getAlias()).thenReturn("test-alias");
        when(config.isValidateSignature()).thenReturn(true);
        when(config.isWantAssertionsSigned()).thenReturn(true);
        when(config.getAllowedClockSkew()).thenReturn(15);
        when(config.isEnabled()).thenReturn(true);
        when(config.getSigningCertificates()).thenReturn(new String[]{SAMLUtil.createSelfSignedCertificateAsBase64(SAMLUtil.loadFixtureKeyPair())});
        return config;
    }

    /**
     * Config variant that enables signature validation and supplies the correct public key.
     * Used by the wrong-signature test, where the response is signed with a *different* key,
     * so we need real validation to fire and produce IDENTITY_PROVIDER_INVALID_SIGNATURE.
     */
    private SAMLIdentityProviderConfig getMockConfigWithSignatureValidation() throws OperatorCreationException, CertificateException {
        SAMLIdentityProviderConfig config = mock(SAMLIdentityProviderConfig.class);
        when(config.getAlias()).thenReturn("test-alias");
        when(config.isValidateSignature()).thenReturn(true);
        when(config.getAllowedClockSkew()).thenReturn(15);
        when(config.getSigningCertificates()).thenReturn(new String[]{SAMLUtil.getCorrectPublicKeyCertificateAsBase64()});
        return config;
    }

    /**
     * Stubs the broker callback so SAMLEndpoint can complete without a real Keycloak flow.
     * Returns a redirect from authenticated() - used with ArgumentCaptor in the happy-path
     * test to assert on the BrokeredIdentityContext that was handed to Keycloak.
     */
    private UserAuthenticationIdentityProvider.AuthenticationCallback getMockAuthenticationCallback() {
        AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);

        UserAuthenticationIdentityProvider.AuthenticationCallback callback = mock(UserAuthenticationIdentityProvider.AuthenticationCallback.class);
        when(callback.getAndVerifyAuthenticationSession(anyString())).thenReturn(authSession);
        Response redirectResponse = mock(Response.class);
        when(redirectResponse.getStatusInfo()).thenReturn(Response.Status.FOUND);
        when(callback.authenticated(any(BrokeredIdentityContext.class))).thenReturn(redirectResponse);
        return callback;
    }

    /**
     * String overload always passes - skips the ACS URL check (no real server URL in tests).
     * URI overload delegates to the real implementation so ConditionsValidator can still
     * perform its audience restriction check against the base URI from the session mock.
     */
    private DestinationValidator getMockDestinationValidator() {
        DestinationValidator validator = mock(DestinationValidator.class);
        when(validator.validate(anyString(), anyString())).thenReturn(true);
        // ConditionsValidator (called indirectly from SAMLEndpoint) uses the URI overload for audience checks
        when(validator.validate(any(URI.class), any(URI.class))).thenCallRealMethod();
        return validator;
    }

    /**
     * Provides a loopback address so SSL-required checks and remote-address logging don't
     * NPE. Injected both via the session context and directly into SAMLEndpoint via reflection
     * in the happy-path test (the only test that reaches the authenticated() code path).
     */
    private ClientConnection getMockClientConnection() {
        ClientConnection connection = mock(ClientConnection.class);
        when(connection.getRemoteAddr()).thenReturn("127.0.0.1");
        return connection;
    }

    /**
     * Minimal config with signature validation disabled (there's a different test for that: SamlSignatureValidationTest).
     * Used by tests that exercise parsing and session mapping but do not need to test cryptographic verification.
     */
    private SAMLIdentityProviderConfig getMockConfig() {
        SAMLIdentityProviderConfig config = mock(SAMLIdentityProviderConfig.class);
        when(config.getAlias()).thenReturn("test-alias");
        when(config.isValidateSignature()).thenReturn(false);
        when(config.getAllowedClockSkew()).thenReturn(15);
        when(config.isEnabled()).thenReturn(true);
        return config;
    }

    /**
     * Stubs resolveArtifact to return a pre-built valid response, bypassing the actual
     * SOAP call to the IdP's artifact resolution service. Happy-path test only.
     */
    private SAMLIdentityProvider getMockSamlIdentityProvider() throws MarshallingException, SignatureException, EncryptionException {
        SAMLIdentityProvider provider = mock(SAMLIdentityProvider.class);
        String artifactResponse = SAMLUtil.createArtifactResponseAsString();
        // If you want to test an artifactResponse from a file, comment the line above and replace it by the line below, (a Response might also work)
        // String artifactResponse = getFileFromResourceAsString("artifactResponse/<the-artifact-response-you-want>");
        when(provider.resolveArtifact(anyString(), anyString(), any(RealmModel.class)))
                .thenReturn(artifactResponse);
        return provider;
    }

    /**
     * Realm is the root context for most Keycloak calls. isEnabled() is checked at entry;
     * getSslRequired() drives whether Keycloak rewrites the redirect to HTTPS.
     * Kept in its own method because getMockKeycloakSession() needs it for the context stub.
     */
    private RealmModel getMockRealmModel() {
        SslRequired sslRequired = mock(SslRequired.class);
        when(sslRequired.isRequired(any(ClientConnection.class))).thenReturn(false);

        RealmModel realm = mock(RealmModel.class);
        when(realm.getName()).thenReturn("test-realm");
        when(realm.getSslRequired()).thenReturn(sslRequired);
        when(realm.isEnabled()).thenReturn(true);
        return realm;
    }

    /**
     * Assembles the full Keycloak session graph. Notable stubs:
     * - sessionFactory / innerSession: Keycloak spawns a child session for certain operations
     * - TracingProvider: SAMLEndpoint calls getCurrentSpan(), also on the error path
     * - LoginFormsProvider: used by failure tests to assert on the error message rendered;
     * returned via session.getProvider(LoginFormsProvider.class) so tests can verify it
     */
    private KeycloakSession getMockKeycloakSession() throws URISyntaxException {
        KeycloakUriInfo uriInfo = mock(KeycloakUriInfo.class);
        when(uriInfo.getBaseUri()).thenReturn(new URI("https://auth.testhost.lcl"));

        KeycloakContext context = mock(KeycloakContext.class);
        when(context.getUri()).thenReturn(uriInfo);

        KeyManager keyManager = mock(KeyManager.class);
        when(keyManager.getActiveRsaKey(any(RealmModel.class))).thenReturn(getActiveRsaKey());

        RealmModel realm = getMockRealmModel();
        ClientConnection connection = getMockClientConnection();
        when(context.getRealm()).thenReturn(realm);
        when(context.getConnection()).thenReturn(connection);

        KeycloakSessionFactory sessionFactory = mock(KeycloakSessionFactory.class);
        when(sessionFactory.getProviderFactoriesStream(any())).thenAnswer(inv -> Stream.empty());

        // Keycloak's runJobInTransaction calls sessionFactory.create() to open a fresh child session;
        // innerSession stubs that call so its transactionManager and realms() don't NPE.
        KeycloakSession innerSession = mock(KeycloakSession.class);
        KeycloakTransactionManager tm = mock(KeycloakTransactionManager.class);
        when(innerSession.getTransactionManager()).thenReturn(tm);
        RealmProvider realmProvider = mock(RealmProvider.class);
        when(innerSession.realms()).thenReturn(realmProvider);
        when(innerSession.getKeycloakSessionFactory()).thenReturn(sessionFactory);
        when(sessionFactory.create()).thenReturn(innerSession);

        TracingProvider tracingProvider = mock(TracingProvider.class);
        Span span = mock(Span.class);
        when(tracingProvider.getCurrentSpan()).thenReturn(span);

        LoginFormsProvider loginFormsProvider = mock(LoginFormsProvider.class);
        when(loginFormsProvider.setAuthenticationSession(any())).thenReturn(loginFormsProvider);
        when(loginFormsProvider.setError(anyString())).thenReturn(loginFormsProvider);
        when(loginFormsProvider.setError(anyString(), any(Object[].class))).thenReturn(loginFormsProvider);
        Response errorResponse = mock(Response.class);
        when(errorResponse.getStatusInfo()).thenReturn(Response.Status.BAD_REQUEST);
        when(loginFormsProvider.createErrorPage(any(Response.Status.class))).thenReturn(errorResponse);

        KeycloakSession session = mock(KeycloakSession.class);
        when(session.getContext()).thenReturn(context);
        when(session.keys()).thenReturn(keyManager);
        when(session.getKeycloakSessionFactory()).thenReturn(sessionFactory);
        when(session.getProvider(TracingProvider.class)).thenReturn(tracingProvider);
        when(session.getProvider(LoginFormsProvider.class)).thenReturn(loginFormsProvider);
        return session;
    }

    /**
     * Wraps the shared TEST_KEY_PAIR as Keycloak's ActiveRsaKey. The same key is used by
     * SAMLUtil to sign the test SAML responses, so end-to-end signature round-trips work.
     */
    private KeyManager.ActiveRsaKey getActiveRsaKey() {
        return new KeyManager.ActiveRsaKey("kid", SAMLUtil.TEST_KEY_PAIR.getPrivate(), SAMLUtil.TEST_KEY_PAIR.getPublic(), null);
    }
}
