package nl.first8.keycloak.saml.encryption;

import org.junit.jupiter.api.Test;

import javax.xml.stream.XMLEventReader;
import javax.xml.stream.XMLStreamException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * XXE hardening for SamlDecrypter.
 *
 * <p>{@code getXmlEventReader} parses XML that has just been decrypted from an incoming SAML
 * message (encrypted attributes, encrypted NameIDs). It built the {@code XMLInputFactory} with
 * defaults, leaving DTD processing and external-entity resolution enabled - an XXE / entity-expansion
 * surface over attacker-influenced content. The secure contract is that decrypted XML carrying a
 * DOCTYPE/DTD is rejected outright.
 *
 * <p>This test feeds the parser a document with a DTD and an internal entity. On the vulnerable
 * factory the DTD is processed and the document parses without error; once DTDs are disabled the
 * parser rejects it with an {@link XMLStreamException}.
 */
class SamlDecrypterXxeTest {

    // A DTD with an internal entity: parses cleanly while DTDs are enabled, and is the same door an
    // external-entity (XXE) payload would come through. Disabling DTDs closes all of it.
    private static final byte[] DTD_PAYLOAD = (
            "<?xml version=\"1.0\"?>"
            + "<!DOCTYPE NameID [ <!ENTITY probe \"resolved\"> ]>"
            + "<NameID xmlns=\"urn:oasis:names:tc:SAML:2.0:assertion\">&probe;</NameID>"
    ).getBytes(StandardCharsets.UTF_8);

    @Test
    void decryptedXmlWithDtdIsRejected() {
        assertThrows(XMLStreamException.class, () -> {
            XMLEventReader reader = SamlDecrypter.getXmlEventReader(DTD_PAYLOAD);
            while (reader.hasNext()) {
                reader.nextEvent();
            }
        }, "Decrypted XML containing a DTD/DOCTYPE must be rejected (DTDs disabled)");
    }
}
