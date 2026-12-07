# Extended SAML IdP

A Keycloak extension that adds an extended SAML identity provider and an admin frontend for configuring it.

## Realms and administrators

**Master realm**:
The administrative realm of the Keycloak server, whose administrators govern every realm on the server.
_Avoid_: admin realm, root realm

**Tenant realm**:
Any realm on the server other than the master realm.
_Avoid_: connected realm, sub-realm, customer realm

**Master admin**:
A user of the master realm who holds administrative roles, either over the whole server or over specific tenant realms.
_Avoid_: full admin, super admin, realm admin

**Tenant realm admin**:
A user of a tenant realm who holds administrative roles over that tenant realm only.
_Avoid_: realm admin, realm-management admin, local admin

**Login session**:
A master admin's sign-in to the admin frontend. It lasts until they log out or it expires, and requests made within it must never fail for authentication reasons.
_Avoid_: session, token

## SAML metadata

**Attribute metadata**:
The attribute consuming services this server publishes in its signed SAML service provider metadata; currently one set shared by every realm and every identity provider.
_Avoid_: attribute services, attributes, page data
