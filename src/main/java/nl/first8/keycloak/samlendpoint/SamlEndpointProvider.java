package nl.first8.keycloak.samlendpoint;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingService;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingServiceType;
import org.keycloak.models.AdminRoles;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.resource.RealmResourceProvider;
import java.io.*;
import java.util.List;
import java.util.logging.Logger;
import java.util.regex.Pattern;



public class SamlEndpointProvider implements RealmResourceProvider {
    private static final Logger logger = Logger.getLogger(SamlEndpointProvider.class.getName());

    // Resource names come straight from the URL path. Restrict them to a safe character set so an
    // unknown name can never be reflected as markup and can never escape the bundled resource folder.
    private static final Pattern SAFE_RESOURCE_NAME = Pattern.compile("[A-Za-z0-9_.-]+");

    private final KeycloakSession session;

    public SamlEndpointProvider(KeycloakSession keycloakSession) {
        this.session = keycloakSession;
    }

    /**
     * Requires the caller to present a valid bearer token for a realm administrator who may manage
     * identity providers. The attribute metadata written below is consumed into signed SP metadata,
     * so it must not be settable anonymously (nor by an arbitrary logged-in end user).
     */
    private void requireRealmManagementAdmin() {
        KeycloakContext context = session.getContext();
        AuthenticationManager.AuthResult auth = new AppAuthManager.BearerTokenAuthenticator(session)
                .setRealm(context.getRealm())
                .setConnection(context.getConnection())
                .setHeaders(context.getRequestHeaders())
                .authenticate();
        if (auth == null || auth.getToken() == null) {
            throw new NotAuthorizedException("Bearer");
        }
        AccessToken.Access realmManagement = auth.getToken().getResourceAccess("realm-management");
        boolean canManageIdp = realmManagement != null
                && (realmManagement.isUserInRole(AdminRoles.MANAGE_IDENTITY_PROVIDERS)
                || realmManagement.isUserInRole(AdminRoles.REALM_ADMIN));
        if (!canManageIdp) {
            throw new ForbiddenException();
        }
    }

    /**
     * Rejects any resource name that is not a plain, single-segment file name. Invalid or unknown
     * names produce a 404 that never echoes the supplied value, closing the reflected-XSS vector in
     * the content endpoints below.
     */
    private static void requireSafeResourceName(String name) {
        if (name == null || name.contains("..") || !SAFE_RESOURCE_NAME.matcher(name).matches()) {
            throw new NotFoundException();
        }
    }

    @Override
    public Object getResource() {
        return this;
    }

    @GET
    @Path("/pages/{pageName}")
    @Produces("text/html; charset=utf-8")
    public String getPageContent(@PathParam("pageName") String pageName) throws IOException {
        requireSafeResourceName(pageName);
        String filePath = "saml-extended-frontend/pages/" + pageName + ".html";
        try (InputStream inputStream = getClass().getClassLoader().getResourceAsStream(filePath)) {
            if (inputStream == null) {
                throw new NotFoundException();
            }

            BufferedReader reader = new BufferedReader(new InputStreamReader(inputStream));
            StringBuilder contentBuilder = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                contentBuilder.append(line).append("\n");
            }
            reader.close();

            return contentBuilder.toString();
        }

    }
    @POST
    @Path("/pages/data")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    public List<AttributeConsumingService> setAttributes(List<AttributeConsumingService> attributeServices) {
        requireRealmManagementAdmin();
        AttributeConsumingServiceType.setAttributeConsumingServices(attributeServices);
        return attributeServices;
    }


    @GET
    @Path("images/{imageName}")
    @Produces("images/*")
    public Response getImage(@PathParam("imageName") String imageName) throws IOException {
        requireSafeResourceName(imageName);
        String filePath = "saml-extended-frontend/images/" + imageName;

        try (InputStream inputStream = getClass().getClassLoader().getResourceAsStream(filePath)) {
            if (inputStream != null) {
                ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
                byte[] buffer = new byte[1024];
                int bytesRead;
                while ((bytesRead = inputStream.read(buffer)) != -1) {
                    outputStream.write(buffer, 0, bytesRead);
                }
                byte[] imageData = outputStream.toByteArray();

                return Response.ok(imageData).build();
            } else {
                return Response.status(Response.Status.NOT_FOUND).build();
            }
        }
    }
    @GET
    @Path("/js/{fileName}")
    @Produces("application/javascript; charset=utf-8")

    public String getJSContent(@PathParam("fileName") String fileName) throws IOException {
        requireSafeResourceName(fileName);
        String filePath = "saml-extended-frontend/js/" + fileName + ".js";

        try (InputStream inputStream = getClass().getClassLoader().getResourceAsStream(filePath)) {
            if (inputStream == null) {
                throw new NotFoundException();
            }

            BufferedReader reader = new BufferedReader(new InputStreamReader(inputStream));
            StringBuilder contentBuilder = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                contentBuilder.append(line).append("\n");
            }
            reader.close();

            return contentBuilder.toString();
        }

    }



    @Override
    public void close() {
    }

}

