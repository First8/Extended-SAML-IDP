package nl.first8.keycloak.samlendpoint;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingService;
import nl.first8.keycloak.dom.saml.v2.metadata.AttributeConsumingServiceType;
import org.keycloak.Config;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.resources.admin.AdminAuth;
import org.keycloak.services.resources.admin.fgap.AdminPermissions;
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
     * Requires the caller to be a master admin who may manage identity providers on the master
     * realm. The attribute metadata written below is shared by every realm and is consumed into
     * signed SP metadata, so only the master realm accepts writes, and only from such an admin.
     *
     * <ul>
     *   <li>Any realm other than master: 404, before the token is looked at.</li>
     *   <li>No valid bearer token (or its user session has ended): 401.</li>
     *   <li>Otherwise Keycloak's own admin permission evaluator decides, exactly as for the admin
     *       REST API: 403 without {@code manage-identity-providers} on master. The evaluator also
     *       resolves the roles of lightweight access tokens from the user session.</li>
     * </ul>
     */
    private void requireMasterAdmin() {
        KeycloakContext context = session.getContext();
        RealmModel realm = context.getRealm();
        if (!Config.getAdminRealm().equals(realm.getName())) {
            throw new NotFoundException();
        }
        AuthenticationManager.AuthResult auth = new AppAuthManager.BearerTokenAuthenticator(session)
                .setRealm(realm)
                .setConnection(context.getConnection())
                .setHeaders(context.getRequestHeaders())
                .authenticate();
        if (auth == null || auth.getToken() == null) {
            throw new NotAuthorizedException("Bearer");
        }
        AdminAuth adminAuth = new AdminAuth(realm, auth.getToken(), auth.getUser(), auth.getClient());
        AdminPermissions.evaluator(session, realm, adminAuth).realm().requireManageIdentityProviders();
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
        requireMasterAdmin();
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

