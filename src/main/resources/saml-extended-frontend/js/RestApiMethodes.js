/**
 * Raised by authFetch once the admin's Login session has ended: the access token could not be
 * refreshed, or the server rejected the request with 401. The admin has already been alerted, so
 * callers must not show an error message of their own for it.
 */
class LoginSessionEndedError extends Error {
    constructor() {
        super('Login session ended');
        this.name = 'LoginSessionEndedError';
    }
}
window.LoginSessionEndedError = LoginSessionEndedError;

function isLoginSessionEnded(error) {
    return error instanceof LoginSessionEndedError;
}
window.isLoginSessionEnded = isLoginSessionEnded;

let loginSessionEndedAlerted = false;

function loginSessionEnded() {
    // Several requests can fail together (e.g. Save fires two); alert only once per page.
    if (!loginSessionEndedAlerted) {
        loginSessionEndedAlerted = true;
        alert('Your login session has ended. Copy any unsaved changes, then reload the page to log in again.');
    }
    return new LoginSessionEndedError();
}

/**
 * fetch() for the admin API: renews the access token when needed and sends the current one, so
 * requests only fail for authentication reasons once the Login session itself has ended.
 */
async function authFetch(url, options = {}) {
    try {
        // No argument: keycloak-js refreshes when the token expires within its default of 5 seconds.
        await keycloak.updateToken();
    } catch (error) {
        throw loginSessionEnded();
    }
    const response = await fetch(url, {
        ...options,
        headers: {
            ...(options.headers || {}),
            'Authorization': `Bearer ${keycloak.token}`,
        },
    });
    if (response.status === 401) {
        throw loginSessionEnded();
    }
    return response;
}
window.authFetch = authFetch;

function getAllPlugins(selectedRealm) {
    if (selectedRealm) {
        authFetch(`${ServerUrl}/admin/realms/${selectedRealm}/identity-provider/instances`, {
            method: 'GET',
        })
            .then(async response => {
                if (response.ok) {
                    var plugins = await response.json();
                    updatePluginList(plugins);
                } else {
                    console.error('Failed to fetch plugins:', response.status, response.statusText);
                }
            })
            .catch(error => {
                if (!isLoginSessionEnded(error)) {
                    console.error('Error during the process:', error);
                }
            });
    }
}
window.getAllPlugins = getAllPlugins;

function clearPluginList() {
    const pluginListContainer = document.getElementById('resultsContainer');
    while (pluginListContainer.firstChild) {
        pluginListContainer.removeChild(pluginListContainer.firstChild);
    }
}
window.clearPluginList = clearPluginList;

// Function to get the selected realm from sessionStorage

function handleAttributeServices() {
    attributeServicesArray = [];
    var forms = document.querySelectorAll('.attribute-consuming-service');
    forms.forEach(function(form) {
        addAttributeService(form);
    });

    authFetch('/realms/master/samlconfig/pages/data', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(attributeServicesArray)
    })
        .then(response => response.json())
        .then(data => {
            localStorage.setItem('attributeServicesArray', JSON.stringify(attributeServicesArray));
        })
        .catch(error => {
            if (!isLoginSessionEnded(error)) {
                console.error('Error:', error);
            }
        });
}
window.handleAttributeServices=handleAttributeServices;

function getAllRealms() {
    authFetch(`${ServerUrl}/admin/realms`, {
        method: 'GET',
    })
        .then(response => response.json())
        .then(async responseJSON => {
            try {
                const realms = responseJSON;
                const select_realms = document.getElementById('Realms');
                while (select_realms.firstChild) {
                    select_realms.removeChild(select_realms.firstChild);
                }
                const emptyOption = document.createElement('option');
                emptyOption.value = '';  // Set the value to an empty string
                emptyOption.text = '';   // Set the text to an empty string
                select_realms.add(emptyOption);

                realms.forEach((realm, index) => {
                    const optionElement = document.createElement('option');
                    optionElement.value = realm.realm;
                    optionElement.text = realm.realm;
                    select_realms.add(optionElement);
                });

                select_realms.addEventListener('change', function () {
                    var selectedRealm = select_realms.value;
                    clearPluginList()
                    localStorage.setItem('selectedRealm', selectedRealm);
                    getAllPlugins(selectedRealm);


                });
                updateSelectedRealm();
            } catch (error) {
                console.error('Error during the process:', error);
            }
        })
        .catch(error => {
            if (!isLoginSessionEnded(error)) {
                console.error('Error during the process:', error);
            }
        });
}
window.getAllRealms = getAllRealms;
function updateSelectedRealm() {
    var selectedrealm = localStorage.getItem('selectedRealm');
    var select_realms = document.getElementById('Realms');

    if (select_realms && selectedrealm) {
        select_realms.value = selectedrealm;
        select_realms.dispatchEvent(new Event('change'));
    } else {
        console.error("selectedrealm undefined");
    }
}

updateSelectedRealm()
function updatePluginList(plugins) {
    // Get the container where the results will be displayed
    var resultsContainer = document.getElementById('resultsContainer');

    if (resultsContainer) {
        // Create a table element
        var table = document.createElement('table');

        // Add the table header
        var headerRow = document.createElement('tr');
        var headerNameCell = document.createElement('th');
        headerNameCell.textContent = 'Name';
        var headerProviderCell = document.createElement('th');
        headerProviderCell.textContent = 'Provider details';
        var headerButtonCell = document.createElement('th');
        headerButtonCell.textContent = 'Actions';
        headerRow.appendChild(headerNameCell);
        headerRow.appendChild(headerProviderCell);
        headerRow.appendChild(headerButtonCell);
        table.appendChild(headerRow);

        // Add rows to the table
        plugins.forEach(plugin => {
            if (plugin.providerId == 'saml-extended') {
                var row = document.createElement('tr');

                // Create a link
                var link = document.createElement('a');
                link.href = `${editprovider}`;
                if (plugin.displayName) {
                    link.textContent = plugin.displayName;
                }
                else { link.textContent = plugin.alias; }



                // Add click event to the link
                link.addEventListener('click', async function (event) {
                    event.preventDefault();

                    try {
                        await getPluginDetails(plugin.alias);
                        await new Promise(resolve => setTimeout(resolve, 0));

                        window.location.href = `${editprovider}`;
                        localStorage.setItem('pluginalias', plugin.alias);
                    } catch (error) {
                        if (!isLoginSessionEnded(error)) {
                            console.error('Error:', error);
                        }
                    }
                });


                // Add the link to the row
                var nameCell = document.createElement('td');
                nameCell.appendChild(link);
                row.appendChild(nameCell);

                // Add other information to the row
                var providerCell = document.createElement('td');
                providerCell.textContent = 'Saml-extended';
                row.appendChild(providerCell);

                // Add button without image
                var buttonCell = document.createElement('td');
                var button = document.createElement('button');
                button.classList.add('btn');
                button.textContent = 'Delete';
                button.addEventListener('click', function () {
                    if (confirm('Are you sure you want to delete this item?')) {
                        // If confirmation is accepted, execute the deletion
                        handleDeleteButtonClick(plugin.alias);
                    }
                });
                buttonCell.appendChild(button);
                row.appendChild(buttonCell);

                // Add the row to the table
                table.appendChild(row);
            }
        });

        // Add the table to the results container
        resultsContainer.appendChild(table);
    } else {
        console.error("resultsContainer not exists");
    }
}
window.updatePluginList = updatePluginList;
function handleDeleteButtonClick(plugin_alias) {
    var selectedrealm = localStorage.getItem('selectedRealm');
    var deleteEndpoint = `${ServerUrl}/admin/realms/${selectedrealm}/identity-provider/instances/${plugin_alias}`;
    authFetch(deleteEndpoint, {
        method: 'DELETE',
        headers: {
            'Content-Type': 'application/json',
        },
    })
        .then(response => {
            if (!response.ok) {
                throw new Error('Failed to delete plugin');

            }
            var resultsContainer = document.getElementById('resultsContainer');
            resultsContainer.innerHTML = '';

            getAllPlugins(selectedrealm);
            alert(` ${plugin_alias} deleted successfully`)
        })
        .catch(error => {
            if (isLoginSessionEnded(error)) {
                return;
            }
            console.error('Error deleting plugin:', error.message);
            alert('Failed to delete plugin. Please try again.');
        });
}
window.updatePluginList = updatePluginList;


/**
 * Stores the provider's details in localStorage. Rejects when they could not be fetched, so the
 * caller does not navigate to the edit page with stale data.
 */
async function getPluginDetails(alias) {
    var selectedrealm = localStorage.getItem('selectedRealm');
    const response = await authFetch(`${ServerUrl}/admin/realms/${selectedrealm}/identity-provider/instances/${alias}`, {
        method: 'GET',
    });
    if (!response.ok) {
        console.error('Failed to fetch plugin details:', response.status, response.statusText);
        throw new Error(`Failed to fetch plugin details: ${response.status}`);
    }
    var pluginData = await response.json();
    localStorage.setItem('pluginData', JSON.stringify(pluginData));
}
