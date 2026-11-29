# Applies the main Management API types and their relations to a mock started
# with MGMT_STORE=true. run.sh applies this, then plans: any drift fails.
# The provider reads AUTH0_DOMAIN, AUTH0_CLIENT_ID and AUTH0_CLIENT_SECRET.
terraform {
  required_providers {
    auth0 = {
      source  = "auth0/auth0"
      version = "1.62.0"
    }
  }
}

provider "auth0" {}

resource "auth0_resource_server" "api" {
  name       = "Mock API"
  identifier = "https://api.mock.example"
}

resource "auth0_resource_server_scopes" "api" {
  resource_server_identifier = auth0_resource_server.api.identifier

  scopes {
    name        = "read:items"
    description = "Read items"
  }
  scopes {
    name        = "write:items"
    description = "Write items"
  }
}

resource "auth0_client" "app" {
  name     = "Mock App"
  app_type = "non_interactive"
}

resource "auth0_client_grant" "app" {
  client_id = auth0_client.app.client_id
  audience  = auth0_resource_server.api.identifier
  scopes    = ["read:items"]

  depends_on = [auth0_resource_server_scopes.api]
}

resource "auth0_connection" "db" {
  name     = "mock-db"
  strategy = "auth0"
}

resource "auth0_role" "editor" {
  name        = "editor"
  description = "Can edit items"
}

resource "auth0_role_permissions" "editor" {
  role_id = auth0_role.editor.id

  permissions {
    resource_server_identifier = auth0_resource_server.api.identifier
    name                       = "read:items"
  }

  depends_on = [auth0_resource_server_scopes.api]
}

resource "auth0_user" "jane" {
  connection_name = auth0_connection.db.name
  email           = "jane@example.com"
  password        = "Passw0rd!-mock-1"
}

resource "auth0_user_roles" "jane" {
  user_id = auth0_user.jane.id
  roles   = [auth0_role.editor.id]
}

resource "auth0_organization" "acme" {
  name         = "acme"
  display_name = "Acme"
}

resource "auth0_organization_connection" "acme_db" {
  organization_id = auth0_organization.acme.id
  connection_id   = auth0_connection.db.id
}

resource "auth0_organization_member" "jane" {
  organization_id = auth0_organization.acme.id
  user_id         = auth0_user.jane.id

  depends_on = [auth0_organization_connection.acme_db]
}
