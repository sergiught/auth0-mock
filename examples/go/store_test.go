package example

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"testing"

	"github.com/auth0/go-auth0/v3/management"
	client "github.com/auth0/go-auth0/v3/management/client"
	"github.com/auth0/go-auth0/v3/management/core"
	"github.com/auth0/go-auth0/v3/management/option"
)

// TestSDKStoreRoundTrip drives users, roles and organizations through the SDK against a
// mock started with MGMT_STORE=true. It registers no stubs.
func TestSDKStoreRoundTrip(t *testing.T) {
	storeURL := os.Getenv("AUTH0_MOCK_STORE_URL")
	if storeURL == "" {
		t.Skip("AUTH0_MOCK_STORE_URL is not set; start a mock with MGMT_STORE=true to run this test")
	}
	mock, err := url.Parse(storeURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mgmt, err := client.New(mock.Host, option.WithClientCredentials(ctx, "demo", "x"))
	if err != nil {
		t.Fatal(err)
	}

	email := "store-roundtrip@example.com"
	user, err := mgmt.Users.Create(ctx, &management.CreateUserRequestContent{
		Connection: "Username-Password-Authentication",
		Email:      &email,
		Password:   ptr("S3cret-passw0rd!"),
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	userID := *user.UserID

	role, err := mgmt.Roles.Create(ctx, &management.CreateRoleRequestContent{
		Name:        "store-roundtrip-role",
		Description: ptr("before"),
	})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	roleID := *role.ID

	org, err := mgmt.Organizations.Create(ctx, &management.CreateOrganizationRequestContent{
		Name: "store-roundtrip-org",
	})
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	orgID := *org.ID

	if err := mgmt.Users.Roles.Assign(ctx, userID, &management.AssignUserRolesRequestContent{Roles: []string{roleID}}); err != nil {
		t.Fatalf("assign role: %v", err)
	}
	if err := mgmt.Organizations.Members.Create(ctx, orgID, &management.CreateOrganizationMemberRequestContent{Members: []string{userID}}); err != nil {
		t.Fatalf("add member: %v", err)
	}

	got, err := mgmt.Users.Get(ctx, userID, nil)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if got.Email == nil || *got.Email != email {
		t.Fatalf("user email = %v, want %q", got.Email, email)
	}
	gotRole, err := mgmt.Roles.Get(ctx, roleID)
	if err != nil {
		t.Fatalf("get role: %v", err)
	}
	if gotRole.Name == nil || *gotRole.Name != "store-roundtrip-role" {
		t.Fatalf("role name = %v", gotRole.Name)
	}
	gotOrg, err := mgmt.Organizations.Get(ctx, orgID)
	if err != nil {
		t.Fatalf("get organization: %v", err)
	}
	if gotOrg.Name == nil || *gotOrg.Name != "store-roundtrip-org" {
		t.Fatalf("organization name = %v", gotOrg.Name)
	}

	userRoles, err := mgmt.Users.Roles.List(ctx, userID, nil)
	if err != nil {
		t.Fatalf("list user roles: %v", err)
	}
	if len(userRoles.Results) != 1 || *userRoles.Results[0].ID != roleID {
		t.Fatalf("user roles = %+v, want just %s", userRoles.Results, roleID)
	}
	members, err := mgmt.Organizations.Members.List(ctx, orgID, &management.ListOrganizationMembersRequestParameters{})
	if err != nil {
		t.Fatalf("list members: %v", err)
	}
	if len(members.Results) != 1 || *members.Results[0].UserID != userID {
		t.Fatalf("members = %+v, want just %s", members.Results, userID)
	}
	users, err := mgmt.Users.List(ctx, nil)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	if !hasUser(users.Results, userID) {
		t.Fatalf("list users did not include %s", userID)
	}
	roles, err := mgmt.Roles.List(ctx, nil)
	if err != nil {
		t.Fatalf("list roles: %v", err)
	}
	if !hasRole(roles.Results, roleID) {
		t.Fatalf("list roles did not include %s", roleID)
	}

	if _, err := mgmt.Users.Update(ctx, userID, &management.UpdateUserRequestContent{
		UserMetadata: &management.UserMetadata{"plan": "gold"},
	}); err != nil {
		t.Fatalf("update user: %v", err)
	}
	if _, err := mgmt.Roles.Update(ctx, roleID, &management.UpdateRoleRequestContent{Description: ptr("after")}); err != nil {
		t.Fatalf("update role: %v", err)
	}
	got, err = mgmt.Users.Get(ctx, userID, nil)
	if err != nil {
		t.Fatalf("get user after update: %v", err)
	}
	if got.UserMetadata == nil || (*got.UserMetadata)["plan"] != "gold" {
		t.Fatalf("user_metadata = %v, want plan=gold", got.UserMetadata)
	}
	gotRole, err = mgmt.Roles.Get(ctx, roleID)
	if err != nil {
		t.Fatalf("get role after update: %v", err)
	}
	if gotRole.Description == nil || *gotRole.Description != "after" {
		t.Fatalf("role description = %v, want after", gotRole.Description)
	}

	if err := mgmt.Users.Delete(ctx, userID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if err := mgmt.Roles.Delete(ctx, roleID); err != nil {
		t.Fatalf("delete role: %v", err)
	}
	if err := mgmt.Organizations.Delete(ctx, orgID); err != nil {
		t.Fatalf("delete organization: %v", err)
	}

	_, err = mgmt.Users.Get(ctx, userID, nil)
	assertNotFound(t, "user", err)
	_, err = mgmt.Roles.Get(ctx, roleID)
	assertNotFound(t, "role", err)
	_, err = mgmt.Organizations.Get(ctx, orgID)
	assertNotFound(t, "organization", err)
}

func ptr[T any](v T) *T { return &v }

func assertNotFound(t *testing.T, what string, err error) {
	t.Helper()
	var apiErr *core.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("get deleted %s: err = %v, want a 404", what, err)
	}
}

func hasUser(list []*management.UserResponseSchema, id string) bool {
	for _, u := range list {
		if u.UserID != nil && *u.UserID == id {
			return true
		}
	}
	return false
}

func hasRole(list []*management.Role, id string) bool {
	for _, r := range list {
		if r.ID != nil && *r.ID == id {
			return true
		}
	}
	return false
}
