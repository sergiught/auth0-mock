package authapi

// acrMultiFactor is the acr of a login that passed MFA.
const acrMultiFactor = "http://schemas.openid.net/pape/policies/2007/06/multi-factor"

// addMFAClaims adds to the id_token claims that the login passed MFA.
func addMFAClaims(claims map[string]any) {
	claims["amr"] = []string{"mfa"}
	claims["acr"] = acrMultiFactor
}
