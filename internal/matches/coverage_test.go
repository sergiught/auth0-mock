package matches_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/matches"
)

func TestPrepare_ErrorIsRegistrationErrorWithMessage(t *testing.T) {
	_, err := matches.Prepare(newValidator(t), matches.Registration{})
	require.Error(t, err)
	assert.EqualError(t, err, "method and path are required")

	var re *matches.RegistrationError
	require.True(t, errors.As(err, &re))
	assert.Equal(t, "invalid_body", re.Code)
}
