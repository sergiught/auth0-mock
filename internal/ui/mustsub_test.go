package ui

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMustSubPanicsOnInvalidDir(t *testing.T) {
	assert.Panics(t, func() { mustSub(staticFS, "../x") })
	assert.NotPanics(t, func() { mustSub(staticFS, "static") })
}
