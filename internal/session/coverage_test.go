package session

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckDevice_ApprovedStaysUntilPolled(t *testing.T) {
	s := NewStore()
	now := time.Now()

	_, res := s.CheckDevice("nope", "app", now)
	assert.Equal(t, PollUnknown, res)

	d := startDev(s, now)
	_, res = s.CheckDevice(d.DeviceCode, "other", now)
	assert.Equal(t, PollUnknown, res)
	_, res = s.CheckDevice(d.DeviceCode, "app", now)
	assert.Equal(t, PollPending, res)

	require.True(t, s.ApproveDevice(d.DeviceCode, "auth0|u", now, 0))
	for range 2 {
		got, res := s.CheckDevice(d.DeviceCode, "app", now)
		assert.Equal(t, PollApproved, res)
		assert.Equal(t, "auth0|u", got.Subject)
	}
	_, res = s.PollDevice(d.DeviceCode, "app", now)
	assert.Equal(t, PollApproved, res)
	_, res = s.CheckDevice(d.DeviceCode, "app", now)
	assert.Equal(t, PollUnknown, res)
}

func TestCheckDevice_DeniedStaysAndExpiredIsDeleted(t *testing.T) {
	s := NewStore()
	now := time.Now()

	d := startDev(s, now)
	require.True(t, s.DenyDevice(d.DeviceCode))
	_, res := s.CheckDevice(d.DeviceCode, "app", now)
	assert.Equal(t, PollDenied, res)

	d = startDev(s, now)
	_, res = s.CheckDevice(d.DeviceCode, "app", d.Expires)
	assert.Equal(t, PollExpired, res)
	_, res = s.CheckDevice(d.DeviceCode, "app", d.Expires)
	assert.Equal(t, PollUnknown, res)
}

func TestCheckRefresh_LeavesValidTokenUnused(t *testing.T) {
	s := NewStore()
	s.RememberRefresh("t1", Grant{Subject: "alice", ClientID: "demo"})

	_, res := s.CheckRefresh("nope", "demo")
	assert.Equal(t, RedeemUnknown, res)
	_, res = s.CheckRefresh("t1", "other")
	assert.Equal(t, RedeemClientMismatch, res)

	for range 2 {
		got, res := s.CheckRefresh("t1", "demo")
		assert.Equal(t, RedeemOK, res)
		assert.Equal(t, "alice", got.Subject)
	}
	_, res = s.RedeemRefresh("t1", "demo")
	assert.Equal(t, RedeemOK, res)
}

func TestCheckRefresh_ReusedTokenRevokesChain(t *testing.T) {
	s := NewStore()
	g := Grant{Subject: "alice", ClientID: "demo"}
	s.RememberRefresh("t1", g)
	s.RotateRefresh("t1", "t2", g)
	_, res := s.RedeemRefresh("t1", "demo")
	require.Equal(t, RedeemOK, res)

	_, res = s.CheckRefresh("t1", "demo")
	assert.Equal(t, RedeemReused, res)
	_, res = s.CheckRefresh("t2", "demo")
	assert.Equal(t, RedeemUnknown, res)
}
