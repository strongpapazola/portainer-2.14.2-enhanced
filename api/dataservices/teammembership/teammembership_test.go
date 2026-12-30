package teammembership_test

import (
	"testing"

	portainer "github.com/portainer/portainer/api"
	"github.com/portainer/portainer/api/datastore"
	"github.com/stretchr/testify/require"
)

func TestDeleteTeamMembershipByIDsRemovesMatchingMemberships(t *testing.T) {
	_, store, teardown := datastore.MustNewTestStore(true, false)
	defer teardown()

	memberships := []*portainer.TeamMembership{
		{UserID: 1, TeamID: 1, Role: portainer.TeamMember, OAuthOrigin: &portainer.OAuthMembershipOrigin{UserID: 1, TeamID: 1}},
		{UserID: 1, TeamID: 2, Role: portainer.TeamLeader},
		{UserID: 2, TeamID: 1, Role: portainer.TeamMember},
		{UserID: 2, TeamID: 2, Role: portainer.TeamLeader},
		{UserID: 3, TeamID: 1, Role: portainer.TeamMember, OAuthOrigin: &portainer.OAuthMembershipOrigin{UserID: 3, TeamID: 1}},
	}
	for _, membership := range memberships {
		require.NoError(t, store.TeamMembership().Create(membership))
	}

	require.NoError(t, store.TeamMembership().DeleteTeamMembershipByUserID(1))
	remaining, err := store.TeamMembership().TeamMemberships()
	require.NoError(t, err)
	require.ElementsMatch(t, []portainer.TeamMembership{*memberships[2], *memberships[3], *memberships[4]}, remaining)

	require.NoError(t, store.TeamMembership().DeleteTeamMembershipByTeamID(1))
	remaining, err = store.TeamMembership().TeamMemberships()
	require.NoError(t, err)
	require.Equal(t, []portainer.TeamMembership{*memberships[3]}, remaining)
}
