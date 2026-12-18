// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package rustegon

import (
	"testing"

	pb "github.com/pegostar/rustegon/drivers/go/internal/pb/rustegon/v1"
)

// TC-CON-004 (FR-CON-003, consistency.md §4, PD-769): the levels and aliases of the connection
// string and their mapping.
func TestTcCon004LevelsAndAliases(t *testing.T) {
	cases := []struct {
		text    string
		level   pb.ReadConsistencyLevel
		concern WriteConcern
	}{
		{"session", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_SESSION, ServerDefaultConcern},
		{"SNAPSHOT", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_SNAPSHOT, ServerDefaultConcern},
		{"ONE", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_FOLLOWER, ServerDefaultConcern},
		{"local_one", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_FOLLOWER, ServerDefaultConcern},
		{"QUORUM", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_LINEARIZABLE, ServerDefaultConcern},
		{"local_quorum", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_LINEARIZABLE, ServerDefaultConcern},
		{"EACH_QUORUM", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_LINEARIZABLE, All},
		{"all", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_LINEARIZABLE, All},
		{"serial", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_LINEARIZABLE, ServerDefaultConcern},
		{"LOCAL_SERIAL", pb.ReadConsistencyLevel_READ_CONSISTENCY_LEVEL_LINEARIZABLE, ServerDefaultConcern},
	}
	for _, c := range cases {
		s, err := ParseConnectionString("rustegon://h/?readConsistency=" + c.text)
		if err != nil {
			t.Fatalf("%s: %v", c.text, err)
		}
		if got := levelOf(s.ReadConsistency); got != c.level {
			t.Errorf("%s: level %v, want %v", c.text, got, c.level)
		}
		if got := s.ReadConsistency.aliasConcern(); got != c.concern {
			t.Errorf("%s: concern %v, want %v", c.text, got, c.concern)
		}
	}
}

// PD-768: the session keeps the largest causality token, not the last one received.
func TestTcCon003SessionKeepsTheLargestToken(t *testing.T) {
	checks := []struct {
		token, current string
		want           bool
	}{
		{"1.5.0", "", true}, {"1.5.1", "1.5.0", true}, {"1.10.0", "1.9.7", true},
		{"1.5.0", "1.5.1", false}, {"1.5.0", "1.5.0", false},
		{"garbage", "1.5.0", false}, {"1.5.0", "garbage", true},
	}
	for _, c := range checks {
		if got := newerToken(c.token, c.current); got != c.want {
			t.Errorf("newerToken(%q, %q) = %v", c.token, c.current, got)
		}
	}
}
