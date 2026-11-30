/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package census

import (
	"context"
	"errors"
	"testing"

	"github.com/bbmumford/nexus"
	"github.com/bbmumford/warrant/partitionid"
)

// grammarProvisioner is a Provisioner whose graph mints every id as id, over an in-memory graph,
// with assign as its first-sign-in policy.
func grammarProvisioner(t *testing.T, id string, assign PartitionAssigner) (*Provisioner, nexus.GraphStore) {
	t.Helper()
	g := nexus.NewMemStore()
	gs, err := NewGraphService(GraphConfig{Graph: g, Log: NewMemTransferLog(), NewID: func() string { return id }})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewProvisioner(ProvisionerConfig{
		Graph: gs, Assign: assign, Rules: []nexus.Rule{OutTargets("member")},
		MembershipEdge: "member", MembershipAttrs: testMembershipAttrs,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, g
}

// refusedIDs are ids the partition-id grammar refuses that a generator or an assigner could
// produce: a capital, a dot, a space, a slash and an empty-looking id.
var refusedIDs = []string{"Acme", "acme.com", "acme 1", "a/b", " "}

// MintPartition and FoundNamed refuse a minted id the partition-id grammar refuses, before any
// entity is written, whatever the graph's id generator produced.
func TestAMintedPartitionIDTheGrammarRefusesIsNeverWritten(t *testing.T) {
	ctx := context.Background()
	deny := func(context.Context, ProviderIdentity, string) (string, error) {
		return "", errors.New("no assignment")
	}
	for _, id := range refusedIDs {
		p, g := grammarProvisioner(t, id, deny)
		if got, err := p.MintPartition(ctx, ""); err == nil || !errors.Is(err, partitionid.ErrInvalid) {
			t.Errorf("MintPartition with id %q = %q, %v; want a refusal unwrapping to partitionid.ErrInvalid", id, got, err)
		}
		if e, _ := g.GetEntity(ctx, id); e != nil {
			t.Errorf("MintPartition with id %q wrote %+v", id, e)
		}
		sub, part, err := p.FoundNamed(ctx, ProviderIdentity{Provider: "google", ProviderUserID: "g-" + id}, "", "Acme")
		if err == nil || !errors.Is(err, partitionid.ErrInvalid) {
			t.Errorf("FoundNamed with id %q = %q, %q, %v; want a refusal unwrapping to partitionid.ErrInvalid", id, sub, part, err)
		}
		if e, _ := g.GetEntity(ctx, id); e != nil {
			t.Errorf("FoundNamed with id %q wrote %+v", id, e)
		}
		if held, _ := g.InEdges(ctx, "g-"+id, "identity:google"); len(held) != 0 {
			t.Errorf("FoundNamed with id %q left the identity held: %+v", id, held)
		}
	}
	p, g := grammarProvisioner(t, "0f3a9c2e", deny)
	if got, err := p.MintPartition(ctx, ""); err != nil || got != "0f3a9c2e" {
		t.Fatalf("MintPartition with a valid id = %q, %v; want 0f3a9c2e", got, err)
	}
	if e, _ := g.GetEntity(ctx, "0f3a9c2e"); e == nil {
		t.Fatal("the valid minted partition was not written")
	}
}

// EnsureUser refuses a first-time subject its assigner places in a partition the grammar
// refuses, and writes no subject, identity edge or membership for it.
func TestEnsureUserRefusesAnAssignedPartitionTheGrammarRefuses(t *testing.T) {
	ctx := context.Background()
	for _, id := range refusedIDs {
		assign := func(context.Context, ProviderIdentity, string) (string, error) { return id, nil }
		p, g := grammarProvisioner(t, "s1", assign)
		sub, part, err := p.EnsureUser(ctx, ProviderIdentity{Provider: "google", ProviderUserID: "g1"}, "")
		if err == nil || !errors.Is(err, partitionid.ErrInvalid) {
			t.Errorf("EnsureUser assigned %q = %q, %q, %v; want a refusal unwrapping to partitionid.ErrInvalid", id, sub, part, err)
		}
		if held, _ := g.InEdges(ctx, "g1", "identity:google"); len(held) != 0 {
			t.Errorf("EnsureUser assigned %q left the identity held: %+v", id, held)
		}
		if e, _ := g.GetEntity(ctx, "s1"); e != nil {
			t.Errorf("EnsureUser assigned %q wrote the subject %+v", id, e)
		}
	}
}
