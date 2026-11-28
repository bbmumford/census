package census

import (
	"context"
	"errors"
	"testing"

	"github.com/bbmumford/nexus"
)

// A returning subject whose identity edge carries IdentitySignInDisabledAttr is
// refused through that method: the sign-in names no subject and no partition,
// and clearing the attribute admits the same subject again. The edge is written
// directly, as a consumer changing the subject's sign-in methods writes it.
func TestEnsureUser_RefusesASignInMethodTheSubjectTurnedOff(t *testing.T) {
	const part = "partition-1"
	assign := func(_ context.Context, _ ProviderIdentity, _ string) (string, error) { return part, nil }
	p, g := newProvisioner(t, assign)
	id := ProviderIdentity{Provider: "google", ProviderUserID: "sub-off", Email: "off@example.com"}
	subject, _, err := p.EnsureUser(ctx, id, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	setEdge := func(attrs map[string]string) {
		t.Helper()
		edge := &nexus.Relationship{From: subject, To: id.ProviderUserID, Type: "identity:" + id.Provider, Attrs: attrs}
		if err := g.PutRelationship(ctx, edge); err != nil {
			t.Fatalf("put identity edge: %v", err)
		}
	}

	setEdge(map[string]string{IdentitySignInDisabledAttr: "true"})
	got, gotPart, err := p.EnsureUser(ctx, id, "")
	if !errors.Is(err, ErrIdentitySignInDisabled) || got != "" || gotPart != "" {
		t.Fatalf("turned-off method: EnsureUser = (%q, %q, %v), want ErrIdentitySignInDisabled and nothing named", got, gotPart, err)
	}

	setEdge(map[string]string{IdentitySignInDisabledAttr: "false"})
	got, gotPart, err = p.EnsureUser(ctx, id, "")
	if err != nil || got != subject || gotPart != part {
		t.Fatalf("turned back on: EnsureUser = (%q, %q, %v), want (%q, %q, nil)", got, gotPart, err, subject, part)
	}
}

// SignInDisabled reads exactly "true" as turned off.
func TestSignInDisabledReadsOnlyTrue(t *testing.T) {
	cases := []struct {
		attrs map[string]string
		want  bool
	}{
		{map[string]string{IdentitySignInDisabledAttr: "true"}, true},
		{map[string]string{IdentitySignInDisabledAttr: "false"}, false},
		{map[string]string{IdentitySignInDisabledAttr: "yes"}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := SignInDisabled(nexus.Relationship{Attrs: c.attrs}); got != c.want {
			t.Errorf("SignInDisabled(%v) = %v, want %v", c.attrs, got, c.want)
		}
	}
}
