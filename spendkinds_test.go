package census

import (
	"errors"
	"testing"
	"time"
)

func spendService(t *testing.T) *Service {
	t.Helper()
	svc, err := NewService(Config{Store: NewMemStore(), Encryptor: revEncryptor{}, Hasher: plainHasher{}, IdentifierKey: testIdentifierKey})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// Register refuses a malformed kind, a kind declared twice, a malformed prefix and a non-empty
// prefix another kind holds; several kinds may hold the empty prefix. Namespace refuses an
// undeclared kind and a malformed host.
func TestSpendKindsRefuseWhatTheyCannotKeepApart(t *testing.T) {
	k := spendService(t).SpendKinds()
	for _, d := range []struct{ kind, prefix string }{{"handoff", ""}, {"nativeCode", ""}, {"partitionChoice", "partition-choice:"}} {
		if err := k.Register(d.kind, d.prefix); err != nil {
			t.Fatalf("Register(%q, %q): %v", d.kind, d.prefix, err)
		}
	}
	for _, bad := range []struct {
		kind, prefix string
		want         error
	}{
		{"", "x:", ErrSpendKind},
		{"Upper", "x:", ErrSpendKind},
		{"has-dash", "x:", ErrSpendKind},
		{"handoff", "other:", ErrSpendKind},
		{"oauthState", "no-colon", ErrSpendPrefix},
		{"oauthState", "Upper:", ErrSpendPrefix},
		{"oauthState", "ns:", ErrSpendPrefix},
		{"oauthState", "partition-choice:", ErrSpendPrefix},
	} {
		if err := k.Register(bad.kind, bad.prefix); !errors.Is(err, bad.want) {
			t.Fatalf("Register(%q, %q) = %v, want %v", bad.kind, bad.prefix, err, bad.want)
		}
	}
	if _, err := k.Namespace("oauthState", ""); !errors.Is(err, ErrSpendKind) {
		t.Fatalf("an undeclared kind's namespace: %v, want ErrSpendKind", err)
	}
	if _, err := k.Namespace("handoff", "Not A Host"); !errors.Is(err, ErrSpendHost) {
		t.Fatalf("a malformed host: %v, want ErrSpendHost", err)
	}
}

// SpendID refuses a namespace another Service's registry minted and the zero namespace, so no id
// is spent under a kind this Service did not declare.
func TestSpendIDRefusesANamespaceItsRegistryDidNotMint(t *testing.T) {
	svc, other := spendService(t), spendService(t)
	if err := other.SpendKinds().Register("handoff", ""); err != nil {
		t.Fatal(err)
	}
	foreign, err := other.SpendKinds().Namespace("handoff", "")
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Minute)
	for name, ns := range map[string]SpendNamespace{"foreign": foreign, "zero": {}} {
		if _, err := svc.SpendID(ctx, ns, "id-1", exp); !errors.Is(err, ErrSpendNamespace) {
			t.Fatalf("%s namespace: %v, want ErrSpendNamespace", name, err)
		}
	}
}

// Each kind's ids are stored under the key form the spent list already holds: an id whose literal
// stored key is written straight to the store stays spent
// when spent again through its kind's namespace, and kinds with different prefixes, or one host
// and another, never spend each other's ids.
func TestAnIDHeldUnderItsKindsStoredKeyStaysSpent(t *testing.T) {
	svc := spendService(t)
	k := svc.SpendKinds()
	for _, d := range []struct{ kind, prefix string }{
		{"handoff", ""}, {"partitionChoice", "partition-choice:"}, {"oauthState", "oauth-state:"}, {"requestProof", "requestproof:"},
	} {
		if err := k.Register(d.kind, d.prefix); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	exp := now.Add(time.Minute)
	for _, held := range []struct{ stored, kind, host, id string }{
		{"h-1", "handoff", "", "h-1"},
		{"partition-choice:n-1", "partitionChoice", "", "n-1"},
		{"oauth-state:n-2", "oauthState", "", "n-2"},
		{"requestproof:abc", "requestProof", "", "abc"},
		{"ns:node.orbtr.ai:requestproof:def", "requestProof", "node.orbtr.ai", "def"},
	} {
		if first, err := svc.store.SpendID(ctx, held.stored, exp.UnixNano(), now.UnixNano()); err != nil || !first {
			t.Fatalf("the literal spend of %q: %v, %v", held.stored, first, err)
		}
		ns, err := k.Namespace(held.kind, held.host)
		if err != nil {
			t.Fatal(err)
		}
		if first, err := svc.SpendID(ctx, ns, held.id, exp); err != nil || first {
			t.Fatalf("%s %q after the literal spend of %q: first=%v, %v; want it already spent", held.kind, held.id, held.stored, first, err)
		}
	}
	choice, _ := k.Namespace("partitionChoice", "")
	state, _ := k.Namespace("oauthState", "")
	here, _ := k.Namespace("requestProof", "app.orbtr.io")
	for name, ns := range map[string]SpendNamespace{"another kind": state, "another host": here} {
		if first, err := svc.SpendID(ctx, ns, "n-1", exp); err != nil || !first {
			t.Fatalf("%s spending n-1: first=%v, %v; want its own first spend", name, first, err)
		}
	}
	if first, err := svc.SpendID(ctx, choice, "n-1", exp); err != nil || first {
		t.Fatalf("partitionChoice n-1 again: first=%v, %v; want spent", first, err)
	}
}
