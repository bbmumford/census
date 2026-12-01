package census

import (
	"errors"
	"fmt"
	"regexp"
	"sync"
)

// SpendKinds is the registry of the namespaces SpendID accepts. Every component that spends
// single-use ids on the Service's one spent list declares its kind here at composition, with the
// prefix its ids are stored under, and spends only through a SpendNamespace the registry mints, so
// two components never keep their ids apart by a convention neither checks. The Service's registry
// is SpendKinds(); it is safe for concurrent use.
type SpendKinds struct {
	mu    sync.RWMutex
	kinds map[string]string // kind -> stored-key prefix
}

// SpendNamespace names where one spent id is kept: a declared kind, and the host the id belongs to
// when the kind's ids are kept apart per host. Only SpendKinds.Namespace builds one; the zero value
// names nothing and SpendID refuses it.
type SpendNamespace struct {
	kinds  *SpendKinds
	kind   string
	host   string
	prefix string
}

// Kind is the namespace's declared kind.
func (n SpendNamespace) Kind() string { return n.kind }

// Host is the host the namespace keeps ids apart for, "" when none.
func (n SpendNamespace) Host() string { return n.host }

// key is the stored spent id for id in n: "ns:<host>:" when n names a host, then the kind's
// prefix, then id. The spent list already holds keys in exactly this form for every kind, so a key
// held there answers a later spend of the same id as already spent.
func (n SpendNamespace) key(id string) string {
	if n.host != "" {
		return hostPrefix + n.host + ":" + n.prefix + id
	}
	return n.prefix + id
}

const hostPrefix = "ns:"

var (
	// ErrSpendKind refuses a kind that is malformed, already declared or not declared.
	ErrSpendKind = errors.New("census: spend kind")
	// ErrSpendPrefix refuses a malformed prefix, or one another kind already holds.
	ErrSpendPrefix = errors.New("census: spend prefix")
	// ErrSpendHost refuses a host that is not a host name.
	ErrSpendHost = errors.New("census: spend host")
	// ErrSpendNamespace refuses a namespace this Service's registry did not mint.
	ErrSpendNamespace = errors.New("census: the spend namespace is not one this service declared")
)

var (
	spendKindPattern   = regexp.MustCompile(`^[a-z][A-Za-z0-9]{0,63}$`)
	spendPrefixPattern = regexp.MustCompile(`^([a-z][a-z0-9-]{0,62}:)?$`)
	spendHostPattern   = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
)

func newSpendKinds() *SpendKinds { return &SpendKinds{kinds: map[string]string{}} }

// Register declares kind (lowerCamelCase, a letter first) with prefix, the text its ids are
// stored behind: empty, or lower-case letters, digits and hyphens ending in a colon. It refuses a
// malformed or already declared kind, a malformed prefix, and a non-empty prefix another kind
// holds, since two kinds behind one prefix would spend each other's ids. Several kinds may hold
// the empty prefix: kinds whose ids are random tokens, which the spent list holds unprefixed.
func (k *SpendKinds) Register(kind, prefix string) error {
	if !spendKindPattern.MatchString(kind) {
		return fmt.Errorf("%w %q is not a kind name", ErrSpendKind, kind)
	}
	if !spendPrefixPattern.MatchString(prefix) || prefix == hostPrefix {
		return fmt.Errorf("%w %q is not a prefix", ErrSpendPrefix, prefix)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.kinds[kind]; ok {
		return fmt.Errorf("%w %q is already declared", ErrSpendKind, kind)
	}
	if prefix != "" {
		for other, held := range k.kinds {
			if held == prefix {
				return fmt.Errorf("%w %q is already %q's", ErrSpendPrefix, prefix, other)
			}
		}
	}
	k.kinds[kind] = prefix
	return nil
}

// Namespace mints the namespace of a declared kind, kept apart for host when host is not empty. It
// refuses an undeclared kind and a host that is not one to 253 lower-case letters, digits, hyphens
// and dots.
func (k *SpendKinds) Namespace(kind, host string) (SpendNamespace, error) {
	if host != "" && !spendHostPattern.MatchString(host) {
		return SpendNamespace{}, fmt.Errorf("%w %q is not a host name", ErrSpendHost, host)
	}
	k.mu.RLock()
	prefix, ok := k.kinds[kind]
	k.mu.RUnlock()
	if !ok {
		return SpendNamespace{}, fmt.Errorf("%w %q is not declared", ErrSpendKind, kind)
	}
	return SpendNamespace{kinds: k, kind: kind, host: host, prefix: prefix}, nil
}
