// Package stdpolicy holds one policy.Standard for code that only reads it,
// so that a nil policy does not cost building its rules on every call.
package stdpolicy

import (
	"sync"

	"recursiveai.org/go/onecrypto/policy"
)

var get = sync.OnceValue(policy.Standard)

// Get returns the shared default policy, the value of policy.Standard.
//
// Nobody may change it, and it must never reach a caller: not in a result, an
// error, or an options value handed to a caller's function. Code that changes
// the default or passes it outward takes its own from policy.Standard.
func Get() *policy.Policy { return get() }
