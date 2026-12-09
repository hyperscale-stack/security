// Copyright 2026 Hyperscale. All rights reserved.
// Use of this source code is governed by a MIT
// license that can be found in the LICENSE file.

package oauth2

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestErrorCharacterSets checks isErrorChar and isErrorURIChar on every
// byte against RFC 6749 Appendix A.7–A.9: NQSCHAR is %x20-21 / %x23-5B /
// %x5D-7E (no '"', no '\'); an error_uri character is %x21 / %x23-5B /
// %x5D-7E (no space either).
func TestErrorCharacterSets(t *testing.T) {
	t.Parallel()

	inRange := func(c, lo, hi byte) bool { return lo <= c && c <= hi }

	for b := range 256 {
		c := byte(b)
		visible := inRange(c, 0x21, 0x7E) && c != '"' && c != '\\'

		assert.Equal(t, c == ' ' || visible, isErrorChar(c), "isErrorChar(%#x)", c)
		assert.Equal(t, visible, isErrorURIChar(c), "isErrorURIChar(%#x)", c)
	}
}
