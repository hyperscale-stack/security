// Copyright 2026 Hyperscale. All rights reserved.
// Use of this source code is governed by a MIT
// license that can be found in the LICENSE file.

package jwtsec

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestBase64URLValue checks base64URLValue on every byte against the
// base64url alphabet of RFC 4648 §5, spelled out: the canonical-encoding
// check of the last character depends on each value.
func TestBase64URLValue(t *testing.T) {
	t.Parallel()

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	for b := range 256 {
		assert.Equal(t, strings.IndexByte(alphabet, byte(b)), base64URLValue(byte(b)), "base64URLValue(%#x)", b)
	}
}

// TestIsJSONNumber: a JSON number starts with '-' or a digit (RFC 8259 §6),
// '0' to '9' included.
func TestIsJSONNumber(t *testing.T) {
	t.Parallel()

	for raw, want := range map[string]bool{
		"0": true, "9": true, "90": true, "-1": true, " 9": true,
		`"9"`: false, "true": false, "null": false, "[9]": false, "": false,
	} {
		assert.Equal(t, want, isJSONNumber([]byte(raw)), raw)
	}
}

// TestCheckSurrogatesAtTheEnd: a high surrogate escape that ends the input,
// alone or followed by a lone backslash, is unpaired; a pair whose low half
// ends the input is a pair.
func TestCheckSurrogatesAtTheEnd(t *testing.T) {
	t.Parallel()

	for doc, paired := range map[string]bool{
		`"\ud83d`:       false,
		`"\ud83d\`:      false,
		`"😀`: true,
	} {
		var err error

		assert.NotPanics(t, func() { err = checkSurrogates([]byte(doc)) }, doc)

		if paired {
			assert.NoError(t, err, doc)
		} else {
			assert.ErrorIs(t, err, errJSON, doc)
		}
	}
}

// TestClipNeverSplitsAtAnInvalidStart: clip never cuts inside a rune, and a
// text made of continuation bytes only is cut to nothing.
func TestClipNeverSplitsAtAnInvalidStart(t *testing.T) {
	t.Parallel()

	var got string

	assert.NotPanics(t, func() { got = clip(strings.Repeat("\x80", maxEchoedLength+10)) })
	assert.Equal(t, "…", got)

	long := strings.Repeat("é", maxEchoedLength) // 2 bytes each
	assert.Equal(t, strings.Repeat("é", maxEchoedLength/2)+"…", clip(long))
}
