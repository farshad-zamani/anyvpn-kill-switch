package update

import (
	"crypto/ed25519"
	"encoding/base64"
)

// publicKey is the maintainer's release signing key (public half).
const publicKey = "4yfkmGA5YQHu/8lkTghF+G0L6S1KM2wOFsAHpi8/Nno="

// PublicKey returns the key updates must be signed with.
func PublicKey() ed25519.PublicKey {
	b, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return nil
	}
	return ed25519.PublicKey(b)
}
