package kms

import (
	"encoding/base64"
	"encoding/binary"
	"sort"
	"strings"
)

// Envelope encryption: each value gets its own random data key. The value
// is encrypted with the data key, and the data key is encrypted ("wrapped")
// with a purpose key. Moving a value to a newer purpose key version only
// re-wraps the data key.
//
// Both layers are AES-256-GCM and both are bound to the purpose key's name
// and the caller's context, so a ciphertext cannot be decrypted under
// another key name or another context (for the vault: another region,
// device or account).
//
// Text form: "dvck.v1." followed by unpadded URL-safe base64 of
//
//	key version (4 bytes, big endian)
//	wrap nonce (12) | wrapped data key (32 + 16)
//	data nonce (12) | ciphertext (len(plaintext) + 16)
const (
	envelopePrefix  = "dvck.v1."
	signaturePrefix = "dvcs.v1."

	nonceSize  = 12
	tagSize    = 16
	wrappedLen = keySize + tagSize
	headerLen  = 4 + nonceSize + wrappedLen + nonceSize

	// MaxPlaintext is the largest value Encrypt accepts. The keys here
	// protect small secrets: passwords, SSH keys, OTP seeds.
	MaxPlaintext = 64 * 1024

	maxContextEntries = 16
	maxContextLen     = 256
)

type envelope struct {
	version   int
	wrapNonce []byte
	wrapped   []byte
	dataNonce []byte
	data      []byte
}

func (e *envelope) String() string {
	buf := make([]byte, 0, headerLen+len(e.data))
	buf = binary.BigEndian.AppendUint32(buf, uint32(e.version))
	buf = append(buf, e.wrapNonce...)
	buf = append(buf, e.wrapped...)
	buf = append(buf, e.dataNonce...)
	buf = append(buf, e.data...)
	return envelopePrefix + base64.RawURLEncoding.EncodeToString(buf)
}

func parseEnvelope(s string) (*envelope, error) {
	rest, ok := strings.CutPrefix(s, envelopePrefix)
	if !ok {
		return nil, ErrDecrypt
	}
	buf, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil || len(buf) < headerLen+tagSize {
		return nil, ErrDecrypt
	}
	// One value has one spelling. The decoder skips line breaks, so compare
	// with what encoding the bytes gives.
	if base64.RawURLEncoding.EncodeToString(buf) != rest {
		return nil, ErrDecrypt
	}
	e := &envelope{version: int(binary.BigEndian.Uint32(buf))}
	p := 4
	e.wrapNonce, p = buf[p:p+nonceSize], p+nonceSize
	e.wrapped, p = buf[p:p+wrappedLen], p+wrappedLen
	e.dataNonce, p = buf[p:p+nonceSize], p+nonceSize
	e.data = buf[p:]
	return e, nil
}

// aad builds the associated data for one layer. Every field is length
// prefixed and the context is sorted, so two different inputs never give
// the same bytes.
func aad(layer, keyName string, version int, ctx map[string]string) []byte {
	var b []byte
	put := func(s string) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	put("dvc-kms/envelope/v1")
	put(layer)
	put(keyName)
	b = binary.BigEndian.AppendUint32(b, uint32(version))
	names := make([]string, 0, len(ctx))
	for k := range ctx {
		names = append(names, k)
	}
	sort.Strings(names)
	b = binary.BigEndian.AppendUint32(b, uint32(len(names)))
	for _, k := range names {
		put(k)
		put(ctx[k])
	}
	return b
}

// The wrap layer is bound to the purpose key version. The data layer is
// not, so that re-wrapping does not have to touch the data.
func wrapAAD(keyName string, version int, ctx map[string]string) []byte {
	return aad("wrap", keyName, version, ctx)
}

func dataAAD(keyName string, ctx map[string]string) []byte {
	return aad("data", keyName, 0, ctx)
}

func sealEnvelope(kek []byte, keyName string, version int, plaintext []byte, ctx map[string]string) (*envelope, error) {
	dek, err := randBytes(keySize)
	if err != nil {
		return nil, err
	}
	defer wipe(dek)
	e := &envelope{version: version}
	if e.wrapNonce, err = randBytes(nonceSize); err != nil {
		return nil, err
	}
	if e.dataNonce, err = randBytes(nonceSize); err != nil {
		return nil, err
	}
	kekGCM, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	dekGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	e.wrapped = kekGCM.Seal(nil, e.wrapNonce, dek, wrapAAD(keyName, version, ctx))
	e.data = dekGCM.Seal(nil, e.dataNonce, plaintext, dataAAD(keyName, ctx))
	return e, nil
}

// unwrap returns the data key of an envelope.
func (e *envelope) unwrap(kek []byte, keyName string, ctx map[string]string) ([]byte, error) {
	kekGCM, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	dek, err := kekGCM.Open(nil, e.wrapNonce, e.wrapped, wrapAAD(keyName, e.version, ctx))
	if err != nil {
		return nil, ErrDecrypt
	}
	return dek, nil
}

func (e *envelope) open(kek []byte, keyName string, ctx map[string]string) ([]byte, error) {
	dek, err := e.unwrap(kek, keyName, ctx)
	if err != nil {
		return nil, err
	}
	defer wipe(dek)
	dekGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	plaintext, err := dekGCM.Open(nil, e.dataNonce, e.data, dataAAD(keyName, ctx))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// rewrap moves the data key from one purpose key version to another and
// leaves the data as it is.
func (e *envelope) rewrap(oldKEK, newKEK []byte, keyName string, newVersion int, ctx map[string]string) (*envelope, error) {
	dek, err := e.unwrap(oldKEK, keyName, ctx)
	if err != nil {
		return nil, err
	}
	defer wipe(dek)
	// Check the data layer too, so a re-wrap never blesses a ciphertext
	// that would not decrypt.
	dekGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	plain, err := dekGCM.Open(nil, e.dataNonce, e.data, dataAAD(keyName, ctx))
	if err != nil {
		return nil, ErrDecrypt
	}
	wipe(plain)
	out := &envelope{version: newVersion, dataNonce: e.dataNonce, data: e.data}
	if out.wrapNonce, err = randBytes(nonceSize); err != nil {
		return nil, err
	}
	newGCMKey, err := newGCM(newKEK)
	if err != nil {
		return nil, err
	}
	out.wrapped = newGCMKey.Seal(nil, out.wrapNonce, dek, wrapAAD(keyName, newVersion, ctx))
	return out, nil
}

func validateContext(ctx map[string]string) error {
	if len(ctx) > maxContextEntries {
		return invalid("context has more than %d entries", maxContextEntries)
	}
	for k, v := range ctx {
		if k == "" || len(k) > maxContextLen || len(v) > maxContextLen {
			return invalid("context names must be 1 to %d bytes and values at most %d", maxContextLen, maxContextLen)
		}
	}
	return nil
}
