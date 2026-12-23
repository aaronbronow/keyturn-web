package twoperson

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
)

const (
	// TOTPStepSeconds is the standard RFC 6238 30-second time step.
	TOTPStepSeconds = 30
	// PrefixModulus is the 4-digit bijective prefix space [0000..9999].
	PrefixModulus = 10000
)

var (
	coprimes10000 []int
	b32NoPad      = base32.StdEncoding.WithPadding(base32.NoPadding)
)

func init() {
	coprimes10000 = make([]int, 0, 4000)
	for a := 1; a < PrefixModulus; a++ {
		if a%2 != 0 && a%5 != 0 {
			coprimes10000 = append(coprimes10000, a)
		}
	}
}

// GenerateTOTPSeed generates a 20-byte random TOTP secret and its uppercase unpadded Base32 encoding.
func GenerateTOTPSeed() ([]byte, string, error) {
	seed := make([]byte, 20)
	if _, err := rand.Read(seed); err != nil {
		return nil, "", err
	}
	return seed, b32NoPad.EncodeToString(seed), nil
}

// TOTPCode computes the RFC 6238 HMAC-SHA1 6-digit code for the given 30s time step.
func TOTPCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))

	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000)
}

// PrefixParams derives deterministic per-step affine bijection parameters (a, b) mod 10000.
func PrefixParams(epochKey string, step int64) (int, int) {
	mac := hmac.New(sha256.New, []byte(epochKey))
	mac.Write([]byte(fmt.Sprintf("prefix:%d", step)))
	sum := mac.Sum(nil)

	a := coprimes10000[int(binary.BigEndian.Uint32(sum[0:4]))%len(coprimes10000)]
	b := int(binary.BigEndian.Uint32(sum[4:8]) % PrefixModulus)
	return a, b
}

// MaskSlot maps a persistent slot [0..9999] to a rotating 4-digit prefix for step.
func MaskSlot(epochKey string, slot int, step int64) int {
	a, b := PrefixParams(epochKey, step)
	return ((a*slot + b)%PrefixModulus + PrefixModulus) % PrefixModulus
}

// UnmaskSlot inverts a 4-digit prefix back to its persistent slot [0..9999] in O(1).
func UnmaskSlot(epochKey string, shown int, step int64) int {
	a, b := PrefixParams(epochKey, step)
	inv := modInv(a, PrefixModulus)
	diff := ((shown-b)%PrefixModulus + PrefixModulus) % PrefixModulus
	return (diff * inv) % PrefixModulus
}

// PrefixSchedule pre-computes count consecutive masked 4-digit prefixes starting at startStep.
func PrefixSchedule(epochKey string, slot int, startStep int64, count int) []int {
	out := make([]int, count)
	for i := range count {
		out[i] = MaskSlot(epochKey, slot, startStep+int64(i))
	}
	return out
}

// FormatPhone10 formats a 4-digit prefix and 6-digit TOTP as "(XXX) XXX-XXXX" and "XXX-XXX-XXXX".
func FormatPhone10(prefix4 int, totp6 string) (pretty string, led string) {
	raw := fmt.Sprintf("%04d%s", prefix4, totp6)
	if len(raw) != 10 {
		return raw, raw
	}
	pretty = fmt.Sprintf("(%s) %s-%s", raw[0:3], raw[3:6], raw[6:10])
	led = fmt.Sprintf("%s-%s-%s", raw[0:3], raw[3:6], raw[6:10])
	return pretty, led
}

// SanitizeDigits strips all non-ASCII-digit runes from raw.
func SanitizeDigits(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r >= '0' && r <= '9' && unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func modInv(a, m int) int {
	t, newT := 0, 1
	r, newR := m, a
	for newR != 0 {
		q := r / newR
		t, newT = newT, t-q*newT
		r, newR = newR, r-q*newR
	}
	if t < 0 {
		t += m
	}
	return t
}
