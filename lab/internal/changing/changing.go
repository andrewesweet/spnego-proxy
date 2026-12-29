// Package changing makes a header field whose value changes with some requests.
// The value follows from the seed in the path of the request. So the upstream
// knows it too, and notices a value that belongs to another request.
package changing

import "encoding/binary"

const (
	// Name is that of the field, see https://www.w3.org/TR/trace-context/.
	Name = "traceparent"
	// Size is the length of every value: 00-, 32 digits, -, 16 digits, -01.
	Size = 55
)

const digits = "0123456789abcdef"

// Append adds the value for the request with this seed. Of all requests about
// percent in a hundred have a value of their own, and the others share one. The
// first two digits are percent, which tells the receiver what to expect.
func Append(dst []byte, seed uint64, percent int) []byte {
	a := mix(seed)
	if a%100 >= uint64(percent) {
		a, seed = mix(0), 0
	}
	var raw [24]byte
	binary.BigEndian.PutUint64(raw[:], a)
	binary.BigEndian.PutUint64(raw[8:], mix(a))
	binary.BigEndian.PutUint64(raw[16:], mix(^seed))
	raw[0] = byte(percent)
	dst = append(dst, "00-"...)
	for i, b := range raw {
		if i == 16 {
			dst = append(dst, '-')
		}
		dst = append(dst, digits[b>>4], digits[b&15])
	}
	return append(dst, "-01"...)
}

// Matches reports whether value is the one for the request with this seed.
func Matches(value []byte, seed uint64) bool {
	if len(value) != Size {
		return false
	}
	hi, lo := digit(value[3]), digit(value[4])
	percent := hi<<4 | lo
	if hi < 0 || lo < 0 || percent > 100 {
		return false
	}
	var want [Size]byte
	return string(Append(want[:0], seed, percent)) == string(value)
}

func digit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	}
	return -1
}

func mix(z uint64) uint64 {
	z += 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}
