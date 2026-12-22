package sshkey

import (
	"encoding/binary"
	"math"

	"recursiveai.org/go/onecrypto/internal/errs"
)

var errShort = errs.New(errs.ErrFormat, "sshkey: truncated data")

// Reader reads the data types of the SSH wire format (RFC 4251 5) from a byte
// slice. The slices it returns alias the input.
type Reader struct {
	b []byte
}

// NewReader returns a Reader of data.
func NewReader(data []byte) *Reader { return &Reader{data} }

// Len returns how many bytes are left.
func (r *Reader) Len() int { return len(r.b) }

func (r *Reader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.b) {
		return nil, errShort
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v, nil
}

// Byte reads a byte.
func (r *Reader) Byte() (byte, error) {
	v, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return v[0], nil
}

// Uint32 reads a uint32.
func (r *Reader) Uint32() (uint32, error) {
	v, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(v), nil
}

// Uint64 reads a uint64.
func (r *Reader) Uint64() (uint64, error) {
	v, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(v), nil
}

// Bytes reads a string.
func (r *Reader) Bytes() ([]byte, error) {
	n, err := r.Uint32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(r.b)) {
		return nil, errShort
	}
	return r.take(int(n))
}

func (r *Reader) text() (string, error) {
	v, err := r.Bytes()
	return string(v), err
}

// Mpint reads an mpint that is not negative and returns its magnitude, without
// leading zeros. Negative numbers, which no key holds, and encodings that are
// not the shortest are refused.
func (r *Reader) Mpint() ([]byte, error) {
	v, err := r.Bytes()
	if err != nil || len(v) == 0 {
		return v, err
	}
	if v[0]&0x80 != 0 {
		return nil, errs.New(errs.ErrFormat, "sshkey: negative number")
	}
	if v[0] == 0 {
		if len(v) == 1 || v[1]&0x80 == 0 {
			return nil, errs.New(errs.ErrFormat, "sshkey: number is not in its shortest form")
		}
		v = v[1:]
	}
	return v, nil
}

// AppendString appends v as a string. It panics if v is 4 GiB or longer.
func AppendString[T []byte | string](dst []byte, v T) []byte {
	if uint64(len(v)) > math.MaxUint32 {
		panic("sshkey: string too long")
	}
	return append(binary.BigEndian.AppendUint32(dst, uint32(len(v))), v...)
}

// AppendMpint appends the number with the given big-endian magnitude as an
// mpint. The length of the result shows the size of the number.
func AppendMpint(dst, magnitude []byte) []byte {
	for len(magnitude) > 0 && magnitude[0] == 0 {
		magnitude = magnitude[1:]
	}
	if len(magnitude) > 0 && magnitude[0]&0x80 != 0 {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(magnitude))+1)
		return append(append(dst, 0), magnitude...)
	}
	return AppendString(dst, magnitude)
}
