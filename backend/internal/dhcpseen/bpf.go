package dhcpseen

import (
	"encoding/binary"
	"iter"
)

// frames returns the packets of one read from a BPF device on a 64-bit FreeBSD: each has a header with the time (16
// bytes), how much of it was kept, its length and the header's, and begins at a multiple of 8.
func frames(b []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		const keptAt, headAt, shortest, align = 16, 24, 26, 8
		for len(b) >= shortest {
			kept, head := int(binary.NativeEndian.Uint32(b[keptAt:])), int(binary.NativeEndian.Uint16(b[headAt:]))
			if head < shortest || kept > len(b)-head {
				return
			}
			if !yield(b[head : head+kept]) {
				return
			}
			b = b[min((head+kept+align-1)/align*align, len(b)):]
		}
	}
}
