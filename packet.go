package main

import "encoding/binary"

const icmpHeaderLen = 8

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	n := len(b)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if n%2 != 0 {
		sum += uint32(b[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// marshalEcho writes an ICMP echo header into buf and computes the checksum.
// Payload data must already be at buf[8:8+dataLen].
func marshalEcho(buf []byte, typ byte, id, seq uint16, dataLen int) int {
	total := icmpHeaderLen + dataLen
	buf[0] = typ
	buf[1] = 0
	buf[2] = 0
	buf[3] = 0
	binary.BigEndian.PutUint16(buf[4:], id)
	binary.BigEndian.PutUint16(buf[6:], seq)
	cs := icmpChecksum(buf[:total])
	binary.BigEndian.PutUint16(buf[2:], cs)
	return total
}
