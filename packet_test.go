package main

import (
	"encoding/binary"
	"testing"
)

func TestICMPChecksum(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want uint16
	}{
		{
			name: "echo header with zero checksum",
			data: []byte{0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
			want: 0xf7ff,
		},
		{
			name: "all zero",
			data: []byte{0x00, 0x00, 0x00, 0x00},
			want: 0xffff,
		},
		{
			name: "odd length uses high byte of last word",
			data: []byte{0x08, 0x00, 0x00, 0x00, 0xab},
			want: 0x4cff,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := icmpChecksum(tt.data); got != tt.want {
				t.Errorf("icmpChecksum() = %#04x, want %#04x", got, tt.want)
			}
		})
	}
}

// A packet that already carries a correct checksum must re-sum to zero.
func TestICMPChecksumSelfVerifying(t *testing.T) {
	buf := make([]byte, icmpHeaderLen+16)
	for i := range buf[icmpHeaderLen:] {
		buf[icmpHeaderLen+i] = byte(i)
	}
	marshalEcho(buf, 8, 0x1234, 0x5678, 16)
	if got := icmpChecksum(buf); got != 0 {
		t.Errorf("checksum over packet with valid checksum = %#04x, want 0", got)
	}
}

func TestMarshalEcho(t *testing.T) {
	payload := []byte{0xde, 0xad, 0xbe, 0xef}
	buf := make([]byte, icmpHeaderLen+len(payload))
	copy(buf[icmpHeaderLen:], payload)

	total := marshalEcho(buf, 8, 0x1122, 0x3344, len(payload))

	if total != icmpHeaderLen+len(payload) {
		t.Fatalf("total = %d, want %d", total, icmpHeaderLen+len(payload))
	}
	if buf[0] != 8 {
		t.Errorf("type = %d, want 8", buf[0])
	}
	if buf[1] != 0 {
		t.Errorf("code = %d, want 0", buf[1])
	}
	if got := binary.BigEndian.Uint16(buf[4:6]); got != 0x1122 {
		t.Errorf("id = %#04x, want 0x1122", got)
	}
	if got := binary.BigEndian.Uint16(buf[6:8]); got != 0x3344 {
		t.Errorf("seq = %#04x, want 0x3344", got)
	}
	if got := binary.BigEndian.Uint16(buf[2:4]); got == 0 {
		t.Errorf("checksum field not populated")
	}
	if got := icmpChecksum(buf[:total]); got != 0 {
		t.Errorf("marshalled packet does not self-verify: %#04x", got)
	}
	if string(buf[icmpHeaderLen:total]) != string(payload) {
		t.Errorf("payload modified: % x", buf[icmpHeaderLen:total])
	}
}
