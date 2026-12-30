package dns

import (
	"slices"
	"testing"

	dnsmsg "github.com/miekg/dns"
)

func TestSplit(t *testing.T) {
	want := []string{`xxx.yyy.example.com`, `yyy.example.com`, `example.com`, `com`}
	got := []string{}

	for d := range split(`xxx.yyy.example.com.`) {
		got = append(got, d)
	}
	if !slices.Equal(want, got) {
		t.Fatal(`不相等：`, want, got)
	}
}

func TestFilterIPv6Records(t *testing.T) {
	aaaa := &dnsmsg.AAAA{Hdr: dnsmsg.RR_Header{Rrtype: dnsmsg.TypeAAAA}}
	a := &dnsmsg.A{Hdr: dnsmsg.RR_Header{Rrtype: dnsmsg.TypeA}}
	msg := &dnsmsg.Msg{
		Answer: []dnsmsg.RR{aaaa, a},
		Ns:     []dnsmsg.RR{aaaa},
		Extra:  []dnsmsg.RR{a, aaaa},
	}

	filterIPv6Records(msg)

	if !slices.Equal(msg.Answer, []dnsmsg.RR{a}) {
		t.Errorf("Answer = %v, want only A records", msg.Answer)
	}
	if len(msg.Ns) != 0 {
		t.Errorf("Ns = %v, want no AAAA records", msg.Ns)
	}
	if !slices.Equal(msg.Extra, []dnsmsg.RR{a}) {
		t.Errorf("Extra = %v, want only A records", msg.Extra)
	}
}
