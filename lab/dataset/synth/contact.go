package synth

import (
	"fmt"
	"strings"
)

// Phone returns a number from a range reserved for fiction: US 555-0100 to
// 555-0199, UK Ofcom 07700 900xxx, French 01 99 00 xx xx, Australian
// 0491 570 xxx, or a Berlin 030 23125 xxx drama range. style selects the
// layout so one number appears in several surface forms.
func Phone(r *Rand, region string, style int) string {
	switch region {
	case "UK":
		n := r.Digits(3)
		return [...]string{"+44 7700 900" + n, "07700 900" + n, "+447700900" + n, "(07700) 900-" + n}[style%4]
	case "DE":
		n := r.Digits(3)
		return [...]string{"+49 30 23125" + n, "030 23125" + n, "+49 (0)30 / 23125-" + n, "030-23125" + n}[style%4]
	case "FR":
		a, b := r.Digits(2), r.Digits(2)
		return [...]string{"+33 1 99 00 " + a + " " + b, "01 99 00 " + a + " " + b, "01.99.00." + a + "." + b, "+33199" + "00" + a + b}[style%4]
	case "AU":
		n := r.Digits(3)
		return [...]string{"+61 491 570 " + n, "0491 570 " + n, "0491570" + n, "+61491570" + n}[style%4]
	}
	n := fmt.Sprintf("01%02d", r.Intn(100))
	area := fmt.Sprint(r.Range(201, 989))
	return [...]string{"+1 " + area + " 555 " + n, "(" + area + ") 555-" + n, area + "-555-" + n, "+1." + area + ".555." + n}[style%4]
}

// Regions lists the phone regions Phone supports.
var Regions = []string{"US", "UK", "DE", "FR", "AU"}

// Email returns an address built from the name on the given domain, which
// callers keep under .example.
func Email(r *Rand, n Name, domain string) string {
	given, family, _ := strings.Cut(n.Latin, " ")
	local := Slug(given) + "." + Slug(family)
	switch r.Intn(3) {
	case 0:
		local += fmt.Sprint(r.Range(1, 99))
	case 1:
		local = Slug(given[:1]) + Slug(family)
	}
	return local + "@" + domain
}

// PrivateIP returns an address from RFC 1918 space.
func PrivateIP(r *Rand) string {
	switch r.Intn(3) {
	case 0:
		return fmt.Sprintf("10.%d.%d.%d", r.Intn(256), r.Intn(256), r.Range(1, 254))
	case 1:
		return fmt.Sprintf("172.%d.%d.%d", r.Range(16, 31), r.Intn(256), r.Range(1, 254))
	}
	return fmt.Sprintf("192.168.%d.%d", r.Intn(256), r.Range(1, 254))
}

// PublicIP returns an address from the documentation ranges (RFC 5737).
func PublicIP(r *Rand) string {
	return fmt.Sprintf("%s.%d", Pick(r, []string{"192.0.2", "198.51.100", "203.0.113"}), r.Range(1, 254))
}

// IPv6Doc returns an address in the 2001:db8::/32 documentation block.
func IPv6Doc(r *Rand) string {
	return fmt.Sprintf("2001:db8:%x:%x::%x", r.Intn(65536), r.Intn(65536), r.Range(1, 65535))
}

// MAC returns a locally administered unicast MAC address.
func MAC(r *Rand) string {
	return fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256))
}

// IMEI returns a 15 digit IMEI with a valid Luhn digit.
func IMEI(r *Rand) string { return withLuhn("35" + r.Digits(12)) }

// UUID returns a random version 4 UUID.
func UUID(r *Rand) string {
	b := r.Bytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
