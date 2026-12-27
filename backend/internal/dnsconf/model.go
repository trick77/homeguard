// Package dnsconf holds the DNS settings the owner changes at runtime and the rewrites, and hands every change on.
package dnsconf

// Rewrite is one answer of the owner's own for a name.
// Table: rewrite
type Rewrite struct {
	ID     int64
	Domain string // normalized; a name, or "*.name" for all below it
	Answer string // an IPv4 or IPv6 address, or a normalized name
}
