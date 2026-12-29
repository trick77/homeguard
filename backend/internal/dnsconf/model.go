// Package dnsconf holds the DNS settings the owner changes at runtime, the rewrites and the upstreams, and hands every
// change on.
package dnsconf

import "github.com/trick77/homeguard/internal/dnsproxy"

// Upstream is one resolver queries are forwarded to. Its address may hold an account's key: show and log String.
// Table: upstream
type Upstream struct {
	ID int64
	dnsproxy.Upstream
}

// Rewrite is one answer of the owner's own for a name.
// Table: rewrite
type Rewrite struct {
	ID     int64
	Domain string // normalized; a name, or "*.name" for all below it
	Answer string // an IPv4 or IPv6 address, or a normalized name
}

// Decoy is a name nothing should ever ask for.
// Table: decoy
type Decoy struct {
	ID   int64
	Name string // normalized; stands for itself and everything below it
}
