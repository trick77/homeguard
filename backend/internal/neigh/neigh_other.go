//go:build !linux && !freebsd

package neigh

// readNeighbours returns none: only Linux and FreeBSD are supported, elsewhere
// every address stays a device of its own.
func readNeighbours() ([]Neighbour, error) { return nil, nil }
